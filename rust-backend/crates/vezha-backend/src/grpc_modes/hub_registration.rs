use super::*;

impl AgentHub {
    /// Registers `tx` as the stream the hub routes to for `server_id` and returns the
    /// generation of this registration and the token that ends the stream's read loop when it
    /// is evicted. An existing registration of the same server is REPLACED (the newest stream
    /// wins) and the old stream is EVICTED (VEZHA-175, spec BR-022):
    ///
    /// 1. the stop command of every session of the tunnels this registration closes (below) goes
    ///    to the OLD stream first, then `SessionEvicted` with a static reason, and only then its
    ///    sender is dropped, so the old agent's channel ends after the notice (the old live
    ///    agent would otherwise keep its shells until its own stream ends);
    /// 2. the old stream's cancel token fires, so its read loop ends and it can no longer store
    ///    telemetry, publish or deliver tunnel bytes; its cleanup still runs and, holding the old
    ///    generation, leaves this registration alone ([`AgentHub::deregister_if_current`]).
    ///
    /// Nothing is awaited under a hub lock and nothing waits for the old stream: the messages are
    /// queued with `try_send`, and when its channel is full (an agent that stopped reading) a
    /// spawned task tries for [`EVICTION_SEND_TIMEOUT`] and gives up; the loop is cancelled
    /// either way. The NEW stream is told nothing.
    ///
    /// FLAP BREAKER: more than [`EVICTION_FLAP_MAX`] evictions of one server within
    /// [`EVICTION_FLAP_WINDOW`] are not performed (two live processes with one server id would
    /// otherwise evict each other every ~5 s: the real agent reconnects after a fixed 5 s). The
    /// replacement then behaves as before VEZHA-175: the newer registration owns the entry, the
    /// older stream is neither told nor cancelled (its sessions are still stopped, because their
    /// tunnels are closed), its sender is dropped, and its telemetry is refused by the
    /// generation guard. A warning names the server and the counts. The refused stream is
    /// remembered (weakly) and told to reconnect when the stream that owns the server ends
    /// ([`AgentHub::deregister_if_current`]), so the server is not left offline with a live agent.
    ///
    /// The tunnels of the streams this registration replaces are closed here, not when those
    /// streams are noticed to be dead (VEZHA-199, see [`AgentHub::close_tunnels_where`]): a
    /// replaced stream is superseded, nothing can reach its sessions any more. This takes
    /// the `tunnel_senders` write lock after `connections` is released (lock order).
    ///
    /// (Without a NATS client: tests only; the stream task of the service calls
    /// [`AgentHub::register_relaying`] with the node's client, VEZHA-240.)
    #[cfg(test)]
    pub async fn register(&self, server_id: Uuid, tx: AgentTx) -> StreamRegistration {
        self.register_relaying(server_id, tx, &None).await
    }

    /// [`AgentHub::register`] for a node with a NATS client (VEZHA-240): the NATS-relayed sessions
    /// of the streams this registration replaces are swept with their tunnels, and the browser node
    /// of each is told with a `closed` message ([`AgentHub::publish_closed`]), after every lock is
    /// released. Only the sessions of OLDER generations: the new stream's are never closed.
    pub(crate) async fn register_relaying(
        &self,
        server_id: Uuid,
        tx: AgentTx,
        nats: &Option<crate::SharedBus>,
    ) -> StreamRegistration {
        let cancel = tokio_util::sync::CancellationToken::new();
        let (generation, replaced) = {
            let mut conns = self.connections.write().await;
            // under the write lock: generations are handed out in registration order
            let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
            let replaced = conns.insert(
                server_id,
                Registration {
                    generation,
                    tx,
                    cancel: cancel.clone(),
                    progress: Arc::new(AtomicU64::new(0)),
                    nats: nats.clone(),
                },
            );
            (generation, replaced)
        };
        // The commands in flight on the stream just replaced can no longer be answered the way
        // the caller expects (VEZHA-248): fail them now (a newer generation's are not touched).
        if let Some(old) = &replaced {
            self.fail_command_waiters(server_id, old.generation).await;
        }
        // `connections` is released: the flap breaker is a leaf `std` mutex (nothing awaited or
        // locked inside), and the sweep takes `tunnel_senders` (lock order). The stream this
        // registration replaced is superseded: the agent opened a newer one, so it stopped the
        // sessions of the old one, commands and keystrokes route to the newer stream from now
        // on, and nothing can reach those tunnels again. Close them now instead of when the old
        // stream is finally noticed to be dead (a half-open peer: the h2 keep-alive, about
        // 35 s). Only generations OLDER than this one: a tunnel recorded with this generation
        // (opened after the insert above, before this sweep) or a newer one stays. A tunnel
        // recorded with an older generation before the insert is found here, and one recorded
        // after it read this generation (it reads under the registry's write lock, this sweep
        // needs the same lock).
        let verdict = self.flap_verdict(server_id, replaced.is_some());
        let SweptTunnels {
            closed,
            nats_sessions: relayed,
        } = self
            .close_tunnels_where(server_id, |recorded| recorded < generation)
            .await;
        let closed_tunnels = closed.len();
        match &verdict {
            FlapVerdict::NoIncumbent | FlapVerdict::Evict => {}
            FlapVerdict::Refuse { evictions } => warn!(
                %server_id, generation, evictions_in_window = *evictions,
                window_secs = EVICTION_FLAP_WINDOW.as_secs(),
                "agent stream replaced a live one again within the flap window: NOT evicting it \
                 (two live processes with one server id?); the newer registration owns the \
                 server, the older stream stays open and its telemetry is refused",
            ),
        }
        let replaced_generation = replaced.as_ref().map(|old| old.generation);
        if let Some(old) = replaced {
            let evict = matches!(verdict, FlapVerdict::Evict);
            // the messages for the OLD stream, in the order it must see them: the stop of each
            // session it ran (the tunnels just closed), and last the notice. The notice goes
            // after every stop: the real agent stops everything at it and returns.
            let mut messages: Vec<Result<grpc::ServerToAgent, Status>> = closed
                .iter()
                .filter(|tunnel| tunnel.generation == old.generation)
                .filter_map(|tunnel| {
                    tunnel
                        .stop_cmd
                        .map(|cmd| Ok(stop_message(cmd, &tunnel.session_id)))
                })
                .collect();
            if evict {
                messages.push(Ok(session_evicted_message(SESSION_EVICTED_REASON)));
            }
            Self::notify_replaced_stream(server_id, old.generation, old.tx.clone(), messages);
            if evict {
                // the notice is queued (or being delivered by the bounded task): now the loop
                old.cancel.cancel();
            } else {
                // still open and routable to nobody: told when the stream that owns the server
                // ends (`deregister_if_current`), so the server is not left half-down
                self.eviction_log
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remember_refused(
                        server_id,
                        RefusedStream {
                            generation: old.generation,
                            tx: old.tx.downgrade(),
                            cancel: old.cancel.clone(),
                        },
                    );
            }
            // `old` (and the hub's sender of the replaced stream) is dropped here
        }
        match replaced_generation {
            Some(old) => info!(
                %server_id, generation, replaced_generation = old, closed_tunnels,
                evicted = matches!(verdict, FlapVerdict::Evict),
                "agent registered in hub, replacing an older stream",
            ),
            None => info!(%server_id, generation, closed_tunnels, "agent registered in hub"),
        }
        // the browser nodes of the replaced stream's NATS sessions (no hub lock is held here)
        self.publish_closed(nats, server_id, relayed);
        StreamRegistration { generation, cancel }
    }

    /// The flap breaker's decision for a registration (VEZHA-175). Also sweeps the memory of
    /// servers that have been quiet for a window. A plain mutex taken for a few map operations.
    fn flap_verdict(&self, server_id: Uuid, replaced_a_live_stream: bool) -> FlapVerdict {
        let now = tokio::time::Instant::now();
        let mut log = self
            .eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        log.sweep(now);
        if !replaced_a_live_stream {
            return FlapVerdict::NoIncumbent;
        }
        match log.admit(server_id, now) {
            Ok(()) => FlapVerdict::Evict,
            Err(evictions) => FlapVerdict::Refuse { evictions },
        }
    }

    /// Queues `messages` for a stream that was just replaced, WITHOUT waiting and without any
    /// hub lock: `try_send` in order; at the first message the channel has no room for (the
    /// agent stopped reading) the rest is handed to a spawned task that waits for room for at most
    /// [`EVICTION_SEND_TIMEOUT`] altogether and then drops them (and with them its clone of the
    /// sender, so the stream's channel is released). A channel whose receiver is gone takes
    /// nothing and costs nothing.
    pub(super) fn notify_replaced_stream(
        server_id: Uuid,
        generation: StreamGeneration,
        tx: AgentTx,
        messages: Vec<Result<grpc::ServerToAgent, Status>>,
    ) {
        let mut messages = messages.into_iter();
        while let Some(message) = messages.next() {
            match tx.try_send(message) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => return,
                Err(mpsc::error::TrySendError::Full(message)) => {
                    let rest: Vec<_> = std::iter::once(message).chain(messages).collect();
                    tokio::spawn(async move {
                        let delivered = tokio::time::timeout(EVICTION_SEND_TIMEOUT, async {
                            for message in rest {
                                if tx.send(message).await.is_err() {
                                    return;
                                }
                            }
                        })
                        .await;
                        if delivered.is_err() {
                            warn!(
                                %server_id, generation,
                                timeout_secs = EVICTION_SEND_TIMEOUT.as_secs(),
                                "the stream's channel stayed full: the messages queued for it (the \
                                 stops of its sessions, the eviction notice) were dropped",
                            );
                        }
                    });
                    return;
                }
            }
        }
    }

    /// Ends the registration made as `generation` and the telemetry sample that goes
    /// with it, but only if that registration is still the current one of
    /// `server_id`. A stream that was replaced by a newer one finds another
    /// generation here, changes nothing and gets `false`: the end of an old stream
    /// must never take a healthy new one offline (VEZHA-153). The check and the
    /// removal happen under the same write lock as [`AgentHub::register`].
    ///
    /// The tunnels of THIS generation end with the stream, whether or not it still owned the
    /// registration (VEZHA-199): the real agent stops all its sessions when its stream ends,
    /// so a browser terminal / VNC / docker-exec tunnel opened on it would stay open and dead
    /// (the newer stream ignores its session id). Their senders are dropped, which ends each
    /// relay loop and closes its WebSocket ([`AgentHub::close_tunnels_of`]). Tunnels opened on
    /// a newer generation are not touched, and no stop command is sent to anyone: the agent
    /// already stopped the sessions.
    ///
    /// Everything else the hub keeps per server (license days, cluster collectors,
    /// remote on-demand config, viewer counts and the NATS relay) is not removed at stream end,
    /// with or without this check. The command waiters of THIS generation are: each caller is
    /// told [`COMMAND_WAITER_DROPPED`] at once (VEZHA-248).
    ///
    /// (Without a NATS client: tests only; the stream task of the service calls
    /// [`AgentHub::deregister_relaying`] with the node's client, VEZHA-240.)
    #[cfg(test)]
    pub async fn deregister_if_current(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
    ) -> bool {
        self.deregister_relaying(server_id, generation, &None).await
    }

    /// [`AgentHub::deregister_if_current`] for a node with a NATS client (VEZHA-240): the
    /// NATS-relayed sessions of THIS generation end with the stream, and the browser node of each
    /// is told with a `closed` message ([`AgentHub::publish_closed`]), after every lock is
    /// released, whether or not the stream still owned the registration.
    pub(crate) async fn deregister_relaying(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        nats: &Option<crate::SharedBus>,
    ) -> bool {
        let removed = self.end_registration(server_id, generation, nats).await;
        #[cfg(test)]
        self.stream_cleanups.fetch_add(1, Ordering::SeqCst);
        removed
    }

    /// The whole of [`AgentHub::deregister_relaying`] except the test counter of finished
    /// stream cleanups: the stream's own cleanup and the drop of a stuck stream by a caller
    /// (VEZHA-200, [`AgentHub::evict_stuck_stream`]) both end a registration this way, and either
    /// may run first or twice (generation-checked, so a second run changes nothing the first did
    /// not already change: the sweeps find nothing, the refused streams were settled).
    pub(super) async fn end_registration(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        nats: &Option<crate::SharedBus>,
    ) -> bool {
        let removed = {
            let mut conns = self.connections.write().await;
            if conns
                .get(&server_id)
                .is_some_and(|current| current.generation == generation)
            {
                conns.remove(&server_id);
                // lock order: `connections`, then `latest_telemetry` (nothing takes
                // them the other way round); the sample leaves with the registration
                self.latest_telemetry.write().await.remove(&server_id);
                true
            } else {
                false
            }
        };
        // The commands in flight on THIS stream end with it, whether or not it still owned the
        // registration (VEZHA-248): its callers are told at once, not after 30 s.
        self.fail_command_waiters(server_id, generation).await;
        // `connections` is released here: the sweep takes `tunnel_senders` (lock order). No stop
        // is sent for the sessions of these tunnels: the stream that ran them has ended (and a
        // replaced stream's were stopped by the registration that replaced it).
        let swept = self.close_tunnels_of(server_id, generation).await;
        let closed_tunnels = swept.closed.len();
        self.publish_closed(nats, server_id, swept.nats_sessions);
        // The streams the flap breaker refused to evict are still open and routable to nobody.
        // When the stream that OWNED the server ends there is nobody left to own it: tell them,
        // so each reconnects as a first registration (the real agent: after its fixed 5 s) and
        // the server is not left offline until a process restarts. Nothing is held while sending
        // (VEZHA-175 TL review). The ended stream itself is forgotten whatever it was.
        let orphans = self
            .eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .settle_refused(server_id, generation, removed);
        if !orphans.is_empty() {
            info!(
                %server_id, generation, streams = orphans.len(),
                "the stream that owned the server ended: telling the streams the flap breaker \
                 refused to evict to reconnect",
            );
        }
        for orphan in orphans {
            // a stream with no sender left has ended already: nothing to tell, nothing to cancel
            // (the notice and the cancel go together, as for an eviction)
            if let Some(tx) = orphan.tx.upgrade() {
                Self::notify_replaced_stream(
                    server_id,
                    orphan.generation,
                    tx,
                    vec![Ok(session_evicted_message(
                        SESSION_EVICTED_OWNER_ENDED_REASON,
                    ))],
                );
                orphan.cancel.cancel();
            }
        }
        if removed {
            info!(%server_id, generation, closed_tunnels, "agent deregistered from hub");
        } else {
            info!(
                %server_id, generation, closed_tunnels,
                "agent stream ended after a newer stream replaced it (or after it was removed); the hub keeps the current registration",
            );
        }
        removed
    }

    /// Closes the tunnels that were registered on stream `generation` of `server_id`:
    /// each entry is removed and its sender dropped, so the relay loop of the browser
    /// socket sees its channel closed (after the bytes already queued) and ends. Tunnels
    /// of other generations and of other servers stay. Returns the tunnels that were closed.
    ///
    /// Takes the `tunnel_senders` write lock, then (after releasing it) the `nats_sessions` write
    /// lock to sweep the NATS sessions of the same streams (VEZHA-174); the caller must not hold
    /// `connections` or `latest_telemetry` (lock order, see `tunnel_senders`).
    async fn close_tunnels_of(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
    ) -> SweptTunnels {
        self.close_tunnels_where(server_id, |recorded| recorded == generation)
            .await
    }

    /// Closes the tunnels of `server_id` whose recorded generation satisfies `closes`
    /// (see [`AgentHub::close_tunnels_of`], which this is the general form of). Returns what was
    /// closed, with the stop command of each session, for the caller that stops them on the
    /// replaced stream ([`AgentHub::register`]).
    async fn close_tunnels_where(
        &self,
        server_id: Uuid,
        closes: impl Fn(StreamGeneration) -> bool,
    ) -> SweptTunnels {
        let mut closed = Vec::new();
        self.tunnel_senders
            .write()
            .await
            .retain(|session_id, tunnel| {
                if tunnel.server_id == server_id && closes(tunnel.generation) {
                    // before the sender goes: the relay must find the flag set when its
                    // channel reads closed (it then sends no stop to the agent)
                    tunnel.stream_ended.store(true, Ordering::SeqCst);
                    closed.push(ClosedTunnel {
                        session_id: session_id.clone(),
                        generation: tunnel.generation,
                        stop_cmd: tunnel.stop_cmd,
                    });
                    false
                } else {
                    true
                }
            });
        // The NATS sessions of the same streams go with them (VEZHA-174): the agent stopped
        // those sessions when its stream ended (or was replaced), so frames that still name
        // them are not its own any more. Not part of `closed`: no browser socket of this node
        // waits on them, and nothing is sent to the agent for them. Their ids are returned so
        // that the caller tells each browser node, over NATS, that the stream is gone
        // (VEZHA-240), after every lock is released.
        let mut nats_sessions = Vec::new();
        self.nats_sessions
            .write()
            .await
            .retain(|session_id, session| {
                if session.server_id == server_id && closes(session.generation) {
                    nats_sessions.push(session_id.clone());
                    false
                } else {
                    true
                }
            });
        SweptTunnels {
            closed,
            nats_sessions,
        }
    }

    /// Tells the browser node of each NATS-relayed session in `sessions` (swept at the end or the
    /// replacement of `server_id`'s stream) that the agent's stream is gone (VEZHA-240): one empty
    /// message on `vezha.tunnel-out.<session>.closed.<server id>` per session, so that its relay
    /// ends at once instead of after the silence watchdog gave up (about 209 s). Best effort and
    /// bounded: called with NO hub lock held and AFTER the sweep forgot the sessions, it hands the
    /// batch to a detached task and returns at once, so neither the stream's cleanup nor a
    /// registration that replaces a stream (and so the agent's Welcome) ever waits for NATS. The
    /// task publishes at most [`NATS_SESSIONS_PER_SERVER_MAX`] messages (the cap of the record)
    /// within [`TUNNEL_CLOSED_PUBLISH_BOUND`]; a publish that fails stops the batch (the
    /// connection is down: the browser node resubscribes and gives up as before); a batch given up
    /// is logged. Without a NATS client nothing is published (a single-node deployment has no
    /// relayed sessions). Must run inside the tokio runtime.
    fn publish_closed(
        &self,
        nats: &Option<crate::SharedBus>,
        server_id: Uuid,
        sessions: Vec<String>,
    ) {
        self.publish_end_message(nats, server_id, sessions, TUNNEL_OUT_CLOSED_KIND);
    }

    /// [`AgentHub::publish_closed`] with the message kind named: `closed` (the stream ended) or
    /// `ended` (the agent reported the session over, VEZHA-147; the same record, count, bound and
    /// batch accounting).
    pub(super) fn publish_end_message(
        &self,
        nats: &Option<crate::SharedBus>,
        server_id: Uuid,
        sessions: Vec<String>,
        kind: &'static str,
    ) {
        let Some(nats) = nats else { return };
        if sessions.is_empty() {
            return;
        }
        let nats = nats.clone();
        let published = self.tunnel_relay.closed_published.clone();
        let in_flight = ClosedBatchInFlight::start(&self.tunnel_relay.closed_batches_in_flight);
        tokio::spawn(async move {
            let _in_flight = in_flight;
            publish_closed_batch(&nats, &published, server_id, sessions, kind).await;
        });
    }

    /// TEST ONLY (VEZHA-240): how many batches of `closed` messages are still being published.
    #[cfg(test)]
    pub(crate) fn closed_batches_in_flight(&self) -> u64 {
        self.tunnel_relay
            .closed_batches_in_flight
            .load(Ordering::Acquire)
    }

    /// TEST ONLY (VEZHA-175): how many servers the flap breaker holds eviction times for.
    #[cfg(test)]
    pub(crate) fn eviction_log_len(&self) -> usize {
        self.eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_server
            .len()
    }

    /// TEST ONLY (VEZHA-175): how many eviction times the flap breaker holds in all.
    #[cfg(test)]
    pub(crate) fn eviction_log_entries(&self) -> usize {
        self.eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_server
            .values()
            .map(VecDeque::len)
            .sum()
    }

    /// TEST ONLY (VEZHA-175 TL review): how many refused streams (open, not evicted) the hub
    /// remembers in all.
    #[cfg(test)]
    pub(crate) fn refused_streams_len(&self) -> usize {
        self.eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .refused
            .values()
            .map(Vec::len)
            .sum()
    }
}

impl AgentHub {
    /// TEST ONLY (VEZHA-153): the number of agent streams whose cleanup has run
    /// (whether or not it removed a registration). A test that ends a stream waits
    /// for this to move, because once a stale stream's cleanup is a no-op there is
    /// nothing else to observe.
    #[cfg(test)]
    pub(crate) fn stream_cleanups(&self) -> u64 {
        self.stream_cleanups.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod qa_g1j_registration_target_tests;
