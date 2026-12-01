use super::*;

/// Shared registry for connected agents, telemetry, and command routing.
pub struct AgentHub {
    /// One registration per server: the NEWEST stream. An older stream for the same
    /// server is replaced and no longer routed to (and, unless the flap breaker refuses, evicted:
    /// told `SessionEvicted` and cancelled, VEZHA-175), but it can still end later; only
    /// the stream whose generation is stored here may remove the entry
    /// ([`AgentHub::deregister_if_current`]) or store telemetry ([`AgentHub::store_telemetry`]).
    /// The lock is held only for map operations, never across a send to an agent (see
    /// `AgentHub::sender_of`).
    pub(super) connections: RwLock<HashMap<Uuid, Registration>>,
    /// Source of [`StreamGeneration`] values; read and advanced only while the
    /// `connections` write lock is held, so generations follow registration order.
    pub(super) next_generation: AtomicU64,
    pub(super) latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,
    /// command_id → (server_id_the_command_was_sent_to, generation_of_the_stream_it_went_to,
    /// oneshot::Sender) (TASK-039-B). The server_id is captured at send time and verified
    /// when a CommandResult comes back: deliver only if the inbound
    /// agent's authenticated server_id matches. Without scope-keying,
    /// any agent that observed or guessed another server's
    /// (random-UUIDv4) command_id could poison its result.
    ///
    /// The generation (VEZHA-248) is what ends the wait with the stream: a command can only be
    /// answered by the stream it was sent to, so the end of that stream, its eviction and its
    /// replacement ([`AgentHub::deregister_relaying`], [`AgentHub::register_relaying`]) drop the
    /// senders of ITS generation and the caller is told [`COMMAND_WAITER_DROPPED`] at once
    /// instead of waiting for its 30 s. A waiter of a newer generation of the same server is
    /// never touched (generation compare, not server id). The entry is inserted under the
    /// `connections` READ lock that the generation is read from (`connections` ->
    /// `command_waiters`; nothing takes them the other way round), so a registration that
    /// replaces the stream either finds the entry in its sweep, which runs after `connections`
    /// is released, or is seen by the sender as the newer generation.
    ///
    /// An `Arc` so a [`CommandWaiterGuard`] can remove its entry when the future of
    /// [`AgentHub::send_command`] is dropped (a caller that gave up, a client that hung up).
    pub(super) command_waiters: Arc<RwLock<HashMap<String, CommandWaiter>>>,
    /// session_id → [`TunnelEntry`] (the server the session was opened for, the generation
    /// of the stream that owns it, the sender). Same scope-key rationale as
    /// `command_waiters`. Wrapped in `Arc` so a `TunnelGuard` can clear the entry on Drop
    /// even if the streaming handler panicked.
    ///
    /// The end of an agent stream removes the entries of ITS generation
    /// ([`AgentHub::deregister_if_current`]): dropping the sender is what tells the relay
    /// loop of the browser WebSocket that the session is over (VEZHA-199).
    ///
    /// LOCK ORDER of the hub (VEZHA-199, VEZHA-175): `tunnel_senders` -> `connections` ->
    /// `latest_telemetry`, and no lock is taken against that order. Only
    /// [`AgentHub::register_tunnel_guarded`] holds two of the first pair at once
    /// (`tunnel_senders` write, then `connections` read, so that reading the generation and
    /// inserting the entry are one step as seen by a stream's end); only
    /// [`AgentHub::deregister_if_current`] and [`AgentHub::store_telemetry`] take `connections`
    /// and then `latest_telemetry` (the store holds the `connections` READ lock across its
    /// insert, so a registration replacing the stream cannot slip between the generation check
    /// and the write). The sweep of a generation's tunnels runs AFTER `connections` is released,
    /// never inside it (that would be `connections` -> `tunnel_senders`, the inverted order).
    /// `command_waiters` comes after `connections` ([`AgentHub::send_command`] inserts its waiter
    /// under the `connections` read lock) and is dropped from only after `connections` is
    /// released ([`AgentHub::fail_command_waiters`]); it is never held with `tunnel_senders`.
    /// The flap breaker (`eviction_log`) is a plain `std::sync::Mutex`, a LEAF: nothing is
    /// awaited and no other lock is taken while it is held. NO lock is held while a message is
    /// sent to a replaced stream (`AgentHub::notify_replaced_stream`: `try_send`, and a spawned
    /// bounded send when the channel is full).
    pub(super) tunnel_senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,
    /// The tunnel sessions a browser on ANOTHER node opened for an agent connected here, over
    /// NATS (VEZHA-174): session_id -> [`NatsSession`] (the server the `vezha.tunnel.*.start-*`
    /// message named, and the generation of the stream the start went to). It is what the
    /// agent-to-NATS direction checks before it publishes on `vezha.tunnel-out.*`
    /// ([`AgentHub::route_agent_tunnel_frame`]); `tunnel_senders` only knows the sessions whose
    /// browser socket is on THIS node.
    ///
    /// Recorded when the consumer of `vezha.tunnel.<server>.>` handles a start, removed by the
    /// matching stop, and swept with the stream's tunnels when the stream ends or is replaced
    /// ([`AgentHub::close_tunnels_where`]). Same lock level as `tunnel_senders`: never held
    /// together with it; `connections` is read under it only to take the generation (the order
    /// of `tunnel_senders` -> `connections`).
    pub(super) nats_sessions: RwLock<HashMap<String, NatsSession>>,
    /// The sessions whose browser socket is on THIS node while the agent's stream is on another,
    /// relayed over NATS (VEZHA-149): they have no entry in `tunnel_senders` (the node forwards
    /// bytes), so the dashboard counters would miss every session of a deployment that splits the
    /// browser node from the ingress node. A plain `std::sync::Mutex`, a LEAF: nothing is awaited
    /// and no other lock is taken while it is held ([`RemoteSessionGuard`] removes its own entry).
    pub(super) remote_sessions: Arc<std::sync::Mutex<HashMap<u64, RemoteSession>>>,
    /// The ids of the entries of `remote_sessions`.
    pub(super) next_remote_session: AtomicU64,
    /// What the NATS tunnel ownership checks did (VEZHA-174), for tests and operators.
    pub(super) tunnel_relay: TunnelRelayCounters,
    /// What the ingress validation of agent telemetry dropped (VEZHA-172), process-lifetime.
    pub(super) telemetry_ingest: TelemetryIngestCounters,
    /// The telemetry samples dropped because their stream was not Active (VEZHA-160), shared with
    /// the `/metrics` registry of the process.
    pub(super) ingest_mode_drops: crate::metrics::IngestModeDrops,
    /// The recorded ingest mode of the stream that owns each server (VEZHA-160). A server with no
    /// entry, or an entry of another generation, is Active (the streams the hub tests register
    /// by hand). Held only for a lookup, never across an await.
    pub(super) ingest_gates: std::sync::Mutex<HashMap<Uuid, (StreamGeneration, Arc<IngestGate>)>>,
    /// The frames of the agent streams that nothing consumes, the `last_seen_at` refreshes and
    /// the streams ended by an unreadable message (VEZHA-173), process-lifetime. An `Arc`: the
    /// refresh of a stream is a detached task that counts its own outcome.
    pub(super) agent_frames: Arc<AgentFrameCounters>,
    /// Whether the consumer of `vezha.tunnel-out.*` refuses messages that name no owner (the
    /// subject of an older ingress node): see [`AgentHub::admit_tunnel_out`].
    pub(super) tunnel_out_requires_owner: AtomicBool,
    /// Tracks which servers have an active NATS relay.
    pub(super) nats_relays: RwLock<HashMap<Uuid, tokio_util::sync::CancellationToken>>,
    /// Cached license days-until-expiry per server (updated by policy loop).
    pub(super) license_days: RwLock<HashMap<Uuid, f64>>,
    /// Per-server viewer counts for on-demand collection features.
    pub(super) viewer_counts: RwLock<HashMap<Uuid, Arc<ViewerCounts>>>,
    /// Debounce timers for stopping collectors (cancel if viewer reconnects within 5s).
    pub(super) stop_debounce:
        RwLock<HashMap<(Uuid, &'static str), tokio_util::sync::CancellationToken>>,
    /// Optional NATS client for config relay in business-api mode.
    pub(super) nats_for_config: RwLock<Option<crate::SharedBus>>,
    /// Per-server cluster-level enabled collectors (updated by policy loop).
    pub(super) cluster_collectors: RwLock<HashMap<Uuid, Vec<String>>>,
    /// Per-server on-demand config received from business-api via NATS.
    /// Merged into push_collection_config output on the ingress side.
    pub(super) remote_on_demand: RwLock<HashMap<Uuid, RemoteOnDemand>>,
    /// The flap breaker's memory: when each server's streams were last evicted (VEZHA-175).
    /// Bounded: at most [`EVICTION_FLAP_MAX`] times per server, expired servers swept.
    pub(super) eviction_log: Mutex<EvictionLog>,
    /// The bound of the wait for room in a tunnel's channel, in milliseconds (VEZHA-241):
    /// [`TUNNEL_SEND_TIMEOUT`], lowered by tests only.
    pub(super) tunnel_send_timeout_ms: AtomicU64,
    /// The bound of the wait for room in an AGENT's channel, in milliseconds (VEZHA-200):
    /// [`AGENT_SEND_TIMEOUT`], lowered by tests only.
    pub(super) agent_send_timeout_ms: AtomicU64,
    /// The bound and the pause of the NATS publishes of the agents' inbound loops (VEZHA-171):
    /// [`NATS_PUBLISH_BOUND`], lowered by tests only.
    pub(super) nats_publish_gate: PublishGate,
    /// The same for the telemetry `SET` into Redis: [`REDIS_PUBLISH_BOUND`].
    pub(super) redis_publish_gate: PublishGate,
    pub(super) redis_publish_failed_log: crate::log_gate::IntervalGate, // one warning per 30 s for a failed telemetry SET (VEZHA-36 O2b)
    /// TEST ONLY (VEZHA-153): how many agent streams have finished their cleanup.
    #[cfg(test)]
    pub(super) stream_cleanups: AtomicU64,
    /// TEST ONLY (VEZHA-200): when set, the stream task of an agent panics while it handles the
    /// next telemetry sample (the stream-task panic that must still run the cleanup).
    #[cfg(test)]
    pub(super) panic_on_telemetry: AtomicBool,
    /// TEST ONLY (VEZHA-175): when set, every `store_telemetry` that passed its generation check
    /// parks here until the test notifies it (see [`AgentHub::gate_stores`]).
    #[cfg(test)]
    pub(super) store_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// TEST ONLY (VEZHA-247): the armed gates of the tunnel steps ([`AgentHub::gate_tunnel_step`]).
    #[cfg(test)]
    pub(super) tunnel_gates: Mutex<Vec<(TunnelStep, Arc<TunnelGate>)>>,
}

/// TEST ONLY (VEZHA-247): the await points of a tunnel's life where a test can park the hub to
/// run the steps of a race one at a time ([`AgentHub::gate_tunnel_step`]).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelStep {
    /// `register_tunnel_with_stop`: the `tunnel_senders` write lock is held, the generation is
    /// not read yet.
    BeforeGenerationRead,
    /// `register_tunnel_with_stop`: the generation is read (`connections` released), the entry
    /// is not inserted yet.
    AfterGenerationRead,
    /// `fire_command_on_tunnel`: the generation matched and the sender is taken, nothing is
    /// sent yet (no lock is held).
    BeforeStartSend,
}

/// TEST ONLY (VEZHA-247): a one-shot gate. The hub parks at the armed step until `release`;
/// `reached` completes once it is parked (both are permits, so the order of the calls is free).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TunnelGate {
    pub(super) reached: Notify,
    pub(super) release: Notify,
}

#[cfg(test)]
impl TunnelGate {
    /// Completes when the hub is parked at the gate.
    pub(crate) async fn reached(&self) {
        self.reached.notified().await;
    }

    /// Lets the parked hub (or the next one to arrive) go on.
    pub(crate) fn release(&self) {
        self.release.notify_one();
    }
}

/// On-demand collection settings received from business-api via NATS.
#[derive(Clone, Default)]
pub(super) struct RemoteOnDemand {
    pub(super) process_entry_limit: i32,
    pub(super) active_features: Vec<i32>,
}
