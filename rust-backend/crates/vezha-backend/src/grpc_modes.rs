use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as StdDuration;

use anyhow::{Context, Result};
use futures_util::Stream;
use tokio::sync::{Notify, RwLock, mpsc, oneshot};
use tokio_postgres::Client;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Response, Status};
use tracing::{debug, error, info, warn};
use uuid::Uuid;
#[cfg(test)]
use vezha_domain::policy::{
    GeoDecision, GeoLookup, GeoUndecided, IgnoreReason, IngestMode, IpMismatchPolicy,
};

use crate::datetime::{self, Timestamp};
pub(crate) use crate::enrolment_guard::{EnrolmentGuard, EnrolmentLimits};
use crate::fixed_status::fixed;
use crate::hello_text::{
    AGENT_VERSION_MAX_BYTES, HOSTNAME_MAX_BYTES, OTHER_TEXT_MAX_BYTES, sanitize_hello_text,
    stored_hello_text,
};
use crate::ingest_gate::IngestGate;
use crate::ingress_guard::StreamPermit;
pub(crate) use crate::ingress_guard::{IngressGuard, IngressLimits};
use crate::proto::v1 as grpc;
#[cfg(test)]
use crate::telemetry_ingest::TelemetryIngestStats;
use crate::telemetry_ingest::{Admission, StreamIngest, TelemetryIngestCounters};

mod agent_frames;
mod agent_stream;
mod command_waiter_guard;
use command_waiter_guard::CommandWaiterGuard;
mod enrolment;
pub(crate) use enrolment::*;
mod eviction;
mod hub_commands;
mod hub_ingest;
mod hub_publish;
mod hub_tunnels;
mod hub_types;
pub(crate) mod identity_rotation;
mod nats_dispatch;
pub(crate) use nats_dispatch::*;
mod policy;
mod policy_wire;
mod services;
mod tunnel_guard;
mod util;
#[cfg(test)]
pub(crate) use agent_frames::AgentFrameStats;
use agent_frames::{AgentFrameCounters, LastSeenRefresher, UnconsumedFrame};
pub(crate) use agent_stream::*;
use eviction::*;
pub(crate) use hub_types::*;
use policy::run_policy_loop;
#[cfg(test)]
use policy::{
    GEO_UNDECIDED_TEXT, GeoUndecidedStatus, load_geo_facts, lookup_geo_place, resolve_server_policy,
};
#[cfg(test)]
pub(crate) use policy::{ServerPolicy, compute_license_days, pin_writes_tried, send_policy_update};
pub(crate) use policy::{load_licence_of_server, resolve_hello_policy, settle_hello_pin};
#[cfg(test)]
pub(crate) use policy_probes::*;
use policy_wire::{wire_ignore_reason, wire_ingest_mode, wire_ip_mismatch_policy};
pub(crate) use services::*;
pub(crate) use tunnel_guard::*;
use util::*;

/// The live registration of a server: the stream that owns it and its outbound channel.
struct Registration {
    generation: StreamGeneration,
    tx: AgentTx,
    /// Cancelled when a newer stream evicts this one (see [`StreamRegistration::cancel`]).
    cancel: tokio_util::sync::CancellationToken,
    /// How many sends have been let into the channel after they had to WAIT for room (VEZHA-200):
    /// a slot only frees when the agent's stream takes a message, so a send that waited and got
    /// in is proof that the agent is reading. A send that times out looks at it
    /// ([`AgentHub::send_bounded`]): the channel has "stayed full for the whole bound" only when
    /// no send got in during it.
    progress: Arc<AtomicU64>,
    /// The NATS client the stream's own task was registered with (`register_relaying`), so that
    /// the drop of a stuck stream ([`AgentHub::evict_stuck_stream`]) tells the browser nodes of
    /// its relayed sessions on the SAME client as the stream's own cleanup would. The hub's
    /// `nats_for_config` is set in business-api mode only: in ingress mode (the node that holds
    /// the agents' streams) it is empty, and the `closed` messages of the swept sessions would
    /// be lost (the cleanup that runs after finds nothing left to tell).
    nats: Option<crate::SharedBus>,
}

/// The value of the switch (see [`tunnel_out_requires_owner_from_env`]): only `1` and `true`
/// (any case, surrounding blanks ignored) switch it on.
fn tunnel_out_requires_owner_from(value: Option<&str>) -> bool {
    value.is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

/// The most of a session id a log line shows (an agent names it: it is bounded and quoted).
fn log_session_id(session_id: &str) -> String {
    session_id.chars().take(64).collect()
}

/// The body of the task [`AgentHub::publish_closed`] spawns: publishes the `closed` message of each
/// session, at most [`NATS_SESSIONS_PER_SERVER_MAX`], all within [`TUNNEL_CLOSED_PUBLISH_BOUND`].
async fn publish_closed_batch(
    nats: &crate::SharedBus,
    published: &AtomicU64,
    server_id: Uuid,
    sessions: Vec<String>,
    kind: &'static str,
) {
    let outcome = tokio::time::timeout(TUNNEL_CLOSED_PUBLISH_BOUND, async {
        for session_id in sessions.iter().take(NATS_SESSIONS_PER_SERVER_MAX) {
            if crate::nats_calls::publish_tunnel_out(
                &**nats,
                session_id,
                kind,
                server_id,
                Vec::new(),
            )
            .await
            .is_err()
            {
                return false;
            }
            published.fetch_add(1, Ordering::Relaxed);
        }
        true
    })
    .await;
    match outcome {
        Ok(true) => {}
        // (VEZHA-240 QA: a failed publish was silent; the other way to lose messages is logged)
        Ok(false) => warn!(
            %server_id, sessions = sessions.len(),
            "publishing the closed messages of an ended agent stream failed (NATS connection \
             closed); the browser nodes of the rest give up on their own",
        ),
        Err(_) => warn!(
            %server_id, sessions = sessions.len(),
            bound_secs = TUNNEL_CLOSED_PUBLISH_BOUND.as_secs(),
            "publishing the closed messages of an ended agent stream took too long; the \
             browser nodes of the rest give up on their own",
        ),
    }
}

/// Shared registry for connected agents, telemetry, and command routing.
pub struct AgentHub {
    /// One registration per server: the NEWEST stream. An older stream for the same
    /// server is replaced and no longer routed to (and, unless the flap breaker refuses, evicted:
    /// told `SessionEvicted` and cancelled, VEZHA-175), but it can still end later; only
    /// the stream whose generation is stored here may remove the entry
    /// ([`AgentHub::deregister_if_current`]) or store telemetry ([`AgentHub::store_telemetry`]).
    /// The lock is held only for map operations, never across a send to an agent (see
    /// `AgentHub::sender_of`).
    connections: RwLock<HashMap<Uuid, Registration>>,
    /// Source of [`StreamGeneration`] values; read and advanced only while the
    /// `connections` write lock is held, so generations follow registration order.
    next_generation: AtomicU64,
    latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,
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
    command_waiters: Arc<RwLock<HashMap<String, CommandWaiter>>>,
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
    tunnel_senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,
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
    nats_sessions: RwLock<HashMap<String, NatsSession>>,
    /// The sessions whose browser socket is on THIS node while the agent's stream is on another,
    /// relayed over NATS (VEZHA-149): they have no entry in `tunnel_senders` (the node forwards
    /// bytes), so the dashboard counters would miss every session of a deployment that splits the
    /// browser node from the ingress node. A plain `std::sync::Mutex`, a LEAF: nothing is awaited
    /// and no other lock is taken while it is held ([`RemoteSessionGuard`] removes its own entry).
    remote_sessions: Arc<std::sync::Mutex<HashMap<u64, RemoteSession>>>,
    /// The ids of the entries of `remote_sessions`.
    next_remote_session: AtomicU64,
    /// What the NATS tunnel ownership checks did (VEZHA-174), for tests and operators.
    tunnel_relay: TunnelRelayCounters,
    /// What the ingress validation of agent telemetry dropped (VEZHA-172), process-lifetime.
    telemetry_ingest: TelemetryIngestCounters,
    /// The telemetry samples dropped because their stream was not Active (VEZHA-160), shared with
    /// the `/metrics` registry of the process.
    ingest_mode_drops: crate::metrics::IngestModeDrops,
    /// The recorded ingest mode of the stream that owns each server (VEZHA-160). A server with no
    /// entry, or an entry of another generation, is Active (the streams the hub tests register
    /// by hand). Held only for a lookup, never across an await.
    ingest_gates: std::sync::Mutex<HashMap<Uuid, (StreamGeneration, Arc<IngestGate>)>>,
    /// The frames of the agent streams that nothing consumes, the `last_seen_at` refreshes and
    /// the streams ended by an unreadable message (VEZHA-173), process-lifetime. An `Arc`: the
    /// refresh of a stream is a detached task that counts its own outcome.
    agent_frames: Arc<AgentFrameCounters>,
    /// Whether the consumer of `vezha.tunnel-out.*` refuses messages that name no owner (the
    /// subject of an older ingress node): see [`AgentHub::admit_tunnel_out`].
    tunnel_out_requires_owner: AtomicBool,
    /// Tracks which servers have an active NATS relay.
    nats_relays: RwLock<HashMap<Uuid, tokio_util::sync::CancellationToken>>,
    /// Cached license days-until-expiry per server (updated by policy loop).
    license_days: RwLock<HashMap<Uuid, f64>>,
    /// Per-server viewer counts for on-demand collection features.
    viewer_counts: RwLock<HashMap<Uuid, Arc<ViewerCounts>>>,
    /// Debounce timers for stopping collectors (cancel if viewer reconnects within 5s).
    stop_debounce: RwLock<HashMap<(Uuid, &'static str), tokio_util::sync::CancellationToken>>,
    /// Optional NATS client for config relay in business-api mode.
    nats_for_config: RwLock<Option<crate::SharedBus>>,
    /// Per-server cluster-level enabled collectors (updated by policy loop).
    cluster_collectors: RwLock<HashMap<Uuid, Vec<String>>>,
    /// Per-server on-demand config received from business-api via NATS.
    /// Merged into push_collection_config output on the ingress side.
    remote_on_demand: RwLock<HashMap<Uuid, RemoteOnDemand>>,
    /// The flap breaker's memory: when each server's streams were last evicted (VEZHA-175).
    /// Bounded: at most [`EVICTION_FLAP_MAX`] times per server, expired servers swept.
    eviction_log: Mutex<EvictionLog>,
    /// The bound of the wait for room in a tunnel's channel, in milliseconds (VEZHA-241):
    /// [`TUNNEL_SEND_TIMEOUT`], lowered by tests only.
    tunnel_send_timeout_ms: AtomicU64,
    /// The bound of the wait for room in an AGENT's channel, in milliseconds (VEZHA-200):
    /// [`AGENT_SEND_TIMEOUT`], lowered by tests only.
    agent_send_timeout_ms: AtomicU64,
    /// The bound and the pause of the NATS publishes of the agents' inbound loops (VEZHA-171):
    /// [`NATS_PUBLISH_BOUND`], lowered by tests only.
    nats_publish_gate: PublishGate,
    /// The same for the telemetry `SET` into Redis: [`REDIS_PUBLISH_BOUND`].
    redis_publish_gate: PublishGate,
    redis_publish_failed_log: crate::log_gate::IntervalGate, // one warning per 30 s for a failed telemetry SET (VEZHA-36 O2b)
    /// TEST ONLY (VEZHA-153): how many agent streams have finished their cleanup.
    #[cfg(test)]
    stream_cleanups: AtomicU64,
    /// TEST ONLY (VEZHA-200): when set, the stream task of an agent panics while it handles the
    /// next telemetry sample (the stream-task panic that must still run the cleanup).
    #[cfg(test)]
    panic_on_telemetry: AtomicBool,
    /// TEST ONLY (VEZHA-175): when set, every `store_telemetry` that passed its generation check
    /// parks here until the test notifies it (see [`AgentHub::gate_stores`]).
    #[cfg(test)]
    store_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// TEST ONLY (VEZHA-247): the armed gates of the tunnel steps ([`AgentHub::gate_tunnel_step`]).
    #[cfg(test)]
    tunnel_gates: Mutex<Vec<(TunnelStep, Arc<TunnelGate>)>>,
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
    reached: Notify,
    release: Notify,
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
struct RemoteOnDemand {
    process_entry_limit: i32,
    active_features: Vec<i32>,
}

impl AgentHub {
    pub fn new() -> Arc<Self> {
        Self::with_flap_limit(EVICTION_FLAP_MAX)
    }

    /// A hub whose flap breaker allows `max_evictions` evictions per server per window.
    fn with_flap_limit(max_evictions: usize) -> Arc<Self> {
        Arc::new(Self {
            connections: RwLock::new(HashMap::new()),
            next_generation: AtomicU64::new(0),
            latest_telemetry: RwLock::new(HashMap::new()),
            command_waiters: Arc::new(RwLock::new(HashMap::new())),
            tunnel_senders: Arc::new(RwLock::new(HashMap::new())),
            nats_sessions: RwLock::new(HashMap::new()),
            remote_sessions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_remote_session: AtomicU64::new(0),
            tunnel_relay: TunnelRelayCounters::default(),
            telemetry_ingest: TelemetryIngestCounters::default(),
            ingest_mode_drops: Default::default(),
            ingest_gates: std::sync::Mutex::new(HashMap::new()),
            agent_frames: Arc::new(AgentFrameCounters::default()),
            tunnel_out_requires_owner: AtomicBool::new(tunnel_out_requires_owner_from_env()),
            nats_relays: RwLock::new(HashMap::new()),
            license_days: RwLock::new(HashMap::new()),
            viewer_counts: RwLock::new(HashMap::new()),
            stop_debounce: RwLock::new(HashMap::new()),
            nats_for_config: RwLock::new(None),
            cluster_collectors: RwLock::new(HashMap::new()),
            remote_on_demand: RwLock::new(HashMap::new()),
            eviction_log: Mutex::new(EvictionLog::new(max_evictions)),
            tunnel_send_timeout_ms: AtomicU64::new(
                u64::try_from(TUNNEL_SEND_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            ),
            agent_send_timeout_ms: AtomicU64::new(
                u64::try_from(AGENT_SEND_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            ),
            nats_publish_gate: PublishGate::new(NATS_PUBLISH_BOUND),
            redis_publish_gate: PublishGate::new(REDIS_PUBLISH_BOUND),
            redis_publish_failed_log: nats_dispatch::redis_failed_log_gate(),
            #[cfg(test)]
            stream_cleanups: AtomicU64::new(0),
            #[cfg(test)]
            panic_on_telemetry: AtomicBool::new(false),
            #[cfg(test)]
            store_gate: Mutex::new(None),
            #[cfg(test)]
            tunnel_gates: Mutex::new(Vec::new()),
        })
    }

    /// Get or create viewer counts for a server.
    async fn get_viewer_counts(&self, server_id: Uuid) -> Arc<ViewerCounts> {
        {
            let map = self.viewer_counts.read().await;
            if let Some(counts) = map.get(&server_id) {
                return counts.clone();
            }
        }
        let mut map = self.viewer_counts.write().await;
        map.entry(server_id)
            .or_insert_with(|| Arc::new(ViewerCounts::new()))
            .clone()
    }

    /// Increment viewer count for a feature (`processes`, `containers`, `services` or
    /// `web_stats`; any other name registers nothing and returns 0). Returns the new count.
    pub async fn increment_viewers(
        self: &Arc<Self>,
        server_id: Uuid,
        feature: &'static str,
    ) -> u32 {
        let counts = self.get_viewer_counts(server_id).await;
        let counter = match feature {
            "processes" => &counts.processes,
            "containers" => &counts.containers,
            "services" => &counts.services,
            "web_stats" => &counts.web_stats,
            _ => return 0,
        };
        let new_val = counter.fetch_add(1, Ordering::Relaxed) + 1;

        // Cancel any pending stop debounce for this feature
        {
            let mut debounce = self.stop_debounce.write().await;
            if let Some(token) = debounce.remove(&(server_id, feature)) {
                token.cancel();
            }
        }

        // If this is the first viewer (0→1), send ConfigUpdate immediately
        if new_val == 1 {
            self.push_collection_config(server_id).await;
        }
        new_val
    }

    /// Decrement viewer count for a feature. If count reaches 0,
    /// debounce for 5 seconds before sending ConfigUpdate to stop collector.
    pub async fn decrement_viewers(self: &Arc<Self>, server_id: Uuid, feature: &'static str) {
        let counts = self.get_viewer_counts(server_id).await;
        let counter = match feature {
            "processes" => &counts.processes,
            "containers" => &counts.containers,
            "services" => &counts.services,
            "web_stats" => &counts.web_stats,
            _ => return,
        };
        let prev = counter.fetch_sub(1, Ordering::Relaxed);
        if prev <= 1 {
            // Went to 0 — debounce before stopping
            counter.store(0, Ordering::Relaxed); // clamp to 0
            let hub = self.clone();
            let cancel = tokio_util::sync::CancellationToken::new();
            {
                let mut debounce = self.stop_debounce.write().await;
                if let Some(old) = debounce.insert((server_id, feature), cancel.clone()) {
                    old.cancel();
                }
            }
            let cancel_clone = cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(StdDuration::from_secs(5)) => {
                        // No new viewer in 5s — send config update to stop collector
                        hub.push_collection_config(server_id).await;
                        hub.stop_debounce.write().await.remove(&(server_id, feature));
                    }
                    _ = cancel_clone.cancelled() => {
                        // Cancelled — a new viewer connected, don't stop
                    }
                }
            });
        }
    }

    /// Build and send a ConfigUpdate to the agent with current active collectors
    /// based on cluster config + viewer counts.
    async fn push_collection_config(&self, server_id: Uuid) {
        let counts = self.get_viewer_counts(server_id).await;

        // Start with cluster-level enabled system metrics
        // (cloned out: the read guard must NOT live to the send at the end of this function, which
        // waits for room for up to the bound of `send_bounded` when the agent is stuck, and a
        // waiting writer (`set_cluster_collectors`, run by every server's policy loop) would hold
        // up every later reader behind it: VEZHA-200 QA)
        let cluster_collectors = self
            .cluster_collectors
            .read()
            .await
            .get(&server_id)
            .cloned();

        let mut active: Vec<i32> = Vec::new();

        // Map string collector names to proto enum values
        let name_to_feature = |name: &str| -> Option<i32> {
            match name {
                "cpu" => Some(grpc::CollectionFeature::Cpu as i32),
                "memory" => Some(grpc::CollectionFeature::Memory as i32),
                "disk_io" => Some(grpc::CollectionFeature::DiskIo as i32),
                "network" => Some(grpc::CollectionFeature::Network as i32),
                "filesystem" => Some(grpc::CollectionFeature::Filesystem as i32),
                "ssl" => Some(grpc::CollectionFeature::Ssl as i32),
                "web_stats" => Some(grpc::CollectionFeature::WebStats as i32),
                _ => None,
            }
        };

        if let Some(collectors) = cluster_collectors.filter(|c| !c.is_empty()) {
            // Use cluster-configured metrics only
            for name in collectors {
                if let Some(f) = name_to_feature(&name) {
                    active.push(f);
                }
            }
        } else {
            // No cluster config = enable all system metrics
            active.push(grpc::CollectionFeature::Cpu as i32);
            active.push(grpc::CollectionFeature::Memory as i32);
            active.push(grpc::CollectionFeature::DiskIo as i32);
            active.push(grpc::CollectionFeature::Network as i32);
            active.push(grpc::CollectionFeature::Filesystem as i32);
            active.push(grpc::CollectionFeature::Ssl as i32);
            active.push(grpc::CollectionFeature::WebStats as i32);
        }

        // On-demand features: merge local viewer presence + remote (NATS) on-demand
        let remote = self.remote_on_demand.read().await;
        let remote_cfg = remote.get(&server_id).cloned().unwrap_or_default();
        drop(remote);

        if counts.processes.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Processes as i32))
        {
            active.push(grpc::CollectionFeature::Processes as i32);
        }
        if counts.containers.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Containers as i32))
        {
            active.push(grpc::CollectionFeature::Containers as i32);
        }
        if counts.services.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Services as i32))
        {
            active.push(grpc::CollectionFeature::Services as i32);
        }
        // The web collectors (access-log tailer + Stream Web) are a system collector the cluster
        // policy may list, and also follow the viewers of `includeWebStats` / `includeStreamWeb`
        // (VEZHA-155): on while a viewer holds them, off after the last one, unless the cluster
        // runs them anyway (then they are already in the list: never twice).
        let web_stats = grpc::CollectionFeature::WebStats as i32;
        let web_viewers = counts.web_stats.load(Ordering::Relaxed) > 0
            || remote_cfg.active_features.contains(&web_stats);
        if web_viewers && !active.contains(&web_stats) {
            active.push(web_stats);
        }

        let local_proc = counts.processes.load(Ordering::Relaxed) > 0;
        let proc_limit = if local_proc {
            200
        } else {
            remote_cfg.process_entry_limit
        };
        let config_update = grpc::ServerToAgent {
            payload: Some(grpc::server_to_agent::Payload::ConfigUpdate(
                grpc::ConfigUpdate {
                    metric_config: Some(grpc::MetricConfig {
                        active_collectors: active.clone(),
                        process_entry_limit: proc_limit,
                        ..Default::default()
                    }),
                },
            )),
        };

        // Send via direct gRPC connection (ingress mode)
        // (the sender is cloned out of the lock first: see `sender_of`)
        // (the wait for room is bounded: a stuck agent loses its registration, VEZHA-200; the
        // error is the caller's to ignore, as it always was: the agent gets the next push)
        if let Some((generation, tx)) = self.sender_of(server_id).await {
            let _ = self
                .send_bounded(server_id, generation, &tx, Ok(config_update))
                .await;
        } else {
            // No direct connection — relay via NATS (business-api mode)
            let nats_guard = self.nats_for_config.read().await;
            if let Some(ref nats) = *nats_guard {
                // The ingress node ignores the system collectors of this message (it has the
                // cluster policy itself) and reads only the on-demand ones. This node has no
                // cluster policy, so its default list always names the web collectors: they
                // travel in a field of their own, true only while a viewer of THIS node holds
                // them (VEZHA-155). A node without the field (an older one) reads as no viewer.
                let payload = serde_json::json!({
                    "active_collectors": active,
                    "web_stats_viewers": counts.web_stats.load(Ordering::Relaxed) > 0,
                    "process_entry_limit": proc_limit,
                });
                let _ = crate::nats_calls::publish_config(
                    &**nats,
                    server_id,
                    serde_json::to_vec(&payload).unwrap_or_default(),
                )
                .await;
            }
        }
    }

    /// Store cluster-level enabled collectors for a server.
    pub async fn set_cluster_collectors(&self, server_id: Uuid, collectors: Vec<String>) {
        self.cluster_collectors
            .write()
            .await
            .insert(server_id, collectors);
    }

    /// Set the NATS client for config relay (called during init).
    pub async fn set_nats_for_config(&self, nats: crate::SharedBus) {
        *self.nats_for_config.write().await = Some(nats);
    }

    pub async fn set_license_days(&self, server_id: Uuid, days: f64) {
        self.license_days.write().await.insert(server_id, days);
    }

    pub async fn get_license_days(&self, server_id: Uuid) -> Option<f64> {
        self.license_days.read().await.get(&server_id).copied()
    }

    /// Start a NATS relay for this server if one isn't already running.
    pub async fn ensure_nats_relay(
        self: &Arc<Self>,
        server_id: Uuid,
        nats: Option<crate::SharedBus>,
    ) {
        let mut relays = self.nats_relays.write().await;
        if relays.contains_key(&server_id) {
            return; // already running
        }
        let cancel = tokio_util::sync::CancellationToken::new();
        relays.insert(server_id, cancel.clone());
        drop(relays);

        let hub = self.clone();
        tokio::spawn(async move {
            run_nats_command_listener(nats, hub.clone(), server_id, cancel).await;
            hub.nats_relays.write().await.remove(&server_id);
            info!(%server_id, "NATS relay fully removed");
        });
    }

    /// Stop the NATS relay for a server (only when truly removing).
    #[allow(dead_code)] // kept for future server-delete cleanup path
    pub async fn stop_nats_relay(&self, server_id: Uuid) {
        if let Some(cancel) = self.nats_relays.write().await.remove(&server_id) {
            cancel.cancel();
        }
    }
}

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
    fn notify_replaced_stream(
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
    async fn end_registration(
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
    fn publish_end_message(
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
    /// TEST ONLY (VEZHA-175): a hub whose flap breaker allows `max` evictions per window
    /// (`usize::MAX`: the breaker is off).
    #[cfg(test)]
    pub(crate) fn new_with_flap_limit(max: usize) -> Arc<Self> {
        Self::with_flap_limit(max)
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

#[derive(Clone)]
pub struct GrpcRuntimeState {
    business_db: crate::PgPool,
    pub agent_hub: Arc<AgentHub>,
    geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    cache: crate::SharedCache, // ONE per process (VEZHA-36 O2b): `cache_from_env`, or the `AppState` ports' for the embedded ingress
    nats_client: Option<crate::SharedBus>,
    /// Lazily-loaded internal CA. Populated on first `mint_cert` call
    /// (the enrollment server is the only place that needs it).
    /// Wrapped in OnceCell+Mutex so we serialise the first lookup
    /// across concurrent enrollers without taking a global lock on
    /// the steady-state path.
    ca: Arc<tokio::sync::OnceCell<Arc<crate::ca::CaMaterial>>>,
    /// The lock-out protection of the enrolment codes (VEZHA-230): the cooldown of a locked
    /// code and the per-peer failure limit. The defaults until `with_enrolment_guard`.
    enrolment_guard: Arc<EnrolmentGuard>,
    /// The hello deadline and the per-peer stream limits of the agent ingress (VEZHA-170). The
    /// defaults until `with_ingress_guard`.
    ingress_guard: Arc<IngressGuard>,
    /// How long the database part of an unauthenticated enrolment call may take in all
    /// (`ENROLMENT_DB_CALL_TIMEOUT`, VEZHA-251).
    db_call_limit: StdDuration,
    /// The nonces of the hellos whose identity proof verified (VEZHA-159): per process, like the
    /// hub; one hello is admitted once per window.
    hello_replay: Arc<crate::nonce_cache::ReplayGuard>,
    /// The reverse proxies whose `X-Forwarded-For` the ingress believes when it decides which
    /// address a hello comes from (`TRUSTED_PROXY_CIDRS`, VEZHA-161). The default set until
    /// `with_trusted_proxies`.
    trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
    /// The forwarded client certificate as a second factor (`CLIENT_CERT_MODE`, VEZHA-177): `off`
    /// until `with_client_cert`.
    client_cert: Arc<crate::client_cert_header::ClientCertRuntime>,
}

/// The bound of the database part of `JoinWithOtp`, `ReconnectWithOtp` and `MintCert` (VEZHA-251
/// QA): a connection that is up and was answered at startup but whose every statement stalls (a
/// database or network that drops packets: the socket stays open, `is_closed()` stays false)
/// used to hold such a call for as long as the caller waited (10-40 s and more were seen), the
/// pool's connect bounds being of no help once a connection exists. Every statement of these
/// calls is one keyed statement answered in milliseconds (the CA's first seeding is the
/// longest); 15 s is far above that (the agent has no bound of its own on these calls). A server-side
/// `SET statement_timeout` was NOT used: the connection is the one shared request connection of
/// the whole backend (audit exports, reports and aggregates run on it, and a bound for those is
/// not this ticket's to choose), and a server that has stopped answering never enforces it. When
/// the bound runs out the call ends with the same fixed `Internal` text as any other database
/// failure, and the connection it was waiting on is not handed out again (`PgPool::mark_stalled`),
/// so the next call reconnects. The owner may change it here (one place).
#[cfg(not(test))]
const ENROLMENT_DB_CALL_TIMEOUT: StdDuration = StdDuration::from_secs(15);
/// No shorter than the connect bound in a test process (CPU load of the database tier); the
/// bound is tested with its own value (`GrpcRuntimeState::with_db_call_limit`) and the production
/// value is pinned by a source check.
#[cfg(test)]
const ENROLMENT_DB_CALL_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// The body of [`GrpcRuntimeState::within_db_bound`], on any pool and with any bound: the 30 s
/// policy refresh of a live agent stream uses it too (VEZHA-173 TL: a tick whose statements are
/// swallowed ends at the bound, the stream goes on). Out of time the step's future is dropped,
/// the connection it last used is condemned and the answer is the fixed `Internal` text.
async fn within_db_bound_on<T>(
    pool: &crate::PgPool,
    limit: StdDuration,
    step: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    // the scope knows the step's deadline: a connection the step's future drops when the bound
    // runs out is closed, not put back in the pool (`PgConn::drop`), and the one it asked last is
    // the one reported below
    let scope = crate::pg_pool::TickScope::within(limit);
    let bounded = crate::TICK_CONNECTION.scope(scope.clone(), step);
    match tokio::time::timeout(limit, bounded).await {
        Ok(answer) => answer,
        Err(_elapsed) => {
            let asked = scope.asked();
            if asked != 0 && pool.mark_stalled(asked) {
                error!(
                    bound = ?limit,
                    "grpc: the database did not answer a bounded statement (an enrolment call or a policy refresh) within its bound; the connection is replaced"
                );
            } else {
                debug!(
                    bound = ?limit,
                    "grpc: bounded database step out of time (connection already condemned or none handed out)"
                );
            }
            Err(fixed(Code::Internal, "[0x000C0001] database unavailable"))
        }
    }
}

#[derive(Clone)]
struct BootstrapSession {
    server_id: Uuid,
    expires_at: Timestamp,
}

impl GrpcRuntimeState {
    pub fn new(
        business_db: crate::PgPool,
        agent_hub: Arc<AgentHub>,
        geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
        cache: crate::SharedCache,
        nats_client: Option<crate::SharedBus>,
    ) -> Self {
        let hello_replay = Arc::new(crate::nonce_cache::ReplayGuard::new(cache.clone()));
        Self {
            business_db,
            agent_hub,
            geoip_reader,
            cache,
            nats_client,
            ca: Arc::new(tokio::sync::OnceCell::new()),
            enrolment_guard: Arc::new(EnrolmentGuard::new(EnrolmentLimits::default(), 0)),
            ingress_guard: Arc::new(IngressGuard::new(IngressLimits::default(), 0)),
            db_call_limit: ENROLMENT_DB_CALL_TIMEOUT,
            hello_replay,
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
            client_cert: Arc::new(crate::client_cert_header::ClientCertRuntime::off()),
        }
    }

    /// This runtime with the given forwarded-certificate settings (`CLIENT_CERT_MODE`,
    /// VEZHA-177): the processes build it from the environment once at start, the tests give
    /// literals and a counter of their own.
    pub(crate) fn with_client_cert(
        mut self,
        client_cert: Arc<crate::client_cert_header::ClientCertRuntime>,
    ) -> Self {
        self.client_cert = client_cert;
        self
    }

    /// The same settings counting into the counter of the scrape registry (the ingress embedded in
    /// the API process: the standalone `MODE=ingress` and `MODE=enrollment` have no scrape).
    pub(crate) fn with_client_cert_outcomes(
        mut self,
        outcomes: crate::metrics::ClientCertOutcomes,
    ) -> Self {
        let config = self.client_cert.config().clone();
        self.client_cert = Arc::new(crate::client_cert_header::ClientCertRuntime::new(
            config, outcomes,
        ));
        self
    }

    /// The headers of a call, when the forwarded certificate is to be looked at (`observe` or
    /// `enforce`); `None` in `off`: nothing is read, nothing is copied.
    fn client_cert_headers(
        &self,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Option<axum::http::HeaderMap> {
        (self.client_cert.mode() != crate::client_cert_header::ClientCertMode::Off)
            .then(|| metadata.clone().into_headers())
    }

    /// The forwarded-certificate check of one call that names `server_id` (VEZHA-177): the outcome
    /// is counted and logged; `false` only in `enforce` for an outcome that is not `ok` (the caller
    /// answers with the uniform refusal). A failing database or CA lookup is `false` in `enforce`
    /// (fail closed) and counts nothing in `observe`. `serial_hex` is the serial of the certificate
    /// that was presented when it verified as a certificate of the server (an `ok` or a `revoked`).
    async fn client_cert_admits(
        &self,
        db: &tokio_postgres::Client,
        headers: &axum::http::HeaderMap,
        server_id: Uuid,
        call: &str,
    ) -> crate::client_cert_header::CertCheck {
        use crate::client_cert_header as cch;
        let enforcing = self.client_cert.enforcing();
        let Ok(ca) = self.ca().await else {
            return cch::CertCheck::new(!enforcing, None);
        };
        let verified = cch::inspect(
            headers,
            self.client_cert.config(),
            &ca.cert_pem,
            server_id,
            datetime::unix_now(),
        );
        let revoked = match &verified {
            Ok(found) => match cch::is_revoked(db, &found.serial_hex).await {
                Ok(revoked) => revoked,
                Err(err) => {
                    error!(%server_id, error = %crate::error_chain(&err), "client certificate: revocation lookup failed");
                    return cch::CertCheck::new(!enforcing, None);
                }
            },
            Err(_) => false,
        };
        let reason = verified.as_ref().err().map_or("", |(_, word)| *word);
        let reason = if revoked { "serial is revoked" } else { reason };
        let serial_hex = verified.as_ref().ok().map(|found| found.serial_hex.clone());
        let outcome = cch::finish(verified, revoked);
        self.client_cert.record(server_id, outcome, reason, call);
        cch::CertCheck::new(!(enforcing && !outcome.is_ok()), serial_hex)
    }

    /// This runtime with the given trusted-proxy set (`TRUSTED_PROXY_CIDRS`, VEZHA-161): the
    /// processes read it from the environment once at start, the tests give literals.
    pub(crate) fn with_trusted_proxies(
        mut self,
        trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    /// TEST-ONLY: the trusted-proxy set this runtime places a hello by (the wiring tests of
    /// `main.rs` read what the process builder put there).
    #[cfg(test)]
    pub(crate) fn trusted_proxies(&self) -> &crate::client_ip::TrustedProxies {
        &self.trusted_proxies
    }

    /// TEST-ONLY: this runtime with a bound of its own for the database part of an
    /// unauthenticated enrolment call (VEZHA-251).
    #[cfg(test)]
    pub(crate) fn with_db_call_limit(mut self, limit: StdDuration) -> Self {
        self.db_call_limit = limit;
        self
    }

    /// Runs the database part of an unauthenticated enrolment call (`step`) for at most
    /// `ENROLMENT_DB_CALL_TIMEOUT` (VEZHA-251 QA). Out of time, the call ends with the fixed
    /// `Internal` text of every database failure, the step's future is dropped (every statement
    /// of these calls is one atomic statement, none leaves a transaction open on the shared
    /// connection) and the connection the step last used is not handed out again
    /// (`PgPool::mark_stalled`; nothing is condemned when the step never got one, and a
    /// connection that has been replaced since is not blamed). One `ERROR` per stalled
    /// connection, not one per call.
    async fn within_db_bound<T>(
        &self,
        step: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        within_db_bound_on(&self.business_db, self.db_call_limit, step).await
    }

    /// This runtime with the given ingress protection (`MODE=ingress` builds it from the
    /// environment; the tests from literals).
    pub(crate) fn with_ingress_guard(mut self, guard: Arc<IngressGuard>) -> Self {
        self.ingress_guard = guard;
        self
    }

    /// The memory of the hello nonces (VEZHA-159).
    #[cfg(test)]
    pub(crate) fn hello_replay(&self) -> &crate::nonce_cache::ReplayGuard {
        &self.hello_replay
    }

    /// This runtime with the given enrolment lock-out protection (`MODE=enrollment` builds it
    /// from the environment; the tests from literals).
    pub(crate) fn with_enrolment_guard(mut self, guard: Arc<EnrolmentGuard>) -> Self {
        self.enrolment_guard = guard;
        self
    }

    /// Get (or initialise on first call) the cached internal CA.
    /// Backs the `mint_cert` enrollment RPC (TASK-039-A).
    async fn ca(&self) -> Result<Arc<crate::ca::CaMaterial>, Status> {
        self.ca
            .get_or_try_init(|| async {
                let db = self.db().await?;
                crate::ca::ensure_ca_credentials(&db)
                    .await
                    .map(Arc::new)
                    .map_err(|e| {
                        error!(error = %crate::error_chain(e.as_ref()), "ensure_ca_credentials failed");
                        fixed(Code::Internal, "[0x000C0010] CA initialisation failed")
                    })
            })
            .await
            .cloned()
    }

    /// Get a working DB client, reconnecting transparently if needed.
    ///
    /// The caller of every unauthenticated gRPC method (Enrollment, the AgentControl handshake)
    /// gets a FIXED text: the pool's error is logged here and never put in the status (VEZHA-182;
    /// the `Debug` of the error used to be the answer). Same pattern as `db_status`.
    async fn db(&self) -> Result<crate::PgConn, Status> {
        self.business_db
            .get_as(crate::CallerClass::Unauthenticated)
            .await
            .map_err(|err| {
                // One line per hold-off window with the count of those held back (VEZHA-251): a
                // database that does not answer turns every call away, and each used to log.
                match self.business_db.admit_unavailable_log() {
                    Some(0) => error!(?err, "grpc: business database unavailable"),
                    Some(held_back) => {
                        error!(?err, held_back, "grpc: business database unavailable");
                    }
                    None => {}
                }
                fixed(Code::Internal, "[0x000C0001] database unavailable")
            })
    }

    /// Issues a bootstrap token for `server_id` and stores ONLY its SHA-256 (VEZHA-168): one
    /// statement that inserts the row (`expires_at` is the DATABASE's `now()` plus
    /// `BOOTSTRAP_TOKEN_TTL_MINUTES`) and deletes the server's expired rows. The token itself is
    /// returned to the caller and is nowhere else (not in the table, not in a log). A failing
    /// statement is the fixed database failure; the callers are the bounded enrolment calls
    /// (`within_db_bound`), which already own the time limit.
    async fn issue_bootstrap_token(&self, server_id: Uuid) -> Result<String, Status> {
        let token = format!("{}:{}", server_id, Uuid::new_v4().as_simple());
        let hash = bootstrap_token_hash(&token);
        let db = self.db().await?;
        db.execute(
            "WITH cleanup AS ( \
               DELETE FROM bootstrap_tokens WHERE server_id = $2 AND expires_at <= now() \
               RETURNING 1 \
             ) \
             INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) \
             VALUES ($1, $2, now() + make_interval(mins => $3))",
            &[&hash, &server_id, &BOOTSTRAP_TOKEN_TTL_MINUTES],
        )
        .await
        .map_err(db_status)?;
        Ok(token)
    }

    /// TEST ONLY (VEZHA-49): moves every outstanding bootstrap token `by` closer to its expiry,
    /// because the lifetime is read from the database clock (VEZHA-168: the rows are rewritten).
    /// Compiled only for tests; no production caller.
    #[cfg(test)]
    pub(crate) async fn age_bootstrap_tokens(&self, by: StdDuration) {
        let db = self.db().await.expect("a connection to age the tokens");
        db.execute(
            "UPDATE bootstrap_tokens SET expires_at = expires_at - make_interval(secs => $1)",
            &[&(by.as_secs_f64())],
        )
        .await
        .expect("age the bootstrap tokens");
    }

    /// TAKES the token: ONE statement, `DELETE ... WHERE token_hash AND server_id AND expires_at >
    /// now() RETURNING`, so of any number of calls (on this process or any other replica) that
    /// present it at once exactly one gets the session, and the expiry is the database's clock
    /// (VEZHA-168). That call, and only it, may [`GrpcRuntimeState::restore_bootstrap_token`] it
    /// when the database work it guards fails (VEZHA-252). An unknown, mistyped, other server's or
    /// expired token is `None` (an expired row is left to the next issue for its server and to the
    /// cascade of the server's deletion). A token that is not even of the form the issue makes
    /// (`<server id>:<secret>`) is refused without touching the database. A database failure is
    /// the fixed status: the statement either ran (the token is spent, as when its answer is lost)
    /// or did not (the token is untouched).
    async fn consume_bootstrap_token(
        &self,
        token: &str,
    ) -> Result<Option<BootstrapSession>, Status> {
        let Some(server_id) = bootstrap_token_server(token) else {
            return Ok(None);
        };
        let hash = bootstrap_token_hash(token);
        self.within_db_bound(async {
            let db = self.db().await?;
            let row = db
                .query_opt(
                    "DELETE FROM bootstrap_tokens \
                     WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() \
                     RETURNING server_id, expires_at",
                    &[&hash, &server_id],
                )
                .await
                .map_err(db_status)?;
            Ok(row.map(|row| BootstrapSession {
                server_id: row.get("server_id"),
                expires_at: row.get("expires_at"),
            }))
        })
        .await
    }

    /// Puts back a token that [`GrpcRuntimeState::consume_bootstrap_token`] took and whose use
    /// failed on the database (VEZHA-252: an outage must not cost the agent its token). ONE
    /// statement, compare-and-restore: the row comes back with its ORIGINAL `expires_at` (the
    /// lifetime is not extended), only while that is still in the future by the database's clock
    /// (an expired token is not resurrected), and a row that is present is never overwritten
    /// (`ON CONFLICT DO NOTHING`; the taker is the only one that can hold this token). Best
    /// effort, as it always was: when the database is still down the token stays spent, and the
    /// agent enrols again. Run by the failure path of `MintCert` and, on a task, by the drop guard
    /// ([`TakenToken`]).
    async fn restore_bootstrap_token(&self, token: &str, session: &BootstrapSession) {
        let hash = bootstrap_token_hash(token);
        let restored = self
            .within_db_bound(async {
                let db = self.db().await?;
                db.execute(
                    "INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) \
                     SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz > now() \
                     ON CONFLICT (token_hash) DO NOTHING",
                    &[&hash, &session.server_id, &session.expires_at],
                )
                .await
                .map_err(db_status)
            })
            .await;
        if let Err(err) = restored {
            warn!(
                server_id = %session.server_id,
                code = ?err.code(),
                "grpc: a bootstrap token could not be given back (database failure); it stays spent",
            );
        }
    }
}

/// The lifetime of a bootstrap token, in minutes (unchanged by VEZHA-168; counted on the database
/// clock now).
const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 30;

/// TEST ONLY: a token of the form the issue makes that was never issued (no row), for the tests of
/// a database that is down: the take is the first thing that fails there.
#[cfg(test)]
pub(crate) fn unissued_bootstrap_token() -> String {
    format!("{}:{}", Uuid::new_v4(), Uuid::new_v4().as_simple())
}

/// What the table stores of a bootstrap token: its SHA-256 (VEZHA-168). The token is 128 random
/// bits behind the server id, so a plain hash needs no salt; a read of the table (a backup, a
/// replica, an operator) yields nothing that can be presented to `MintCert`.
fn bootstrap_token_hash(token: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The server id a token names (`<server id>:<secret>`, the form `issue_bootstrap_token` makes):
/// the take is keyed by it, so a token that does not carry one cannot be valid.
fn bootstrap_token_server(token: &str) -> Option<Uuid> {
    let (server, _secret) = token.split_once(':')?;
    Uuid::parse_str(server).ok()
}

/// The bootstrap token a `MintCert` took (VEZHA-252). While `on_drop` is set, a call that is
/// DROPPED (its caller went away, the connection was lost) puts the token back: it has not
/// reached the statement that stores the identity secret, so nothing was handed out and nothing
/// stored. The call clears it before that statement (`secret_may_be_stored`): from then on a drop
/// leaves the token spent, because whether the secret was stored is not known. The put-back is
/// the same compare-and-restore as for a failed call (absent row, original expiry), on a task
/// (a drop cannot wait for the database).
struct TakenToken {
    state: GrpcRuntimeState,
    token: String,
    session: Option<BootstrapSession>,
    on_drop: bool,
}

impl TakenToken {
    fn secret_may_be_stored(&mut self) {
        self.on_drop = false;
    }

    /// The token stays spent (a mint, or an answer that says it cannot be used).
    fn spent(&mut self) {
        self.session = None;
    }

    /// The call failed on the database: the token goes back now, and only once.
    async fn give_back(&mut self) {
        if let Some(session) = self.session.take() {
            self.state
                .restore_bootstrap_token(&self.token, &session)
                .await;
        }
    }
}

impl Drop for TakenToken {
    fn drop(&mut self) {
        let Some(session) = self.session.take().filter(|_| self.on_drop) else {
            return;
        };
        let (state, token) = (self.state.clone(), std::mem::take(&mut self.token));
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { state.restore_bootstrap_token(&token, &session).await });
        }
    }
}

/// What becomes of the bootstrap token of a `MintCert` that failed after it took the token
/// (VEZHA-252).
enum TokenFate {
    /// The failure is the database's (or the CA's seeding in it): the token goes back, the
    /// agent retries with it.
    Restored,
    /// The answer says the token cannot be used (its owner is out, its server is gone) or the
    /// certificate could not be signed: the token stays spent, as it always did.
    Spent,
}

// (TASK-039-A) The hardcoded DEV_CLIENT_CERT_PEM / DEV_CLIENT_KEY_PEM
// / DEV_CA_CERT_PEM constants were removed in v1.11.25. Agent client
// certificates are now signed by an internal CA persisted in the
// `ca_credentials` table — see `crate::ca`. The CA private key never
// leaves the backend's DB; per-agent certs are minted on demand
// inside the `mint_cert` enrollment RPC.
#[cfg(test)]
mod ip_resolution_tests;

#[cfg(test)]
mod db_outage_tests;

#[cfg(test)]
mod enrolment_retry_tests;

#[cfg(test)]
mod pool_cooldown_tests;

#[cfg(test)]
mod nats_auth_handler_tests;

#[cfg(test)]
mod tunnel_consumer_tests;

#[cfg(test)]
mod tunnel_closed_tests;

#[cfg(test)]
mod tunnel_end_tests;

#[cfg(test)]
mod tunnel_generation_tests;

#[cfg(test)]
mod input_mode_tests;

#[cfg(test)]
mod tunnel_out_ownership_tests;

#[cfg(test)]
pub(crate) mod tunnel_out_qa_tests;

#[cfg(test)]
mod agent_frames_tests;

#[cfg(test)]
mod hello_refusal_tests;

#[cfg(test)]
mod policy_loop_bound_tests;

#[cfg(test)]
mod identity_rotation_sweep_tests;

#[cfg(test)]
mod message_limits_tests;

#[cfg(test)]
mod command_waiter_tests;

#[cfg(test)]
mod mint_token_tests;

#[cfg(test)]
mod ingest_gate_binding_tests;

#[cfg(test)]
mod stream_cleanup_order_tests;

#[cfg(test)]
mod client_cert_tests;

#[cfg(test)]
mod mcp_capabilities_tests;

#[cfg(test)]
mod policy_probes;

#[cfg(test)]
mod policy_wire_tests;

/// Test seam (VEZHA-176 QA): counts, per thread, the proof computations and comparisons of
/// [`check_identity_proof`] and remembers the key of the last computation, so that a test can
/// assert that every refusal branch did the work and used a key, instead of reading the source.
#[cfg(test)]
pub(crate) mod proof_work {
    use std::cell::RefCell;

    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    pub(crate) struct ProofWork {
        pub(crate) macs: u32,
        pub(crate) compares: u32,
        pub(crate) last_key: Vec<u8>,
    }

    thread_local! {
        static WORK: RefCell<ProofWork> = RefCell::new(ProofWork::default());
    }

    pub(super) fn record_mac(key: &[u8]) {
        WORK.with(|w| {
            let mut w = w.borrow_mut();
            w.macs += 1;
            w.last_key = key.to_vec();
        });
    }

    pub(super) fn record_compare() {
        WORK.with(|w| w.borrow_mut().compares += 1);
    }

    /// The work done on this thread since the last call (and resets it).
    pub(crate) fn take() -> ProofWork {
        WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))
    }
}
