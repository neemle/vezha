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
mod hub_config;
mod hub_ingest;
mod hub_publish;
mod hub_registration;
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
