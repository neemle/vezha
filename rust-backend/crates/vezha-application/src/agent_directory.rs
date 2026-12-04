//! The agent directory ports (VEZHA-36 O6): what the handlers READ of the agents that are connected to THIS node, and the one thing
//! they ask of them on behalf of a viewer. The sibling of the [`crate::AgentGateway`] (which is how a command or a tunnel REACHES an
//! agent): before O6 the handlers of the HTTP side held the agent hub itself (`state.agent_hub`) and called four of its methods; now
//! they hold these two traits, and the hub stays what it was, the inbound side of the agents (streams, ingest, policy) that the
//! gRPC adapter owns.
//!
//! * [`AgentDirectory`]: the READS. How many agents are connected (the `vezha_connected_agents` gauge), the latest telemetry sample of
//!   an agent (the live-telemetry stream, the services and containers routes, the web-discovery flags of a server), and whether the
//!   stream of a server is ignored for its address (the platform admin's server list).
//! * [`TelemetryViewers`]: the one CONTROL. A live-telemetry stream that asks for the process, service, container or web sections
//!   registers as a viewer of that collector for as long as it runs; the first viewer makes the hub push the agent a configuration that
//!   switches the collector on, the last one leaving switches it off again after a debounce. The hub keeps the counts, the debounce
//!   and the push; the port is the two calls.
//!
//! What the port answers is what the hub answers, and no more:
//!
//! | operation | the hub | a double |
//! |---|---|---|
//! | [`AgentDirectory::connected_count`] | the registrations of the streams on this node (a replacement is not a second one) | the agents connected |
//! | [`AgentDirectory::latest_telemetry`] | the latest sample the stream that owns the registration stored, `None` before the first and after the end of the stream | the same |
//! | [`AgentDirectory::ip_mismatch_ignored`] | the gate of the registered stream is Ignore for the reason IP_MISMATCH | the flag a test set |
//! | [`TelemetryViewers::viewer_joined`] | the count of the feature of the server after the join (the first one pushes the configuration) | the same count |
//! | [`TelemetryViewers::viewer_left`] | the count falls, never below zero; reaching zero pushes the stop after 5 s unless a viewer joins again | the same count |
//!
//! Two decisions of the port (the reasons are in `rust-backend/TESTING.md`, `## VEZHA-36 O6`):
//!
//! * A sample travels as the BYTES of its wire form (`TelemetrySample` of `proto/vezha/v1`), exactly as the cache port carries it:
//!   the application crate knows no protobuf type (it depends on `bytes` and `uuid` only), and the one decoder of a sample is the
//!   backend's, which already decodes the cache's bytes. The hub holds the decoded sample, so the local implementation encodes on read.
//! * A viewer's feature is a CLOSED set ([`OnDemandFeature`]), not the string of the hub: the hub ignores a name it does not know
//!   (returns 0 and registers nothing), and no caller wants that; a name that cannot be spelled cannot be misspelled.

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

/// The collectors that run only while somebody watches (the sections of the live-telemetry stream that the agent does not collect on
/// its own): what a viewer registers for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OnDemandFeature {
    /// The process groups and entries (`includeProcesses`).
    Processes,
    /// The services (`includeServices`).
    Services,
    /// The containers (`includeContainers`).
    Containers,
    /// The access-log tailer and the stream-web collector (`includeWebStats` and `includeStreamWeb` share it).
    WebStats,
}

impl OnDemandFeature {
    /// Every feature, in the order the hub lists them.
    pub const ALL: [OnDemandFeature; 4] = [
        OnDemandFeature::Processes,
        OnDemandFeature::Services,
        OnDemandFeature::Containers,
        OnDemandFeature::WebStats,
    ];

    /// The name the hub knows the feature by (`processes`, `services`, `containers`, `web_stats`).
    pub fn as_str(self) -> &'static str {
        match self {
            OnDemandFeature::Processes => "processes",
            OnDemandFeature::Services => "services",
            OnDemandFeature::Containers => "containers",
            OnDemandFeature::WebStats => "web_stats",
        }
    }

    /// The feature a hub name stands for; any other word (another case, a typo, a feature the hub collects on its own) is `None`.
    pub fn parse(word: &str) -> Option<OnDemandFeature> {
        match word {
            "processes" => Some(OnDemandFeature::Processes),
            "services" => Some(OnDemandFeature::Services),
            "containers" => Some(OnDemandFeature::Containers),
            "web_stats" => Some(OnDemandFeature::WebStats),
            _ => None,
        }
    }
}

/// What the handlers read of the agents connected to this node.
#[async_trait]
pub trait AgentDirectory: Send + Sync {
    /// How many agents are connected to THIS node (the streams the hub holds a registration for: a stream that replaces another
    /// is one agent, not two).
    async fn connected_count(&self) -> usize;

    /// The latest telemetry sample of the agent of `server`, as the bytes of its wire form, when an agent of it is connected to this
    /// node and has sent one. `None` for an agent that has sent nothing yet, for a server nobody holds here and after its stream
    /// ended (the sample is removed with the registration). The caller falls back to the cache for the agents of other nodes
    /// (`CacheStore::latest_telemetry`), which is not this port's business.
    async fn latest_telemetry(&self, server: Uuid) -> Option<Bytes>;

    /// Whether the agent stream of `server` on this node is decided Ignore with the reason IP_MISMATCH right now (the ingest policy
    /// the stream was last told). A server with no stream here is `false`: like the session counts of the gateway it is the view of
    /// THIS node.
    fn ip_mismatch_ignored(&self, server: Uuid) -> bool;
}

/// The presence of the viewers of a live-telemetry stream.
#[async_trait]
pub trait TelemetryViewers: Send + Sync {
    /// A viewer of `feature` of `server` arrived; returns how many viewers of it there are now (at least 1). The first one makes the
    /// agent be told to collect it. For a server with no agent on this node the count still moves (the agent may connect, or it is
    /// on another node and the push travels over the bus: the implementation's business).
    ///
    /// **Cancel safety (VEZHA-36 O6b, F-1 of the O6 QA).** The caller may drop the returned future at any of its await points (a
    /// client that left, a timeout, a panic that unwinds through it), and the future of a join that waits for a slow agent is
    /// exactly such a point. A join that is dropped before it returned is a join that did NOT happen: the count is what it was before
    /// the call, so no viewer is kept that nobody holds a guard for (it would keep the on-demand collector switched on for as long
    /// as the process lives). An implementation that takes the count before it awaits gives it back from the drop of the future,
    /// AT the drop (VEZHA-36 O6c, F-1 of the O6b QA): a viewer that joins right after must not see the count of the join that was
    /// dropped, so only what has to wait (the debounce that switches the collector off again) may be left to a task of the runtime.
    /// The contract suite asserts it (`port_contract_telemetry_viewers`). A caller records a join only once the future has returned.
    async fn viewer_joined(&self, server: Uuid, feature: OnDemandFeature) -> u32;

    /// A viewer of `feature` of `server` left. The count never goes below zero (a leave with no join is a no-op on the count); when
    /// it reaches zero the agent is told to stop collecting after a debounce, unless a viewer joins in the meantime. The port does not
    /// ask a leave to be cancel safe (unlike a join): the caller drives it to the end from a task of its own (the `ViewerGuard` of the
    /// live-telemetry stream spawns it), never from a future that can be dropped. (The hub's own leave is cancel safe since VEZHA-36
    /// O6c: its only wait is for the debounce lock, before the count moves, and the count and the debounce are one step under it.)
    async fn viewer_left(&self, server: Uuid, feature: OnDemandFeature);
}
