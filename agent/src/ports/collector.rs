//! The collector port (VEZHA-208 S1): what the sampling loop asks of anything that produces metrics.
//!
//! A [`Collector`] describes itself ([`Collector::describe`]: an id, how often it wants to run, how
//! long it may take, how many series it may emit, on which operating systems it exists, which
//! `CollectionFeature` of the backend switches it on) and produces [`Samples`] when it is asked
//! ([`Collector::collect`]). The native collectors of the agent (cpu, memory, network, disk,
//! filesystem, ssl, web stats, the process, container and service lists) are adapters of this
//! port, and so will be the declarative collectors of S2: a definition and an engine behind the same
//! trait, registered the same way.
//!
//! A collector owns its state (the previous reading of a counter, a cache a background thread
//! fills): `collect` takes `&self`, the state sits behind the collector's own lock. Nothing is
//! process-wide; the guard (`scripts/ci/check-agent-ports.sh`) refuses a static in `ports/`.

use std::time::Duration;

use crate::wire::{
    ContainerInfo, MetricPoint, ProcessEntry, ProcessGroupSample, ProcessWatch, ServiceInfo,
    StreamWebEntry, WebServerDiscovery, WebStatsEntry,
};

/// The default run period of a collector: once a second, the tick of the sampling loop.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(1);
/// The default time a single `collect` may take before the scheduler stops waiting for it.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// The smallest period the scheduler honours (a zero period would run a collector in a loop).
pub const MIN_INTERVAL: Duration = Duration::from_millis(1);

/// An operating system, as the registry tells collectors apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Macos,
    Windows,
    /// Any other `std::env::consts::OS`.
    Other,
}

impl Platform {
    /// The platform this binary runs on (read from `std::env::consts::OS`, no `cfg`).
    pub fn current() -> Self {
        Self::from_os(std::env::consts::OS)
    }

    pub fn from_os(os: &str) -> Self {
        match os {
            "linux" => Self::Linux,
            "macos" => Self::Macos,
            "windows" => Self::Windows,
            _ => Self::Other,
        }
    }
}

/// The set of platforms a collector exists on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Platforms(u8);

// The native collectors exist everywhere (`ALL`); the sets below are for the collectors of S2 onwards (a
// definition that only makes sense on Linux) and for the tests of the registry.
#[allow(dead_code)]
impl Platforms {
    pub const NONE: Platforms = Platforms(0);
    pub const LINUX: Platforms = Platforms(1);
    pub const MACOS: Platforms = Platforms(2);
    pub const WINDOWS: Platforms = Platforms(4);
    pub const OTHER: Platforms = Platforms(8);
    pub const ALL: Platforms = Platforms(15);

    pub const fn union(self, other: Platforms) -> Platforms {
        Platforms(self.0 | other.0)
    }

    pub fn contains(self, platform: Platform) -> bool {
        let bit = match platform {
            Platform::Linux => 1,
            Platform::Macos => 2,
            Platform::Windows => 4,
            Platform::Other => 8,
        };
        self.0 & bit != 0
    }
}

/// What a collector says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorSpec {
    /// Unique in a registry; the name in logs, reports and the enable / disable calls.
    pub id: String,
    /// How often the scheduler runs it (fixed rate: a late run does not move the next one).
    pub interval: Duration,
    /// How long the scheduler waits for one run. A run that takes longer is given up on: its result
    /// is dropped and the collector is not started again before the old run has ended.
    pub timeout: Duration,
    /// Spread of the first run: the collector starts at a deterministic offset (a hash of its id)
    /// in `0..jitter`, so that hundreds of collectors of the same period do not all fire at once.
    /// Zero (the native collectors) = the first run is immediate.
    pub jitter: Duration,
    /// The most series (metric points) one run may emit. `None` = unlimited (the native collectors:
    /// their output is what it always was). A run over the budget is cut to it and reported.
    pub series_budget: Option<usize>,
    /// The platforms the collector exists on; a registry on another platform does not take it.
    pub platforms: Platforms,
    /// The `CollectionFeature` (its wire value) that switches the collector on, or `None` = always
    /// on. An empty feature list from the backend switches every collector on.
    pub feature: Option<i32>,
    /// The collector is switched on and off by the operator's local configuration only (VEZHA-208 S2:
    /// the declarative collectors): `CollectorRegistry::apply_features`, which carries what the backend
    /// asks for, leaves it exactly as it is, so that a `ConfigUpdate` (an empty feature list means
    /// "every collector") can neither start nor stop it. Default deny: such a collector is registered
    /// switched off and runs only after `set_enabled`.
    pub local_only: bool,
}

impl CollectorSpec {
    /// A collector that runs every second, on every platform, with no budget and no jitter, and
    /// that `feature` switches on (the defaults of the native collectors).
    pub fn native(id: &str, feature: Option<i32>) -> Self {
        Self {
            id: id.to_string(),
            interval: DEFAULT_INTERVAL,
            timeout: DEFAULT_TIMEOUT,
            jitter: Duration::ZERO,
            series_budget: None,
            platforms: Platforms::ALL,
            feature,
            local_only: false,
        }
    }
}

/// What a run is told: the tick and the knobs the backend set (top-N, the process entry limit, the
/// watches, the favourite patterns). Owned, so that a run can go to a worker thread.
#[derive(Debug, Clone, Default)]
pub struct CollectCtx {
    /// The tick of the loop (what a declarative collector stamps its series with, S2; the native ones
    /// do not read it).
    #[allow(dead_code)]
    pub seq: u64,
    pub topn: usize,
    pub entry_limit: usize,
    pub watches: Vec<ProcessWatch>,
    pub favorites: Vec<String>,
}

/// What a run produced. The fields are those of the contract's telemetry sample: a collector fills
/// the ones it owns and leaves the rest empty; the scheduler merges the outputs of the collectors
/// in registration order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Samples {
    pub metrics: Vec<MetricPoint>,
    pub process_groups: Vec<ProcessGroupSample>,
    pub process_entries: Vec<ProcessEntry>,
    pub services: Vec<ServiceInfo>,
    pub containers: Vec<ContainerInfo>,
    pub web_stats: Vec<WebStatsEntry>,
    pub stream_web: Vec<StreamWebEntry>,
    pub web_discovery: Option<WebServerDiscovery>,
}

impl Samples {
    /// Only metric points.
    pub fn metrics(metrics: Vec<MetricPoint>) -> Self {
        Self {
            metrics,
            ..Self::default()
        }
    }

    /// Append what `other` holds after what this holds. Lists are concatenated; of two discovery
    /// advertisements the later one wins.
    pub fn merge(&mut self, other: Samples) {
        self.metrics.extend(other.metrics);
        self.process_groups.extend(other.process_groups);
        self.process_entries.extend(other.process_entries);
        self.services.extend(other.services);
        self.containers.extend(other.containers);
        self.web_stats.extend(other.web_stats);
        self.stream_web.extend(other.stream_web);
        if other.web_discovery.is_some() {
            self.web_discovery = other.web_discovery;
        }
    }
}

/// Anything that produces samples. `Send + Sync`: the scheduler runs `collect` on a worker thread
/// and the registry switches collectors on and off from the message loop.
pub trait Collector: Send + Sync {
    fn describe(&self) -> CollectorSpec;

    /// One run. May block (it runs on a worker thread); may be called again only after it returned.
    fn collect(&self, ctx: &CollectCtx) -> Samples;

    /// The registry switched the collector on (a feature the backend asked for appeared in the
    /// list). A collector with a background thread or task starts it here. Idempotent.
    fn on_enable(&self) {}

    /// The registry switched the collector off (the feature left the list, or the stream ended).
    /// Stop what `on_enable` started and drop the caches. Idempotent.
    fn on_disable(&self) {}
}
