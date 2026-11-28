use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::sync::{Arc, OnceLock};

pub struct VezhaMetrics {
    registry: Registry,
    pub connected_agents: Gauge<i64, AtomicI64>,
    pub total_servers: Gauge<i64, AtomicI64>,
    pub total_clusters: Gauge<i64, AtomicI64>,
    pub total_users: Gauge<i64, AtomicI64>,
    /// 1 while the last scrape could read the business database for the gauges above, 0 when it
    /// could not and the gauges are STALE (VEZHA-214). Set to 1 at start: no failure seen yet
    /// (and in the in-memory dev mode there is no database to fail).
    pub db_up: Gauge<i64, AtomicI64>,
    pub unknown_mode_rows: UnknownModeRows,
    /// The verdicts of the forwarded agent client certificate (VEZHA-177).
    pub client_cert: ClientCertOutcomes,
    /// The storage-health gauges of the metrics database and their cache (VEZHA-2 S1).
    pub storage: crate::storage_health::StorageGauges,
}

/// Audit rows that could NOT be written (VEZHA-214): the pool had no connection or the insert
/// failed. Process-wide (one counter for every writer, including the spawned task that writes a
/// typed command line); its running value is in the log line of every failure. It is NOT in the
/// scrape registry on purpose: a process-wide value in `/metrics` would make the recorded
/// snapshots of that route depend on what other tests in the process did.
pub fn audit_write_failures() -> &'static Counter<u64, AtomicU64> {
    static FAILURES: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    FAILURES.get_or_init(Counter::default)
}

// The three counters of the audit retention worker (VEZHA-206). Process-wide and NOT in the scrape
// registry, like `audit_write_failures` and for the same reason (a registry series changes the
// recorded `/metrics` snapshots, and the only per-instance pattern, `IngestModeDrops`, needs a
// handle that the worker has no use for): every log line of the worker carries its own count and
// the running total of its failures and panics.

/// Audit rows deleted by the retention worker, summed over the runs of this process.
pub fn audit_retention_deleted() -> &'static Counter<u64, AtomicU64> {
    static DELETED: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    DELETED.get_or_init(Counter::default)
}

/// Runs of the retention worker that failed (a statement error or timeout, no connection of its
/// own, the due-count failing).
pub fn audit_retention_failures() -> &'static Counter<u64, AtomicU64> {
    static FAILURES: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    FAILURES.get_or_init(Counter::default)
}

/// Panics of the retention worker (its supervisor logged each and started the worker again).
pub fn audit_retention_panics() -> &'static Counter<u64, AtomicU64> {
    static PANICS: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    PANICS.get_or_init(Counter::default)
}

/// `McpCall` audit rows written by this process (VEZHA-25 A5, TL-A3-02: the volume of the MCP audit, which
/// has its own retention of 180 days): one per performed call and one per coalesced refusal. Process-wide and
/// NOT in the scrape registry, like `audit_write_failures` and for the same reason; the owner reads the table.
pub fn mcp_audit_rows_written() -> &'static Counter<u64, AtomicU64> {
    static WRITTEN: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    WRITTEN.get_or_init(Counter::default)
}

/// Why the hub dropped a telemetry sample of a stream whose ingest mode is not Active
/// (VEZHA-160). The label values are this fixed set, so the series stay bounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestDropReason {
    /// the owner's licence of the server is out (`IGNORE_REASON_LICENSE_EXPIRED`)
    LicenseExpired,
    /// the platform paused the server (`IGNORE_REASON_PLATFORM_PAUSED`)
    PlatformPaused,
    /// the stream's address is geo-blocked (`IGNORE_REASON_GEO_BLOCKED`)
    GeoBlocked,
    /// the mode is not Active for any other reason: the server's own Ignore setting, or a reason
    /// this build does not name
    IgnoreMode,
}

impl IngestDropReason {
    /// The value of the `reason` label.
    pub fn label(self) -> &'static str {
        match self {
            Self::LicenseExpired => "license_expired",
            Self::PlatformPaused => "platform_paused",
            Self::GeoBlocked => "geo_blocked",
            Self::IgnoreMode => "ignore_mode",
        }
    }
}

/// `vezha_telemetry_ingest_mode_dropped_total{reason}`: telemetry samples the hub dropped because
/// the ingest mode of their stream was not Active (VEZHA-160). One value per hub, shared with the
/// scrape registry by [`VezhaMetrics::new`] (a clone shares the counts), so a test's hub counts
/// alone and the recorded `/metrics` snapshots show only that hub's own drops.
#[derive(Clone, Default)]
pub struct IngestModeDrops(Family<Vec<(&'static str, &'static str)>, Counter<u64, AtomicU64>>);

impl IngestModeDrops {
    pub fn record(&self, reason: IngestDropReason) {
        self.0
            .get_or_create(&vec![("reason", reason.label())])
            .inc();
    }

    /// The samples dropped so far for `reason`.
    #[cfg(test)]
    pub fn get(&self, reason: IngestDropReason) -> u64 {
        // (a read creates no series: a series that was never counted is not in the scrape)
        self.0
            .get(&vec![("reason", reason.label())])
            .map_or(0, |counter| counter.get())
    }
}

/// `vezha_terminal_audit_unknown_mode_rows_total{policy}`: terminal command rows recorded as typed
/// while the echo mode of the session was unknown under `echo-aware` (an agent that does not report
/// it, Windows, a failed `tcgetattr`; VEZHA-205). One handle per [`VezhaMetrics`], shared with its
/// registry (a clone shares the counts), so a test's state counts alone and a `/metrics` snapshot
/// shows the series only after a row was counted.
#[derive(Clone, Default)]
pub struct UnknownModeRows(Family<Vec<(&'static str, &'static str)>, Counter<u64, AtomicU64>>);

impl UnknownModeRows {
    pub fn record(&self) {
        self.0.get_or_create(&vec![("policy", "echo-aware")]).inc();
    }

    /// The rows counted so far.
    #[cfg(test)]
    pub fn get(&self) -> u64 {
        self.0
            .get(&vec![("policy", "echo-aware")])
            .map_or(0, |counter| counter.get())
    }
}

/// `vezha_agent_client_cert_total{outcome}`: the verdicts of the forwarded client certificate of
/// the agent hellos and renewals (VEZHA-177). The label values are the closed set of
/// `client_cert_header::Outcome`. One handle per [`VezhaMetrics`], shared with its registry; only
/// a process that runs the gRPC servers in `CLIENT_CERT_MODE` other than `off` ever moves it.
/// The second family, `vezha_agent_client_cert_mode{mode}`, is the EFFECTIVE mode of that process
/// (1 for the mode in force, 0 for the other two), so an `enforce` that fell back to `off` is
/// visible; it has no series until a runtime is built on this handle.
#[derive(Clone, Default)]
pub struct ClientCertOutcomes(
    Family<Vec<(&'static str, &'static str)>, Counter<u64, AtomicU64>>,
    Family<Vec<(&'static str, &'static str)>, Gauge<i64, AtomicI64>>,
);

impl ClientCertOutcomes {
    pub fn record(&self, outcome: &'static str) {
        self.0.get_or_create(&vec![("outcome", outcome)]).inc();
    }

    /// Publishes the effective mode: `effective` is 1 and the other two labels are 0.
    pub fn set_mode(&self, effective: &'static str) {
        for mode in ["off", "observe", "enforce"] {
            self.1
                .get_or_create(&vec![("mode", mode)])
                .set(i64::from(mode == effective));
        }
    }

    /// The calls counted for `outcome` so far.
    #[cfg(test)]
    pub fn get(&self, outcome: &'static str) -> u64 {
        self.0
            .get(&vec![("outcome", outcome)])
            .map_or(0, |counter| counter.get())
    }
}

impl VezhaMetrics {
    pub fn new(ingest_mode_drops: IngestModeDrops) -> Arc<Self> {
        let mut registry = Registry::default();

        let connected_agents = Gauge::<i64, AtomicI64>::default();
        let total_servers = Gauge::<i64, AtomicI64>::default();
        let total_clusters = Gauge::<i64, AtomicI64>::default();
        let total_users = Gauge::<i64, AtomicI64>::default();
        let db_up = Gauge::<i64, AtomicI64>::default();
        db_up.set(1);

        registry.register(
            "vezha_connected_agents",
            "Number of currently connected agents",
            connected_agents.clone(),
        );
        registry.register(
            "vezha_total_servers",
            "Total registered servers",
            total_servers.clone(),
        );
        registry.register(
            "vezha_total_clusters",
            "Total clusters",
            total_clusters.clone(),
        );
        registry.register("vezha_total_users", "Total users", total_users.clone());
        registry.register(
            "vezha_db_up",
            "1 when the last scrape could read the business database for the gauges, 0 when they are stale",
            db_up.clone(),
        );
        registry.register(
            "vezha_telemetry_ingest_mode_dropped",
            "Telemetry samples dropped at the hub because the ingest mode of the stream is not Active, by reason",
            ingest_mode_drops.0,
        );
        let unknown_mode_rows = UnknownModeRows::default();
        registry.register(
            "vezha_terminal_audit_unknown_mode_rows",
            "Terminal command rows recorded as typed while the echo mode of the session was unknown (echo-aware policy)",
            unknown_mode_rows.0.clone(),
        );

        let client_cert = ClientCertOutcomes::default();
        registry.register(
            "vezha_agent_client_cert",
            "Verdicts of the client certificate the proxy forwarded for an agent hello or renewal, by outcome (VEZHA-177)",
            client_cert.0.clone(),
        );
        registry.register(
            "vezha_agent_client_cert_mode",
            "The effective CLIENT_CERT_MODE of the process that runs the agent gRPC servers: 1 for the mode in force, 0 for the others (VEZHA-177)",
            client_cert.1.clone(),
        );

        let storage = crate::storage_health::StorageGauges::default();
        storage.register(&mut registry);

        Arc::new(Self {
            client_cert,
            unknown_mode_rows,
            registry,
            connected_agents,
            total_servers,
            total_clusters,
            total_users,
            db_up,
            storage,
        })
    }

    pub fn encode(&self) -> String {
        let mut buffer = String::new();
        encode(&mut buffer, &self.registry).unwrap();
        buffer
    }
}
