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
    /// The MCP module's series (VEZHA-25, TL-V25-04): none until MCP counts something.
    pub mcp: McpMetrics,
    /// What the event bus counted (VEZHA-36 O1b, F3 of the O1a QA): registered only when the process HAS a NATS bus.
    pub nats: NatsMetrics,
}

/// The counters of the NATS adapter as `/metrics` series (VEZHA-36 O1b). They are NOT registered when the deployment has no NATS bus
/// (`NATS_URL` unset): that scrape is the one of before O1b, headers included. With a bus they are read from the adapter at each
/// scrape ([`NatsMetrics::refresh`]) and stored into the registry's counters, so the series are the adapter's own running totals:
///
/// * `vezha_nats_skipped_malformed_total`: messages whose subject or reply subject the port cannot represent (a peer published to
///   `x.a.>`), skipped;
/// * `vezha_nats_dropped_unopened_total`: messages of a sealed subject that did not open (unsigned, bad MAC, stale, replayed);
/// * `vezha_nats_slow_consumer_total`: events of a subscription that lost messages because its channel was full;
/// * `vezha_nats_publish_dropped_down_total`: publishes and requests refused at once because the bus was not connected (F3 of the O1b QA).
#[derive(Clone, Default)]
pub struct NatsMetrics {
    source: Option<NatsTotalsSource>,
    skipped_malformed: Counter<u64, AtomicU64>,
    dropped_unopened: Counter<u64, AtomicU64>,
    slow_consumers: Counter<u64, AtomicU64>,
    publish_dropped_down: Counter<u64, AtomicU64>,
}

/// The totals of the NATS bus at one moment (what the scrape stores into the series).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatsTotals {
    pub skipped_malformed: u64,
    pub dropped_unopened: u64,
    pub slow_consumers: u64,
    pub publish_dropped_down: u64,
}

/// Where the totals come from: a closure the composition root builds over the adapter (this module may not name an adapter crate: the
/// arch layers), `None` for a deployment without a NATS bus.
pub type NatsTotalsSource = Arc<dyn Fn() -> NatsTotals + Send + Sync>;

impl NatsMetrics {
    fn with_source(source: Option<NatsTotalsSource>) -> Self {
        Self {
            source,
            ..Self::default()
        }
    }

    fn register(&self, registry: &mut Registry) {
        if self.source.is_none() {
            return;
        }
        registry.register(
            "vezha_nats_skipped_malformed",
            "NATS messages skipped because their subject is not one the event bus can represent",
            self.skipped_malformed.clone(),
        );
        registry.register(
            "vezha_nats_dropped_unopened",
            "NATS messages of a sealed subject dropped because they did not open (unsigned, bad signature, stale, replayed)",
            self.dropped_unopened.clone(),
        );
        registry.register(
            "vezha_nats_slow_consumer",
            "Slow-consumer events of the NATS subscriptions: a subscription's channel was full and messages were dropped",
            self.slow_consumers.clone(),
        );
        registry.register(
            "vezha_nats_publish_dropped_down",
            "NATS publishes and requests refused at once because the event bus was not connected to the server (nothing was queued)",
            self.publish_dropped_down.clone(),
        );
    }

    /// Stores the adapter's running totals into the series (called by the scrape before it encodes).
    pub fn refresh(&self) {
        if let Some(source) = &self.source {
            let counters = source();
            self.skipped_malformed.inner().store(
                counters.skipped_malformed,
                std::sync::atomic::Ordering::Relaxed,
            );
            self.dropped_unopened.inner().store(
                counters.dropped_unopened,
                std::sync::atomic::Ordering::Relaxed,
            );
            self.slow_consumers.inner().store(
                counters.slow_consumers,
                std::sync::atomic::Ordering::Relaxed,
            );
            self.publish_dropped_down.inner().store(
                counters.publish_dropped_down,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    }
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

/// Audit rows lost because the audit pool could not give a connection (VEZHA-29 S-RAW-13b, QF-2 of the S-RAW-13 QA): the pool was
/// exhausted for the whole acquire bound, the database could not be dialled, or the pool's connect hold-off was running. A subset of
/// [`audit_write_failures`] (every such row is counted there too), told apart because it is the symptom of a pool that is too small for
/// the load and not of a statement that failed. Process-wide and NOT in the scrape registry, for the same reason as `audit_write_failures`;
/// the running value is the `unavailable_total` of the ERROR line of the lost row, so a rate is the difference of two lines.
pub fn audit_write_pool_unavailable() -> &'static Counter<u64, AtomicU64> {
    static UNAVAILABLE: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    UNAVAILABLE.get_or_init(Counter::default)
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
/// NOT in the scrape registry, like `audit_write_failures` and for the same reason; the same count, by
/// status, is `vezha_mcp_audit_rows_total` of [`McpMetrics`] (TL-V25-04), which a state owns.
pub fn mcp_audit_rows_written() -> &'static Counter<u64, AtomicU64> {
    static WRITTEN: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    WRITTEN.get_or_init(Counter::default)
}

type LabelSet = Vec<(&'static str, &'static str)>;

/// The metrics of the MCP module (VEZHA-25, TL-V25-04). One handle per [`VezhaMetrics`], shared with its
/// scrape registry (a clone shares the counts), like [`UnknownModeRows`]: a state counts alone, so the
/// recorded `/metrics` snapshots do not depend on what another test did, and every series is a family
/// that has none until something is counted, so a deployment with `MCP_ENABLED` unset exports no
/// `vezha_mcp_*` line at all. Names and labels are fixed sets (no token, no path, no server, no cluster:
/// the label values below are the whole vocabulary), so the series stay bounded and hold no secret.
///
/// * `vezha_mcp_calls_total{outcome}`: tool calls by how they ended: `ok`, `denied`, `error` (performed or
///   refused by the rules) and `limited` (refused by the daily ceiling);
/// * `vezha_mcp_refusals_total{cause}`: requests and calls answered 429, by cause: `brake` (a credential
///   the process has not seen valid, braked per source or per process), `token_rate` (the token's own
///   calls a minute), `byte_budget` (its bytes an hour), `daily_ceiling` (its cluster's calls a day);
/// * `vezha_mcp_audit_rows_total{status}`: `McpCall` rows written, by the status they were written with
///   (`started` is the intent row of a performed call);
/// * `vezha_mcp_denials_coalesced_total`: refused calls whose row was NOT written because the token had
///   one in the last minute (the count still goes on the next row);
/// * `vezha_mcp_calls_unfinished`: rows of calls still `started` after 5 minutes (outcome unknown), read at
///   the scrape; set only while MCP is on;
/// * `vezha_mcp_unfinished_read_errors_total`: readings of that gauge that failed (the statement ran out of its
///   2 second `statement_timeout`, the database refused, no connection); the gauge keeps its last value;
/// * `vezha_mcp_retention_run_seconds` and `vezha_mcp_retention_deleted_total`: the last run of the
///   audit retention on the `Mcp` rows (its duration, and the rows it removed, summed), set by the worker of
///   the process that runs it.
#[derive(Clone, Debug, Default)]
pub struct McpMetrics {
    calls: Family<LabelSet, Counter<u64, AtomicU64>>,
    refusals: Family<LabelSet, Counter<u64, AtomicU64>>,
    audit_rows: Family<LabelSet, Counter<u64, AtomicU64>>,
    // (not families: they have no label; they are registered only while MCP is on, see `new_with_mcp`)
    coalesced: Counter<u64, AtomicU64>,
    unfinished: Gauge<i64, AtomicI64>,
    unfinished_read_errors: Counter<u64, AtomicU64>,
    retention_seconds: Gauge<f64, AtomicU64>,
    retention_deleted: Counter<u64, AtomicU64>,
}

impl McpMetrics {
    /// A tool call that ended as `outcome` (`audit::Outcome::as_str`: `ok`, `denied`, `error`, `limited`;
    /// `started` never ends a call and is not counted).
    pub fn call(&self, outcome: &'static str) {
        if matches!(outcome, "ok" | "denied" | "error" | "limited") {
            self.calls.get_or_create(&vec![("outcome", outcome)]).inc();
        }
    }

    /// A 429 of `cause` (`brake`, `token_rate`, `byte_budget`, `daily_ceiling`).
    pub fn refusal(&self, cause: &'static str) {
        self.refusals.get_or_create(&vec![("cause", cause)]).inc();
    }

    /// An audit row written with `status`.
    pub fn audit_row(&self, status: &'static str) {
        self.audit_rows
            .get_or_create(&vec![("status", status)])
            .inc();
    }

    /// A refused call whose row was held back by the coalescer.
    pub fn coalesced(&self) {
        self.coalesced.inc();
    }

    /// The number of `started` rows older than the display bound, as the scrape read it.
    pub fn set_unfinished(&self, rows: i64) {
        self.unfinished.set(rows);
    }

    /// A reading of the unfinished-calls gauge that failed (a timeout included): the gauge keeps its last value.
    pub fn unfinished_read_failed(&self) {
        self.unfinished_read_errors.inc();
    }

    /// One run of the retention on the `Mcp` rows: how long it took and how many rows it removed.
    pub fn retention_run(&self, elapsed: std::time::Duration, deleted: u64) {
        self.retention_seconds.set(elapsed.as_secs_f64());
        if deleted > 0 {
            self.retention_deleted.inc_by(deleted);
        }
    }

    /// The calls counted for `outcome` so far.
    #[cfg(test)]
    pub fn calls_of(&self, outcome: &'static str) -> u64 {
        self.calls
            .get(&vec![("outcome", outcome)])
            .map_or(0, |counter| counter.get())
    }

    /// The 429s counted for `cause` so far.
    #[cfg(test)]
    pub fn refusals_of(&self, cause: &'static str) -> u64 {
        self.refusals
            .get(&vec![("cause", cause)])
            .map_or(0, |counter| counter.get())
    }

    /// The rows counted for `status` so far.
    #[cfg(test)]
    pub fn audit_rows_of(&self, status: &'static str) -> u64 {
        self.audit_rows
            .get(&vec![("status", status)])
            .map_or(0, |counter| counter.get())
    }

    /// The held-back refusals counted so far.
    #[cfg(test)]
    pub fn coalesced_total(&self) -> u64 {
        self.coalesced.get()
    }

    /// The last reading of the unfinished rows (0 before the first).
    #[cfg(test)]
    pub fn unfinished_rows(&self) -> i64 {
        self.unfinished.get()
    }

    /// The failed readings of the unfinished-calls gauge so far.
    #[cfg(test)]
    pub fn unfinished_read_errors(&self) -> u64 {
        self.unfinished_read_errors.get()
    }

    /// The seconds of the last retention run on the `Mcp` rows (0 before the first).
    #[cfg(test)]
    pub fn retention_seconds_of_last_run(&self) -> f64 {
        self.retention_seconds.get()
    }

    /// The `Mcp` rows the retention removed, as counted here.
    #[cfg(test)]
    pub fn retention_deleted_total(&self) -> u64 {
        self.retention_deleted.get()
    }

    fn register(&self, registry: &mut Registry) {
        registry.register(
            "vezha_mcp_calls",
            "MCP tool calls by how they ended: ok, denied, error, or limited (the daily ceiling of the cluster)",
            self.calls.clone(),
        );
        registry.register(
            "vezha_mcp_refusals",
            "MCP requests and calls answered 429, by cause: brake, token_rate, byte_budget, daily_ceiling",
            self.refusals.clone(),
        );
        registry.register(
            "vezha_mcp_audit_rows",
            "McpCall audit rows written by this process, by the status they were written with",
            self.audit_rows.clone(),
        );
        registry.register(
            "vezha_mcp_denials_coalesced",
            "Refused MCP calls whose audit row was held back because the token already had one in the last minute",
            self.coalesced.clone(),
        );
        registry.register(
            "vezha_mcp_calls_unfinished",
            "McpCall audit rows still started after 5 minutes: calls whose outcome was never recorded (read at the scrape, MCP on)",
            self.unfinished.clone(),
        );
        registry.register(
            "vezha_mcp_unfinished_read_errors",
            "Readings of the unfinished-calls gauge that failed (a statement_timeout of 2 seconds included); the gauge keeps its last value",
            self.unfinished_read_errors.clone(),
        );
        registry.register(
            "vezha_mcp_retention_run_seconds",
            "Seconds the last audit retention run took for the Mcp rows",
            self.retention_seconds.clone(),
        );
        registry.register(
            "vezha_mcp_retention_deleted",
            "Mcp audit rows removed by the audit retention of this process",
            self.retention_deleted.clone(),
        );
    }
}

/// The handle the audit retention worker records on (it has no `AppState`): the business API installs the
/// one of its state when it starts the worker ([`install_mcp_retention_sink`]); a process that has not (a
/// test, another mode) records nothing.
static MCP_RETENTION_SINK: OnceLock<McpMetrics> = OnceLock::new();

/// Installs the handle the worker records on; the first call wins.
pub fn install_mcp_retention_sink(metrics: McpMetrics) {
    let _ = MCP_RETENTION_SINK.set(metrics);
}

/// One run of the retention on the `Mcp` rows: see [`McpMetrics::retention_run`].
pub fn record_mcp_retention_run(elapsed: std::time::Duration, deleted: u64) {
    if let Some(sink) = MCP_RETENTION_SINK.get() {
        sink.retention_run(elapsed, deleted);
    }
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
    /// The metrics of a state with MCP off: no `vezha_mcp_*` family is registered, so the scrape has not
    /// one line of the module, headers included (the recorded `/metrics` snapshot is the one of before
    /// wave A). The production state is built by [`VezhaMetrics::new_with_mcp`]; this is the form the tests
    /// use.
    #[cfg(test)]
    pub fn new(ingest_mode_drops: IngestModeDrops) -> Arc<Self> {
        Self::new_with_mcp(ingest_mode_drops, false)
    }

    /// The metrics of a state; `mcp_enabled` registers the families of [`McpMetrics`] (`MCP_ENABLED`). The
    /// handle exists either way: a state that counts on it while the families are not registered is
    /// counting into the void, which is what an MCP that is off does.
    #[cfg(test)]
    pub fn new_with_mcp(ingest_mode_drops: IngestModeDrops, mcp_enabled: bool) -> Arc<Self> {
        Self::new_with_bus(ingest_mode_drops, mcp_enabled, None)
    }

    /// [`Self::new_with_mcp`] for a process that holds a NATS bus (VEZHA-36 O1b): with `Some(bus)` the four `vezha_nats_*` counters are
    /// registered and read from the adapter at each scrape; with `None` the scrape is the one of a deployment without NATS.
    pub fn new_with_bus(
        ingest_mode_drops: IngestModeDrops,
        mcp_enabled: bool,
        nats: Option<NatsTotalsSource>,
    ) -> Arc<Self> {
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
        let mcp = McpMetrics::default();
        if mcp_enabled {
            mcp.register(&mut registry);
        }
        let nats = NatsMetrics::with_source(nats);
        nats.register(&mut registry);

        Arc::new(Self {
            nats,
            client_cert,
            unknown_mode_rows,
            registry,
            connected_agents,
            total_servers,
            total_clusters,
            total_users,
            db_up,
            storage,
            mcp,
        })
    }

    pub fn encode(&self) -> String {
        let mut buffer = String::new();
        encode(&mut buffer, &self.registry).unwrap();
        buffer
    }
}

#[cfg(test)]
mod mcp_metrics_tests {
    use super::*;
    use std::time::Duration;

    fn scrape(metrics: &VezhaMetrics) -> String {
        metrics.encode()
    }

    /// TL-V25-04: with MCP off no family is registered, so the scrape has not one `vezha_mcp_` line, headers
    /// included (the recorded `/metrics` snapshot is the one of before wave A), whatever is counted on the
    /// handle; with MCP on the families have their headers and no sample until something is counted.
    #[test]
    fn a_scrape_with_mcp_off_has_no_mcp_line_and_with_mcp_on_no_sample_before_a_count() {
        let off = VezhaMetrics::new(IngestModeDrops::default());
        assert!(!scrape(&off).contains("vezha_mcp_"));
        off.mcp.call("ok");
        off.mcp.refusal("brake");
        off.mcp.set_unfinished(4);
        assert!(
            !scrape(&off).contains("vezha_mcp_"),
            "MCP off: nothing is exported"
        );
        // a retention run with no sink installed records nothing anywhere
        record_mcp_retention_run(Duration::from_secs(1), 5);
        assert!(!scrape(&off).contains("vezha_mcp_"));

        let on = VezhaMetrics::new_with_mcp(IngestModeDrops::default(), true);
        let text = scrape(&on);
        assert!(text.contains("# HELP vezha_mcp_calls "));
        // the labelled families have no sample until a label value is counted; the four that have no label
        // read 0
        for labelled in [
            "vezha_mcp_calls_total",
            "vezha_mcp_refusals_total",
            "vezha_mcp_audit_rows_total",
        ] {
            assert!(
                !text.lines().any(|line| line.starts_with(labelled)),
                "a sample of {labelled} before anything was counted:\n{text}"
            );
        }
        for zero in [
            "vezha_mcp_denials_coalesced_total 0",
            "vezha_mcp_calls_unfinished 0",
            "vezha_mcp_unfinished_read_errors_total 0",
            "vezha_mcp_retention_run_seconds 0.0",
            "vezha_mcp_retention_deleted_total 0",
        ] {
            assert!(text.lines().any(|line| line == zero), "{zero}:\n{text}");
        }
    }

    /// Every series of the module, its name, unit and help, with the label values of the closed sets.
    #[test]
    fn the_series_of_the_module_have_fixed_names_labels_and_help() {
        let metrics = VezhaMetrics::new_with_mcp(IngestModeDrops::default(), true);
        let mcp = &metrics.mcp;
        mcp.call("ok");
        mcp.call("ok");
        mcp.call("denied");
        mcp.call("error");
        mcp.call("limited");
        mcp.call("started"); // never ends a call: not a series
        mcp.call("anything else"); // not in the set: not a series
        for cause in ["brake", "token_rate", "byte_budget", "daily_ceiling"] {
            mcp.refusal(cause);
        }
        mcp.audit_row("started");
        mcp.audit_row("ok");
        mcp.coalesced();
        mcp.set_unfinished(3);
        mcp.unfinished_read_failed();
        mcp.unfinished_read_failed();
        mcp.retention_run(Duration::from_millis(2500), 7);
        mcp.retention_run(Duration::from_millis(500), 0);
        let text = scrape(&metrics);
        for line in [
            "vezha_mcp_calls_total{outcome=\"ok\"} 2",
            "vezha_mcp_calls_total{outcome=\"denied\"} 1",
            "vezha_mcp_calls_total{outcome=\"error\"} 1",
            "vezha_mcp_calls_total{outcome=\"limited\"} 1",
            "vezha_mcp_refusals_total{cause=\"brake\"} 1",
            "vezha_mcp_refusals_total{cause=\"token_rate\"} 1",
            "vezha_mcp_refusals_total{cause=\"byte_budget\"} 1",
            "vezha_mcp_refusals_total{cause=\"daily_ceiling\"} 1",
            "vezha_mcp_audit_rows_total{status=\"started\"} 1",
            "vezha_mcp_audit_rows_total{status=\"ok\"} 1",
            "vezha_mcp_denials_coalesced_total 1",
            "vezha_mcp_calls_unfinished 3",
            "vezha_mcp_unfinished_read_errors_total 2",
            "vezha_mcp_retention_run_seconds 0.5",
            "vezha_mcp_retention_deleted_total 7",
        ] {
            assert!(
                text.lines().any(|l| l == line),
                "missing `{line}` in\n{text}"
            );
        }
        assert!(
            !text.contains("started\"} 2") && !text.contains("anything"),
            "{text}"
        );
        // every series has help text and a type
        for family in [
            "vezha_mcp_calls",
            "vezha_mcp_refusals",
            "vezha_mcp_audit_rows",
            "vezha_mcp_denials_coalesced",
            "vezha_mcp_calls_unfinished",
            "vezha_mcp_unfinished_read_errors",
            "vezha_mcp_retention_run_seconds",
            "vezha_mcp_retention_deleted",
        ] {
            assert!(text.contains(&format!("# HELP {family} ")), "{family}");
            assert!(text.contains(&format!("# TYPE {family} ")), "{family}");
        }
        // only closed vocabularies: no label carries anything but these keys
        for line in text.lines().filter(|l| l.starts_with("vezha_mcp_")) {
            if let Some(labels) = line.split_once('{').map(|(_, rest)| rest) {
                let keys: Vec<&str> = labels
                    .split_once('}')
                    .unwrap()
                    .0
                    .split(',')
                    .map(|pair| pair.split('=').next().unwrap())
                    .collect();
                assert!(
                    keys.iter()
                        .all(|k| ["outcome", "cause", "status"].contains(k)),
                    "{line}"
                );
            }
        }
    }

    /// The handle a state hands the runtime is the one its registry scrapes (a clone shares the counts),
    /// and two states count alone.
    #[test]
    fn a_clone_shares_the_registry_and_two_states_count_alone() {
        let one = VezhaMetrics::new_with_mcp(IngestModeDrops::default(), true);
        let two = VezhaMetrics::new_with_mcp(IngestModeDrops::default(), true);
        one.mcp.clone().call("ok");
        assert_eq!(one.mcp.calls_of("ok"), 1);
        assert!(scrape(&one).contains("vezha_mcp_calls_total{outcome=\"ok\"} 1"));
        assert!(
            !scrape(&two)
                .lines()
                .any(|line| line.starts_with("vezha_mcp_calls_total")),
            "the second state counted what the first one did"
        );
    }
}
