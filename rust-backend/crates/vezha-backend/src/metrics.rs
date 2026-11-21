use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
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

impl VezhaMetrics {
    pub fn new() -> Arc<Self> {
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

        Arc::new(Self {
            registry,
            connected_agents,
            total_servers,
            total_clusters,
            total_users,
            db_up,
        })
    }

    pub fn encode(&self) -> String {
        let mut buffer = String::new();
        encode(&mut buffer, &self.registry).unwrap();
        buffer
    }
}
