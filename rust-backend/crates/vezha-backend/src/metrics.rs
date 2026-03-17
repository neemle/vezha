use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use std::sync::atomic::AtomicI64;
use std::sync::Arc;

pub struct VezhaMetrics {
    registry: Registry,
    pub connected_agents: Gauge<i64, AtomicI64>,
    pub total_servers: Gauge<i64, AtomicI64>,
    pub total_clusters: Gauge<i64, AtomicI64>,
    pub total_users: Gauge<i64, AtomicI64>,
}

impl VezhaMetrics {
    pub fn new() -> Arc<Self> {
        let mut registry = Registry::default();

        let connected_agents = Gauge::<i64, AtomicI64>::default();
        let total_servers = Gauge::<i64, AtomicI64>::default();
        let total_clusters = Gauge::<i64, AtomicI64>::default();
        let total_users = Gauge::<i64, AtomicI64>::default();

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
        registry.register(
            "vezha_total_users",
            "Total users",
            total_users.clone(),
        );

        Arc::new(Self {
            registry,
            connected_agents,
            total_servers,
            total_clusters,
            total_users,
        })
    }

    pub fn encode(&self) -> String {
        let mut buffer = String::new();
        encode(&mut buffer, &self.registry).unwrap();
        buffer
    }
}
