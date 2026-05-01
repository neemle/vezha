use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use sysinfo::Networks;

use crate::grpc::proto::MetricPoint;

// See cpu.rs for the rationale: process-global Mutex<Networks> instead
// of `thread_local!` to avoid the Rust 1.80+ Windows abort on
// thread_local destructors that touch the System allocator.
fn networks_state() -> &'static Mutex<Networks> {
    static NETWORKS: OnceLock<Mutex<Networks>> = OnceLock::new();
    NETWORKS.get_or_init(|| Mutex::new(Networks::new_with_refreshed_list()))
}

/// Collect per-interface network rx/tx in KiB/s.
pub fn collect_network_metrics() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();

    {
        let mut nets = networks_state().lock().unwrap_or_else(|e| e.into_inner());
        nets.refresh();
        for (iface, data) in nets.iter() {
            metrics.push(MetricPoint {
                metric_key: "net.rx_kib_s".to_string(),
                labels: HashMap::from([("iface".to_string(), iface.to_string())]),
                value: data.received() as f64 / 1024.0,
            });
            metrics.push(MetricPoint {
                metric_key: "net.tx_kib_s".to_string(),
                labels: HashMap::from([("iface".to_string(), iface.to_string())]),
                value: data.transmitted() as f64 / 1024.0,
            });
        }
    }

    metrics
}
