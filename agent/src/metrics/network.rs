use std::collections::HashMap;
use sysinfo::Networks;

use crate::grpc::proto::MetricPoint;

thread_local! {
    static NETWORKS: std::cell::RefCell<Networks> = std::cell::RefCell::new(Networks::new_with_refreshed_list());
}

/// Collect per-interface network rx/tx in KiB/s.
pub fn collect_network_metrics() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();

    NETWORKS.with(|nets| {
        let mut nets = nets.borrow_mut();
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
    });

    metrics
}
