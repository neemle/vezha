//! Network: bytes received and sent per interface, in KiB/s (VEZHA-208 S1: the collector of
//! `metrics/network.rs`, over the `PlatformProbe`; the probe reports the bytes since its previous
//! reading, which at one run a second is the rate).

use std::collections::HashMap;
use std::sync::Arc;

use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::PlatformProbe;
use crate::wire::{CollectionFeature, MetricPoint};

pub struct NetworkCollector {
    probe: Arc<dyn PlatformProbe>,
}

impl NetworkCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self { probe }
    }
}

impl Collector for NetworkCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("network", Some(CollectionFeature::Network as i32))
    }

    /// `net.rx_kib_s{iface}` then `net.tx_kib_s{iface}` for each interface.
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut metrics = Vec::new();
        for iface in self.probe.net_interfaces() {
            metrics.push(MetricPoint {
                metric_key: "net.rx_kib_s".to_string(),
                labels: HashMap::from([("iface".to_string(), iface.name.clone())]),
                value: iface.rx_bytes as f64 / 1024.0,
            });
            metrics.push(MetricPoint {
                metric_key: "net.tx_kib_s".to_string(),
                labels: HashMap::from([("iface".to_string(), iface.name)]),
                value: iface.tx_bytes as f64 / 1024.0,
            });
        }
        Samples::metrics(metrics)
    }
}
