//! Packets, errors and drops per interface (VEZHA-208 S1b), per second, from the counters of
//! `/proc/net/dev`. The bytes are the `network` collector's (S1, unchanged).
//!
//! At most [`MAX_INTERFACES`] interfaces, in name order: a Docker or Kubernetes host has hundreds of
//! virtual ones, and six series each would be thousands of points a second.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::rate::{capped, growth, per_second, Points, Previous};
use super::spec::fast;
use crate::ports::clock::Clock;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::{NetCounters, PlatformProbe};
use crate::wire::CollectionFeature;

/// The interfaces one run reports.
pub const MAX_INTERFACES: usize = 32;

/// Six series per interface: 192 at the cap; the budget has room for the rest.
const SERIES_BUDGET: usize = 256;

pub struct NetworkDetailCollector {
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
    previous: Previous<HashMap<String, NetCounters>>,
    warned: AtomicBool,
}

impl NetworkDetailCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>, clock: Arc<dyn Clock>) -> Self {
        Self {
            probe,
            clock,
            previous: Previous::new(),
            warned: AtomicBool::new(false),
        }
    }
}

impl Collector for NetworkDetailCollector {
    fn describe(&self) -> CollectorSpec {
        fast("network_detail", CollectionFeature::Network, SERIES_BUDGET)
    }

    /// Per interface, in name order: `net.rx_packets_s`, `net.tx_packets_s`, `net.rx_errors_s`,
    /// `net.tx_errors_s`, `net.rx_drops_s`, `net.tx_drops_s` (`{iface}`). An interface that has no
    /// previous reading (the first run, an interface that just appeared) or whose counters went
    /// backwards (it was recreated) has no point this run.
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let current: HashMap<String, NetCounters> = self
            .probe
            .net_counters()
            .into_iter()
            .map(|c| (c.name.clone(), c))
            .collect();
        let Some((seconds, before)) = self.previous.exchange(self.clock.now(), current.clone())
        else {
            return Samples::default();
        };

        let (shown, left_out) =
            capped(current.into_values().collect(), MAX_INTERFACES, |c| &c.name);
        if left_out > 0 && !self.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                left_out,
                cap = MAX_INTERFACES,
                "network_detail: more interfaces than the cap, the first by name are reported"
            );
        }
        let mut out = Points::new();
        for now in shown {
            let Some(old) = before.get(&now.name) else {
                continue;
            };
            let grown = [
                growth(old.rx_packets, now.rx_packets),
                growth(old.tx_packets, now.tx_packets),
                growth(old.rx_errors, now.rx_errors),
                growth(old.tx_errors, now.tx_errors),
                growth(old.rx_drops, now.rx_drops),
                growth(old.tx_drops, now.tx_drops),
            ];
            // one counter of the interface went backwards: it was reset, all of them are suspect
            let [Some(rx_p), Some(tx_p), Some(rx_e), Some(tx_e), Some(rx_d), Some(tx_d)] = grown
            else {
                continue;
            };
            let labels = [("iface", now.name.as_str())];
            for (key, value) in [
                ("net.rx_packets_s", rx_p),
                ("net.tx_packets_s", tx_p),
                ("net.rx_errors_s", rx_e),
                ("net.tx_errors_s", tx_e),
                ("net.rx_drops_s", rx_d),
                ("net.tx_drops_s", tx_d),
            ] {
                out.labelled(key, &labels, per_second(value, seconds));
            }
        }
        Samples::metrics(out.into_vec())
    }
}
