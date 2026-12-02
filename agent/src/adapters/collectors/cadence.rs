//! The cadence and the selection of the breadth collectors (VEZHA-208 S1c).
//!
//! S1b sent every key of the host-metric breadth at the period of its collector, four of them every
//! second: twice the points of S1 and 2.85 times its series in the database. S1c lets each KEY say how
//! often it is sent (`default` and `interval_s` of its row in `descriptors.rs`) and carries that out here,
//! without changing a collector: a [`Cadenced`] collector stands in the registry in place of a family
//! (`cpu_detail`, `memory_detail`, ...) under the same id, the same feature, timeout and budget, and runs
//! one instance of the family per period its keys have (`lanes`), each instance keeping only the keys of
//! that period and the opt-in keys the operator switched on.
//!
//! * the period of the [`Cadenced`] is the shortest of its lanes, so a family that has a key of the
//!   second (`cpu_detail`: the nine CPU states) runs every second, and one that has none
//!   (`network_detail`, `disk_detail`, ...) runs every ten seconds, with its first run spread over the first
//!   five like the other slow collectors;
//! * a lane of a longer period runs on every `every`-th call (a run counter, not a clock: the scheduler
//!   calls a collector at its period, and a skipped tick only makes the lane's next run a second later),
//!   starting on the first call so that a collector that is switched on reports its levels at once; its
//!   instance of the family has its OWN previous reading, so the rates of a ten-second lane are the growth
//!   over the ten seconds measured, not a one-second rate sampled once in ten;
//! * the lanes of a family start at different phases (a hash of the family id), so the slow lanes of
//!   `cpu_detail` and `memory_detail` do not land on the same second;
//! * switching the collector off (the backend's feature list, the end of the stream) starts the count
//!   again, as the scheduler starts a switched-off collector afresh;
//! * the selection is fixed when the registry is built, from the operator's local table: the backend's
//!   feature list switches families, never keys, so it can neither switch an opt-in key on nor off.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::descriptors::{DefaultClass, HOST_METRICS};
use super::host_config::HostMetricsConfig;
use super::spec::{SLOW_INTERVAL, SLOW_JITTER};
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};

/// The keys of `family` that are sent at all with this configuration, by period in seconds: `Always` and
/// `Slow` keys, and the opt-in keys the operator switched on.
pub(super) fn keys_by_period(
    family: &str,
    config: &HostMetricsConfig,
) -> BTreeMap<u32, HashSet<&'static str>> {
    let mut by_period: BTreeMap<u32, HashSet<&'static str>> = BTreeMap::new();
    for d in HOST_METRICS.iter().filter(|d| d.collector == family) {
        let sent = match d.default {
            DefaultClass::Always | DefaultClass::Slow => true,
            DefaultClass::OptIn => config.enables(d.key),
        };
        if sent {
            by_period.entry(d.interval_s).or_default().insert(d.key);
        }
    }
    by_period
}

/// The phase of a family's slower lanes: FNV-1a of its id.
fn phase_of(id: &str, every: u64) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash % every
}

/// One instance of a family and the keys it is allowed to send.
struct Lane {
    inner: Arc<dyn Collector>,
    keys: HashSet<&'static str>,
    /// Runs on every `every`-th call of the collector (1 = every call).
    every: u64,
    /// ... on the calls whose number is `phase` modulo `every`, and on the first.
    phase: u64,
}

impl Lane {
    fn due(&self, call: u64) -> bool {
        self.every <= 1 || call == 0 || call % self.every == self.phase
    }
}

/// A family of the breadth with its keys' cadence and selection applied (see the module text).
pub struct Cadenced {
    spec: CollectorSpec,
    lanes: Vec<Lane>,
    calls: AtomicU64,
}

impl Cadenced {
    /// The collector of `family`, whose instances `make` builds (one call per lane), for `config`.
    pub(super) fn for_family(
        family: &str,
        config: &HostMetricsConfig,
        make: impl Fn() -> Arc<dyn Collector>,
    ) -> Self {
        let by_period = keys_by_period(family, config);
        let base = by_period.keys().next().copied().unwrap_or(0);
        let mut lanes: Vec<Lane> = by_period
            .into_iter()
            .map(|(period, keys)| {
                let every = u64::from((period / base.max(1)).max(1));
                Lane {
                    inner: make(),
                    keys,
                    every,
                    phase: if every > 1 {
                        phase_of(family, every)
                    } else {
                        0
                    },
                }
            })
            .collect();
        // the family's own spec (id, feature, timeout, budget), with the period of the fastest lane; a
        // family none of whose keys is sent (every key opt-in and off) keeps an instance to say it
        if lanes.is_empty() {
            lanes.push(Lane {
                inner: make(),
                keys: HashSet::new(),
                every: 1,
                phase: 0,
            });
        }
        let mut spec = lanes[0].inner.describe();
        spec.interval = if base == 0 {
            SLOW_INTERVAL
        } else {
            Duration::from_secs(u64::from(base))
        };
        spec.jitter = if spec.interval >= SLOW_INTERVAL {
            SLOW_JITTER
        } else {
            Duration::ZERO
        };
        Self {
            spec,
            lanes,
            calls: AtomicU64::new(0),
        }
    }

    /// The periods of the lanes in seconds, shortest first (tests).
    #[cfg(test)]
    pub(super) fn periods(&self) -> Vec<u64> {
        let base = self.spec.interval.as_secs();
        self.lanes.iter().map(|l| l.every * base).collect()
    }
}

impl Collector for Cadenced {
    fn describe(&self) -> CollectorSpec {
        self.spec.clone()
    }

    fn collect(&self, ctx: &CollectCtx) -> Samples {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        let mut out = Samples::default();
        for lane in &self.lanes {
            if lane.due(call) {
                let mut samples = lane.inner.collect(ctx);
                samples
                    .metrics
                    .retain(|p| lane.keys.contains(p.metric_key.as_str()));
                out.merge(samples);
            }
        }
        out
    }

    fn on_enable(&self) {
        for lane in &self.lanes {
            lane.inner.on_enable();
        }
    }

    fn on_disable(&self) {
        self.calls.store(0, Ordering::Relaxed);
        for lane in &self.lanes {
            lane.inner.on_disable();
        }
    }
}
