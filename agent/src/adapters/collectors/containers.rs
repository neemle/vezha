//! Containers: the rich container info of the container engine (VEZHA-208 S1: what
//! `CollectorManager` and `collect_telemetry_sample` did for `CollectionFeature::Containers`).
//!
//! Switching the collector on starts a task that asks the engine every 2 s (5 s budget) and keeps the
//! answer in this collector's cache; `collect` hands the cache over every second. Each run of the task
//! has a flag of its own (`run.rs`, S1b): a restart inside the task's sleep ends the old task and starts
//! a new one.
//!
//! The ask is a sweep (`process/container_sweep.rs`, VEZHA-208 E-CONT): the list of containers is always
//! published, their stats are fetched a few at a time within the cycle's budget and the containers
//! the budget did not reach are first in line in the next cycle. The cycle's own numbers (containers
//! listed, with fresh stats, timed out, how long it took) go out as `agent.docker.*` metrics.

use std::sync::{Arc, Mutex};

use super::process::{
    DOCKER_BUDGET, DOCKER_REFRESH, LIST_TIMEOUT, STATS_BUDGET, STATS_CONCURRENCY, STATS_TIMEOUT,
};
use super::run::{clear, finish, store, RunControl, RunToken};
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::process::container_sweep::{CycleReport, LiveEngine, Published, Sweep, SweepConfig};
use crate::wire::{CollectionFeature, ContainerInfo};

pub struct ContainerCollector {
    control: RunControl,
    cache: Arc<Mutex<Vec<ContainerInfo>>>,
    /// The report of the last cycle (none, or one): the source of the self-metrics.
    report: Arc<Mutex<Vec<CycleReport>>>,
}

impl ContainerCollector {
    pub fn new() -> Self {
        Self {
            control: RunControl::new(),
            cache: Arc::new(Mutex::new(Vec::new())),
            report: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        self.control.is_running()
    }

    #[cfg(test)]
    pub fn cache(&self) -> Arc<Mutex<Vec<ContainerInfo>>> {
        self.cache.clone()
    }

    /// The token of the run that is going (the restart tests look at its flag).
    #[cfg(test)]
    pub(super) fn run_token(&self) -> Option<RunToken> {
        self.control.token()
    }
}

impl Collector for ContainerCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("containers", Some(CollectionFeature::Containers as i32))
    }

    fn on_enable(&self) {
        let Some(token) = self.control.start() else {
            return;
        };
        tracing::info!("Starting container collector");
        spawn_container_info_collector(token, self.cache.clone(), self.report.clone());
    }

    fn on_disable(&self) {
        let stopped = self.control.stop(|| {
            clear(&self.cache);
            clear(&self.report);
        });
        if stopped {
            tracing::info!("Stopping container collector");
        }
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let report = self
            .report
            .lock()
            .map(|r| r.first().copied())
            .unwrap_or_default();
        Samples {
            metrics: report.map(|r| r.metrics()).unwrap_or_default(),
            containers: self.cache.lock().map(|c| c.clone()).unwrap_or_default(),
            ..Samples::default()
        }
    }
}

fn spawn_container_info_collector(
    token: RunToken,
    cache: Arc<Mutex<Vec<ContainerInfo>>>,
    report: Arc<Mutex<Vec<CycleReport>>>,
) {
    tokio::spawn(async move {
        let engine = LiveEngine::detect();
        let mut sweep = Sweep::new(SweepConfig::bounded(
            STATS_BUDGET,
            STATS_CONCURRENCY,
            STATS_TIMEOUT,
            LIST_TIMEOUT,
        ));
        while token.alive() {
            let cycle = tokio::time::timeout(
                DOCKER_BUDGET,
                // the watchdog: the sweep bounds itself by `STATS_BUDGET`; a cycle that still runs past
                // `DOCKER_BUDGET` leaves what the caches hold as it is
                sweep.cycle(&engine),
            )
            .await;
            hand_over(cycle, &cache, &report, &token);
            tokio::time::sleep(DOCKER_REFRESH).await;
        }
        finish(&cache, &token);
        finish(&report, &token);
        tracing::info!("Container info collector stopped");
    });
}

/// What a cycle hands to the two caches: its containers and its report; nothing (no engine on this host) empties
/// them, and a cycle the watchdog cut leaves them as they are.
fn hand_over(
    cycle: Result<Option<Published>, tokio::time::error::Elapsed>,
    cache: &Mutex<Vec<ContainerInfo>>,
    report: &Mutex<Vec<CycleReport>>,
    token: &RunToken,
) {
    match cycle {
        Ok(Some(published)) => {
            store(cache, token, published.infos);
            store(report, token, vec![published.report]);
        }
        Ok(None) => {
            store(cache, token, Vec::new());
            store(report, token, Vec::new());
        }
        Err(_) => tracing::debug!("Container info timed out"),
    }
}
