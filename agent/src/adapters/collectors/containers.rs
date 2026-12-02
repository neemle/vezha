//! Containers: the rich container info of the container engine (VEZHA-208 S1: what
//! `CollectorManager` and `collect_telemetry_sample` did for `CollectionFeature::Containers`).
//!
//! Switching the collector on starts a task that asks the engine every 2 s (5 s budget) and keeps the
//! answer in this collector's cache; `collect` hands the cache over every second. Each run of the task
//! has a flag of its own (`run.rs`, S1b): a restart inside the task's sleep ends the old task and starts
//! a new one.

use std::sync::{Arc, Mutex};

use super::process::{DOCKER_BUDGET, DOCKER_REFRESH};
use super::run::{clear, finish, store, RunControl, RunToken};
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::wire::{CollectionFeature, ContainerInfo};

pub struct ContainerCollector {
    control: RunControl,
    cache: Arc<Mutex<Vec<ContainerInfo>>>,
}

impl ContainerCollector {
    pub fn new() -> Self {
        Self {
            control: RunControl::new(),
            cache: Arc::new(Mutex::new(Vec::new())),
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
        spawn_container_info_collector(token, self.cache.clone());
    }

    fn on_disable(&self) {
        if self.control.stop(|| clear(&self.cache)) {
            tracing::info!("Stopping container collector");
        }
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        Samples {
            containers: self.cache.lock().map(|c| c.clone()).unwrap_or_default(),
            ..Samples::default()
        }
    }
}

fn spawn_container_info_collector(token: RunToken, cache: Arc<Mutex<Vec<ContainerInfo>>>) {
    tokio::spawn(async move {
        while token.alive() {
            let infos = match tokio::time::timeout(
                DOCKER_BUDGET,
                crate::process::docker::collect_container_infos(),
            )
            .await
            {
                Ok(i) => i,
                Err(_) => {
                    tracing::debug!("Container info timed out");
                    Vec::new()
                }
            };
            store(&cache, &token, infos);
            tokio::time::sleep(DOCKER_REFRESH).await;
        }
        finish(&cache, &token);
        tracing::info!("Container info collector stopped");
    });
}
