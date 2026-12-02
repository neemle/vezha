//! Containers: the rich container info of the container engine (VEZHA-208 S1: what
//! `CollectorManager` and `collect_telemetry_sample` did for `CollectionFeature::Containers`).
//!
//! Switching the collector on starts a task that asks the engine every 2 s (5 s budget) and keeps the
//! answer in this collector's cache; `collect` hands the cache over every second.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::process::{DOCKER_BUDGET, DOCKER_REFRESH};
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::wire::{CollectionFeature, ContainerInfo};

pub struct ContainerCollector {
    running: Arc<AtomicBool>,
    cache: Arc<Mutex<Vec<ContainerInfo>>>,
}

impl ContainerCollector {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            cache: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn cache(&self) -> Arc<Mutex<Vec<ContainerInfo>>> {
        self.cache.clone()
    }
}

impl Collector for ContainerCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("containers", Some(CollectionFeature::Containers as i32))
    }

    fn on_enable(&self) {
        if self.running.load(Ordering::Relaxed) {
            return;
        }
        tracing::info!("Starting container collector");
        self.running.store(true, Ordering::Relaxed);
        spawn_container_info_collector(self.running.clone(), self.cache.clone());
    }

    fn on_disable(&self) {
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        tracing::info!("Stopping container collector");
        self.running.store(false, Ordering::Relaxed);
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        Samples {
            containers: self.cache.lock().map(|c| c.clone()).unwrap_or_default(),
            ..Samples::default()
        }
    }
}

fn spawn_container_info_collector(running: Arc<AtomicBool>, cache: Arc<Mutex<Vec<ContainerInfo>>>) {
    tokio::spawn(async move {
        while running.load(Ordering::Relaxed) {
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
            if let Ok(mut c) = cache.lock() {
                *c = infos;
            }
            tokio::time::sleep(DOCKER_REFRESH).await;
        }
        if let Ok(mut c) = cache.lock() {
            c.clear();
        }
        tracing::info!("Container info collector stopped");
    });
}
