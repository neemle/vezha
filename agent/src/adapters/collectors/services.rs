//! Services: the init system's services (systemd, launchd) (VEZHA-208 S1: what `CollectorManager` and
//! `collect_telemetry_sample` did for `CollectionFeature::Services`).
//!
//! Switching the collector on starts an OS thread that asks the `PlatformProbe` every 10 s and keeps
//! the answer in this collector's cache; `collect` hands the cache over every second.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::PlatformProbe;
use crate::wire::{CollectionFeature, ServiceInfo};

/// The services are asked for this often.
pub(super) const SERVICES_REFRESH: Duration = Duration::from_secs(10);

pub struct ServiceCollector {
    probe: Arc<dyn PlatformProbe>,
    running: Arc<AtomicBool>,
    cache: Arc<Mutex<Vec<ServiceInfo>>>,
}

impl ServiceCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self {
            probe,
            running: Arc::new(AtomicBool::new(false)),
            cache: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn cache(&self) -> Arc<Mutex<Vec<ServiceInfo>>> {
        self.cache.clone()
    }
}

impl Collector for ServiceCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("services", Some(CollectionFeature::Services as i32))
    }

    fn on_enable(&self) {
        if self.running.load(Ordering::Relaxed) {
            return;
        }
        tracing::info!("Starting service collector");
        self.running.store(true, Ordering::Relaxed);
        let running = self.running.clone();
        let cache = self.cache.clone();
        let probe = self.probe.clone();
        std::thread::spawn(move || {
            while running.load(Ordering::Relaxed) {
                let services = probe.services();
                if let Ok(mut c) = cache.lock() {
                    *c = services;
                }
                std::thread::sleep(SERVICES_REFRESH);
            }
            if let Ok(mut c) = cache.lock() {
                c.clear();
            }
            tracing::info!("Service collector stopped");
        });
    }

    fn on_disable(&self) {
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        tracing::info!("Stopping service collector");
        self.running.store(false, Ordering::Relaxed);
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        Samples {
            services: self.cache.lock().map(|c| c.clone()).unwrap_or_default(),
            ..Samples::default()
        }
    }
}
