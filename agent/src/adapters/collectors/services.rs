//! Services: the init system's services (systemd, launchd) (VEZHA-208 S1: what `CollectorManager` and
//! `collect_telemetry_sample` did for `CollectionFeature::Services`).
//!
//! Switching the collector on starts an OS thread that asks the `PlatformProbe` every 10 s and keeps
//! the answer in this collector's cache; `collect` hands the cache over every second. Each run of the
//! worker has a flag of its own (`run.rs`, S1b): a collector switched on, off and on again inside the
//! worker's sleep ends the old worker and starts a new one, it does not leave two.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::run::{clear, finish, store, RunControl};
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::PlatformProbe;
use crate::wire::{CollectionFeature, ServiceInfo};

/// The services are asked for this often.
pub(super) const SERVICES_REFRESH: Duration = Duration::from_secs(10);

pub struct ServiceCollector {
    probe: Arc<dyn PlatformProbe>,
    control: RunControl,
    cache: Arc<Mutex<Vec<ServiceInfo>>>,
    /// How often the worker asks the probe (`SERVICES_REFRESH`; a test gives a shorter one).
    refresh: Duration,
}

impl ServiceCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self::with_refresh(probe, SERVICES_REFRESH)
    }

    pub(super) fn with_refresh(probe: Arc<dyn PlatformProbe>, refresh: Duration) -> Self {
        Self {
            probe,
            control: RunControl::new(),
            cache: Arc::new(Mutex::new(Vec::new())),
            refresh,
        }
    }

    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        self.control.is_running()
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
        let Some(token) = self.control.start() else {
            return;
        };
        tracing::info!("Starting service collector");
        let cache = self.cache.clone();
        let probe = self.probe.clone();
        let refresh = self.refresh;
        crate::thread_heap::spawn(move || {
            while token.alive() {
                let services = probe.services();
                store(&cache, &token, services);
                std::thread::sleep(refresh);
            }
            finish(&cache, &token);
            tracing::info!("Service collector stopped");
        });
    }

    fn on_disable(&self) {
        if self.control.stop(|| clear(&self.cache)) {
            tracing::info!("Stopping service collector");
        }
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        Samples {
            services: self.cache.lock().map(|c| c.clone()).unwrap_or_default(),
            ..Samples::default()
        }
    }
}
