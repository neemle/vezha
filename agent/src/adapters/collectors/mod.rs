//! The native collectors of the agent as adapters of the `Collector` port (VEZHA-208 S1): one module per
//! collector, each owning its state (no process-wide caches, no library handles in statics). The
//! host collectors (cpu, memory, network, disk, filesystem, services) read the operating system through
//! the `PlatformProbe` port; the others (ssl, the process, container and web collectors) call the
//! subsystems they always called.
//!
//! [`native`] lists them in the order the sample has always listed their output: cpu, memory,
//! network, disk, filesystem, ssl, then the on-demand ones, the web-stats points after the system
//! metrics. The registry keeps the order.

use std::sync::Arc;

use crate::ports::collector::{Collector, Platform};
use crate::ports::platform::PlatformProbe;
use crate::ports::registry::CollectorRegistry;

mod containers;
mod cpu;
mod disk;
mod filesystem;
mod memory;
mod network;
mod process;
mod run;
mod services;
mod ssl;
mod web;

pub use containers::ContainerCollector;
pub use cpu::CpuCollector;
pub use disk::DiskCollector;
pub use filesystem::FilesystemCollector;
pub use memory::MemoryCollector;
pub use network::NetworkCollector;
pub use process::ProcessCollector;
pub use services::ServiceCollector;
pub use ssl::SslCollector;
pub use web::{web_collectors, StreamWebCollector, WebStatsCollector};

/// The native collectors, each as its own type (a test seeds the caches of the concrete ones).
pub(crate) struct NativeSet {
    pub(crate) cpu: Arc<CpuCollector>,
    pub(crate) memory: Arc<MemoryCollector>,
    pub(crate) network: Arc<NetworkCollector>,
    pub(crate) disk: Arc<DiskCollector>,
    pub(crate) filesystem: Arc<FilesystemCollector>,
    pub(crate) ssl: Arc<SslCollector>,
    pub(crate) processes: Arc<ProcessCollector>,
    pub(crate) containers: Arc<ContainerCollector>,
    pub(crate) services: Arc<ServiceCollector>,
    pub(crate) web_stats: Arc<WebStatsCollector>,
    pub(crate) stream_web: Arc<StreamWebCollector>,
}

impl NativeSet {
    /// New collectors over `probe`.
    pub(crate) fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        let (web_stats, stream_web) = web_collectors();
        Self {
            cpu: Arc::new(CpuCollector::new(probe.clone())),
            memory: Arc::new(MemoryCollector::new(probe.clone())),
            network: Arc::new(NetworkCollector::new(probe.clone())),
            disk: Arc::new(DiskCollector::new(probe.clone())),
            filesystem: Arc::new(FilesystemCollector::new(probe.clone())),
            ssl: Arc::new(SslCollector::new()),
            processes: Arc::new(ProcessCollector::new()),
            containers: Arc::new(ContainerCollector::new()),
            services: Arc::new(ServiceCollector::new(probe)),
            web_stats,
            stream_web,
        }
    }

    /// The collectors in the order the sample has always listed their output.
    pub(crate) fn collectors(&self) -> Vec<Arc<dyn Collector>> {
        vec![
            self.cpu.clone(),
            self.memory.clone(),
            self.network.clone(),
            self.disk.clone(),
            self.filesystem.clone(),
            self.ssl.clone(),
            self.processes.clone(),
            self.containers.clone(),
            self.services.clone(),
            self.web_stats.clone(),
            self.stream_web.clone(),
        ]
    }
}

/// The native collectors, in sample order, over `probe`.
pub fn native(probe: Arc<dyn PlatformProbe>) -> Vec<Arc<dyn Collector>> {
    NativeSet::new(probe).collectors()
}

/// A registry of this platform holding the native collectors (all switched off until a feature list
/// or a direct call switches them on).
pub fn native_registry(probe: Arc<dyn PlatformProbe>) -> Arc<CollectorRegistry> {
    let registry = Arc::new(CollectorRegistry::new(Platform::current()));
    for collector in native(probe) {
        registry.register(collector);
    }
    registry
}

#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod pin_tests;
#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod restart_tests;
#[cfg(test)]
mod tests;
