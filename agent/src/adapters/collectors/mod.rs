//! The native collectors of the agent as adapters of the `Collector` port (VEZHA-208 S1): one module per
//! collector, each owning its state (no process-wide caches, no library handles in statics). The
//! host collectors (cpu, memory, network, disk, filesystem, services) read the operating system through
//! the `PlatformProbe` port; the others (ssl, the process, container and web collectors) call the
//! subsystems they always called.
//!
//! [`native`] lists them in the order the sample has always listed their output: cpu, memory,
//! network, disk, filesystem, ssl, then the on-demand ones, the web-stats points after the system
//! metrics. The registry keeps the order.
//!
//! VEZHA-208 S1b adds the host-metric breadth ([`host_breadth`]): seven collectors over the same
//! `PlatformProbe` (CPU states and load, memory and swap, packet counters, disk queues, TCP states and
//! protocol counters, inodes, the host's own state), each with an interval, a timeout and a series
//! budget (`spec.rs`), their rates measured on the clock they are given (`rate.rs`), and ONE table of
//! descriptors of every host key (`descriptors.rs`) for the frontend's metric catalog.
//! [`default_collectors`] is what a stream registers: the natives with the breadth right after the
//! five host collectors it extends. The natives themselves, and their output, are as S1 left them.

use std::sync::Arc;

use crate::adapters::scheduling::MonotonicClock;
use crate::ports::clock::Clock;
use crate::ports::collector::{Collector, Platform};
use crate::ports::platform::PlatformProbe;
use crate::ports::registry::CollectorRegistry;

mod containers;
mod cpu;
mod cpu_detail;
mod descriptors;
mod disk;
mod disk_detail;
mod filesystem;
mod inodes;
mod memory;
mod memory_detail;
mod network;
mod network_detail;
mod network_state;
mod process;
mod rate;
mod run;
mod services;
mod spec;
mod ssl;
mod system;
mod web;

pub use containers::ContainerCollector;
pub use cpu::CpuCollector;
pub use cpu_detail::CpuDetailCollector;
pub use disk::DiskCollector;
pub use disk_detail::DiskDetailCollector;
pub use filesystem::FilesystemCollector;
pub use inodes::InodeCollector;
pub use memory::MemoryCollector;
pub use memory_detail::MemoryDetailCollector;
pub use network::NetworkCollector;
pub use network_detail::NetworkDetailCollector;
pub use network_state::NetworkStateCollector;
pub use process::ProcessCollector;
pub use services::ServiceCollector;
pub use ssl::SslCollector;
pub use system::SystemCollector;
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

/// The host-metric breadth (VEZHA-208 S1b): the collectors that report what the five host collectors
/// of S1 do not, over the same `PlatformProbe`. Four run every second (the CPU states and load, the
/// memory breakdown and swap, the packet counters, the disk queues), three every ten (TCP states
/// and the network's protocol counters, the inodes, the host's own state: sensors, pressure,
/// uptime); all have a series budget (`spec.rs`). `clock` is what their rates are measured on.
pub fn host_breadth(
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
) -> Vec<Arc<dyn Collector>> {
    vec![
        Arc::new(CpuDetailCollector::new(probe.clone(), clock.clone())),
        Arc::new(MemoryDetailCollector::new(probe.clone(), clock.clone())),
        Arc::new(NetworkDetailCollector::new(probe.clone(), clock.clone())),
        Arc::new(DiskDetailCollector::new(probe.clone(), clock.clone())),
        Arc::new(NetworkStateCollector::new(probe.clone(), clock)),
        Arc::new(InodeCollector::new(probe.clone())),
        Arc::new(SystemCollector::new(probe)),
    ]
}

/// What a stream collects by default: the natives of S1, with the breadth of S1b right after the
/// five host collectors it extends (so the system metrics stay first in the sample and the web
/// points last, which is the order the backend's size cut relies on).
pub fn default_collectors(
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
) -> Vec<Arc<dyn Collector>> {
    let mut all = native(probe.clone());
    let at = all
        .iter()
        .position(|c| c.describe().id == "ssl")
        .unwrap_or(all.len());
    all.splice(at..at, host_breadth(probe, clock));
    all
}

/// A registry of this platform holding the default collectors (all switched off until a feature
/// list or a direct call switches them on).
pub fn native_registry(probe: Arc<dyn PlatformProbe>) -> Arc<CollectorRegistry> {
    let registry = Arc::new(CollectorRegistry::new(Platform::current()));
    for collector in default_collectors(probe, Arc::new(MonotonicClock::new())) {
        registry.register(collector);
    }
    registry
}

#[cfg(test)]
mod breadth_tests;
#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod pin_tests;
#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod restart_tests;
#[cfg(test)]
mod s1b_qa_tests;
#[cfg(test)]
mod tests;
