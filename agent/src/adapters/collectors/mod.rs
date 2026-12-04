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
//! [`native_registry`] is what a stream registers: the natives with the breadth right after the
//! five host collectors it extends. The natives themselves, and their output, are as S1 left them.
//!
//! VEZHA-208 S1c: the breadth is registered through [`host_cadenced`], which gives every KEY the cadence
//! its row of `descriptors.rs` says (the CPU states and swapping every second, the rest every ten, 19
//! low-value keys not at all until the operator's `[host_metrics] extra` names them: `host_config.rs`).
//! The families are as S1b made them; the cadence and the selection are `cadence.rs`.

use std::sync::Arc;

use crate::adapters::config::FileConfigStore;
use crate::adapters::scheduling::MonotonicClock;
use crate::ports::clock::Clock;
use crate::ports::collector::{Collector, Platform};
use crate::ports::platform::PlatformProbe;
use crate::ports::registry::CollectorRegistry;

mod cadence;
mod containers;
mod cpu;
mod cpu_detail;
mod descriptors;
mod disk;
mod disk_detail;
mod filesystem;
mod host_config;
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

pub use cadence::Cadenced;
pub use containers::ContainerCollector;
pub use cpu::CpuCollector;
pub use cpu_detail::CpuDetailCollector;
pub use disk::DiskCollector;
pub use disk_detail::DiskDetailCollector;
pub use filesystem::FilesystemCollector;
pub use host_config::HostMetricsConfig;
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

/// How one family of the breadth is built over a probe and a clock.
type Make = fn(Arc<dyn PlatformProbe>, Arc<dyn Clock>) -> Arc<dyn Collector>;

/// The seven families of the host-metric breadth (VEZHA-208 S1b) by id, in the order they run: what
/// each reports from the same `PlatformProbe`, `clock` being what its rates are measured on. A family
/// emits all of its keys on every run; WHEN each key is sent and which of them are (S1c) is
/// `cadence.rs` over the classes of `descriptors.rs`.
const FAMILIES: [(&str, Make); 7] = [
    ("cpu_detail", |p, c| Arc::new(CpuDetailCollector::new(p, c))),
    ("memory_detail", |p, c| {
        Arc::new(MemoryDetailCollector::new(p, c))
    }),
    ("network_detail", |p, c| {
        Arc::new(NetworkDetailCollector::new(p, c))
    }),
    ("disk_detail", |p, c| {
        Arc::new(DiskDetailCollector::new(p, c))
    }),
    ("network_state", |p, c| {
        Arc::new(NetworkStateCollector::new(p, c))
    }),
    ("inodes", |p, _| Arc::new(InodeCollector::new(p))),
    ("system", |p, _| Arc::new(SystemCollector::new(p))),
];

/// The seven families as S1b registered them: every key on every run, the period of the family. Kept as the
/// reference the cadenced collectors are tested against (a lane's output is the family's output cut to the
/// keys of the lane); a stream registers [`host_cadenced`].
#[cfg(test)]
pub fn host_breadth(
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
) -> Vec<Arc<dyn Collector>> {
    FAMILIES
        .iter()
        .map(|(_, make)| make(probe.clone(), clock.clone()))
        .collect()
}

/// The host-metric breadth of a stream (VEZHA-208 S1b, S1c): the seven families under their own ids,
/// each with the cadence its keys have by default (`descriptors.rs`: the CPU states and swapping every
/// second, the rest every ten) and the opt-in keys `config` switched on (`cadence.rs`).
pub fn host_cadenced(
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
    config: &HostMetricsConfig,
) -> Vec<Arc<dyn Collector>> {
    FAMILIES
        .iter()
        .map(|(id, make)| {
            Arc::new(Cadenced::for_family(id, config, || {
                make(probe.clone(), clock.clone())
            })) as Arc<dyn Collector>
        })
        .collect()
}

/// What a stream collects: the natives of S1, with the breadth of S1b/S1c right after the five host
/// collectors it extends (so the system metrics stay first in the sample and the web points last, which is
/// the order the backend's size cut relies on).
pub fn default_collectors_with(
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
    config: &HostMetricsConfig,
) -> Vec<Arc<dyn Collector>> {
    let mut all = native(probe.clone());
    let at = all
        .iter()
        .position(|c| c.describe().id == "ssl")
        .unwrap_or(all.len());
    all.splice(at..at, host_cadenced(probe, clock, config));
    all
}

/// [`default_collectors_with`] with no opt-in key switched on: what a host with no `[host_metrics]` table
/// collects.
#[cfg(test)]
pub fn default_collectors(
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
) -> Vec<Arc<dyn Collector>> {
    default_collectors_with(probe, clock, &HostMetricsConfig::none())
}

/// A registry of this platform holding the default collectors (all switched off until a feature list or
/// a direct call switches them on), with the opt-in host metrics the operator's `[host_metrics]` table
/// names (`host_config.rs`: `agent.toml` and `conf.d/`, read now; a change takes effect with the next
/// stream).
pub fn native_registry(probe: Arc<dyn PlatformProbe>) -> Arc<CollectorRegistry> {
    native_registry_with(probe, &host_config::load(&FileConfigStore))
}

/// [`native_registry`] with the choice of opt-in host metrics given.
pub fn native_registry_with(
    probe: Arc<dyn PlatformProbe>,
    config: &HostMetricsConfig,
) -> Arc<CollectorRegistry> {
    let registry = Arc::new(CollectorRegistry::new(Platform::current()));
    for collector in default_collectors_with(probe, Arc::new(MonotonicClock::new()), config) {
        registry.register(collector);
    }
    registry
}

#[cfg(test)]
mod breadth_tests;
#[cfg(all(test, unix))]
mod econt_wiring_qa_tests;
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
