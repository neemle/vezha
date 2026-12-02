//! The platform probe (VEZHA-208 S1): what the host collectors read from the operating system, as
//! plain data, so that a collector is written once and the per-OS part sits behind this trait
//! (`adapters::platform`: a Linux adapter that reads `/proc`, stubs for macOS and Windows, a
//! `sysinfo` part shared by all).
//!
//! The values are what the old collectors computed from (a counter, a usage in percent, a size in
//! bytes); the conversion into metric points (units, labels, skip rules) is the collector's.
//! `&self` and `Send + Sync`: a probe owns the state it needs between two readings (the previous
//! counters of a library handle) behind its own lock, and may be shared by collectors.

use crate::wire::ServiceInfo;

/// CPU usage in percent as the platform reports it (single precision, like the library behind it).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CpuUsage {
    /// The average over all cores (NaN with no core, as before).
    pub total: f32,
    /// Each core, in core order.
    pub cores: Vec<f32>,
}

/// The time counters of one core (`/proc/stat` on Linux), in the unit of the platform's tick. The
/// iowait collector reads `iowait` and `total`; the other states are there for the CPU-state series of S1b.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CoreTimes {
    pub core: usize,
    pub user: f64,
    pub nice: f64,
    pub system: f64,
    pub idle: f64,
    pub iowait: f64,
    pub irq: f64,
    pub softirq: f64,
    pub steal: f64,
    /// The sum of every counter the platform listed for the core (the guest ones included).
    pub total: f64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryUsage {
    pub used_bytes: u64,
    pub total_bytes: u64,
}

/// Bytes moved by an interface since the previous reading of the probe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetInterface {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilesystemUsage {
    pub mount: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// The cumulative counters of a block device (`/proc/diskstats` on Linux), sectors of 512 bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskCounters {
    pub device: String,
    pub reads_completed: u64,
    pub writes_completed: u64,
    pub sectors_read: u64,
    pub sectors_written: u64,
}

/// A temperature (or other) sensor. No adapter reads sensors yet (S1b): every platform answers an
/// empty list.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SensorReading {
    pub chip: String,
    pub label: String,
    pub celsius: f64,
}

pub trait PlatformProbe: Send + Sync {
    /// Refresh and read the CPU usage.
    fn cpu_usage(&self) -> CpuUsage;
    /// The per-core time counters; empty where the platform has none (macOS, Windows).
    fn cpu_times(&self) -> Vec<CoreTimes>;
    /// Refresh and read the memory in use.
    fn memory(&self) -> MemoryUsage;
    /// Refresh and read the network interfaces.
    fn net_interfaces(&self) -> Vec<NetInterface>;
    /// Refresh and read the mounted filesystems (every one: the collector decides which to report).
    fn filesystems(&self) -> Vec<FilesystemUsage>;
    /// The block devices' counters; only whole disks (no partition, loop, ram or device-mapper
    /// entry); empty where the platform has none (macOS, Windows).
    fn disk_counters(&self) -> Vec<DiskCounters>;
    /// The services of the init system (systemd, launchd); empty where there is no adapter.
    fn services(&self) -> Vec<ServiceInfo>;
    /// The sensors; empty everywhere until S1b (no collector reads them yet).
    #[allow(dead_code)]
    fn sensors(&self) -> Vec<SensorReading>;
}
