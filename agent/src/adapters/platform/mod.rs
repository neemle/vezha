//! The `PlatformProbe` adapters (VEZHA-208 S1).
//!
//! [`HostProbe`] is the probe of the agent: the parts that the `sysinfo` library answers the same way on
//! every platform (CPU usage, memory, interfaces, mounts) live here, each with the library handle it
//! needs between two readings, created at the first reading like the process-wide handles of the old
//! collectors; the parts that differ by operating system sit behind [`KernelCounters`]
//! (the per-core time counters and the block-device counters): `linux.rs` reads `/proc`, `macos.rs`
//! and `windows.rs` answer nothing (as the old collectors did: no iowait and no disk series there),
//! and the one `cfg(target_os)` choice of the lot is the module list below.

use std::sync::{Mutex, MutexGuard};

use sysinfo::{CpuRefreshKind, Disks, Networks, System};

use crate::ports::platform::{
    CoreTimes, CpuUsage, DiskCounters, DiskDetail, FanReading, FileHandles, FilesystemUsage,
    InodeUsage, LoadAverage, MemoryDetail, MemoryUsage, NetCounters, NetInterface, NetLink,
    PlatformProbe, PowerSupply, PressureReading, SensorReading, SnmpCounters, SocketStats,
    SystemCounters, TcpStates, Uptime, VmCounters,
};
use crate::wire::ServiceInfo;

mod stub;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::native_counters;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos::native_counters;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::native_counters;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn native_counters() -> Box<dyn KernelCounters> {
    Box::new(stub::NoCounters)
}

/// The readings that are the operating system's own.
///
/// `cpu_times` and `disk_counters` are what S1 moved here; the rest is the host-metric breadth of S1b.
/// Every method of the breadth has the default answer "nothing", so a platform that has no adapter for
/// a source (macOS, Windows, `stub::NoCounters`) is silent about it without a line of code.
pub(crate) trait KernelCounters: Send + Sync {
    /// Per-core time counters; empty = the platform has none.
    fn cpu_times(&self) -> Vec<CoreTimes>;
    /// Counters of the whole block devices; empty = the platform has none.
    fn disk_counters(&self) -> Vec<DiskCounters>;

    fn load_average(&self) -> Option<LoadAverage> {
        None
    }
    fn uptime(&self) -> Option<Uptime> {
        None
    }
    fn memory_detail(&self) -> Option<MemoryDetail> {
        None
    }
    fn system_counters(&self) -> Option<SystemCounters> {
        None
    }
    fn vm_counters(&self) -> Option<VmCounters> {
        None
    }
    fn disk_detail(&self) -> Vec<DiskDetail> {
        Vec::new()
    }
    fn net_counters(&self) -> Vec<NetCounters> {
        Vec::new()
    }
    fn net_links(&self) -> Vec<NetLink> {
        Vec::new()
    }
    fn tcp_states(&self) -> Option<TcpStates> {
        None
    }
    fn socket_stats(&self) -> Option<SocketStats> {
        None
    }
    fn snmp_counters(&self) -> Option<SnmpCounters> {
        None
    }
    fn pressure(&self) -> Vec<PressureReading> {
        Vec::new()
    }
    fn entropy_bits(&self) -> Option<u64> {
        None
    }
    fn file_handles(&self) -> Option<FileHandles> {
        None
    }
    fn sensors(&self) -> Vec<SensorReading> {
        Vec::new()
    }
    fn fans(&self) -> Vec<FanReading> {
        Vec::new()
    }
    fn power_supplies(&self) -> Vec<PowerSupply> {
        Vec::new()
    }
    fn inode_usage(&self, _mount: &str) -> Option<InodeUsage> {
        None
    }
}

/// The probe of the machine the agent runs on.
pub struct HostProbe {
    // each handle is made at the first reading (the old collectors made theirs at the first sample)
    cpu: Mutex<Option<System>>,
    memory: Mutex<Option<System>>,
    networks: Mutex<Option<Networks>>,
    disks: Mutex<Option<Disks>>,
    counters: Box<dyn KernelCounters>,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl HostProbe {
    /// The probe of this platform.
    pub fn native() -> Self {
        Self::with_counters(native_counters())
    }

    pub(crate) fn with_counters(counters: Box<dyn KernelCounters>) -> Self {
        Self {
            cpu: Mutex::new(None),
            memory: Mutex::new(None),
            networks: Mutex::new(None),
            disks: Mutex::new(None),
            counters,
        }
    }
}

impl PlatformProbe for HostProbe {
    fn cpu_usage(&self) -> CpuUsage {
        let mut guard = locked(&self.cpu);
        let sys = guard.get_or_insert_with(System::new);
        sys.refresh_cpu_specifics(CpuRefreshKind::new().with_cpu_usage());
        CpuUsage {
            total: sys.cpus().iter().map(|c| c.cpu_usage()).sum::<f32>() / sys.cpus().len() as f32,
            cores: sys.cpus().iter().map(|c| c.cpu_usage()).collect(),
        }
    }

    fn cpu_times(&self) -> Vec<CoreTimes> {
        self.counters.cpu_times()
    }

    fn memory(&self) -> MemoryUsage {
        let mut guard = locked(&self.memory);
        let sys = guard.get_or_insert_with(System::new);
        sys.refresh_memory();
        MemoryUsage {
            used_bytes: sys.used_memory(),
            total_bytes: sys.total_memory(),
        }
    }

    fn net_interfaces(&self) -> Vec<NetInterface> {
        let mut guard = locked(&self.networks);
        let nets = guard.get_or_insert_with(Networks::new_with_refreshed_list);
        nets.refresh();
        nets.iter()
            .map(|(name, data)| NetInterface {
                name: name.to_string(),
                rx_bytes: data.received(),
                tx_bytes: data.transmitted(),
            })
            .collect()
    }

    fn filesystems(&self) -> Vec<FilesystemUsage> {
        let mut guard = locked(&self.disks);
        let disks = guard.get_or_insert_with(Disks::new_with_refreshed_list);
        disks.refresh();
        disks
            .iter()
            .map(|disk| FilesystemUsage {
                mount: disk.mount_point().to_string_lossy().to_string(),
                fs_type: disk.file_system().to_string_lossy().to_string(),
                total_bytes: disk.total_space(),
                available_bytes: disk.available_space(),
            })
            .collect()
    }

    fn disk_counters(&self) -> Vec<DiskCounters> {
        self.counters.disk_counters()
    }

    fn services(&self) -> Vec<ServiceInfo> {
        crate::process::services::collect_services()
    }

    fn sensors(&self) -> Vec<SensorReading> {
        self.counters.sensors()
    }

    fn load_average(&self) -> Option<LoadAverage> {
        self.counters.load_average()
    }
    fn uptime(&self) -> Option<Uptime> {
        self.counters.uptime()
    }
    fn memory_detail(&self) -> Option<MemoryDetail> {
        self.counters.memory_detail()
    }
    fn system_counters(&self) -> Option<SystemCounters> {
        self.counters.system_counters()
    }
    fn vm_counters(&self) -> Option<VmCounters> {
        self.counters.vm_counters()
    }
    fn disk_detail(&self) -> Vec<DiskDetail> {
        self.counters.disk_detail()
    }
    fn net_counters(&self) -> Vec<NetCounters> {
        self.counters.net_counters()
    }
    fn net_links(&self) -> Vec<NetLink> {
        self.counters.net_links()
    }
    fn tcp_states(&self) -> Option<TcpStates> {
        self.counters.tcp_states()
    }
    fn socket_stats(&self) -> Option<SocketStats> {
        self.counters.socket_stats()
    }
    fn snmp_counters(&self) -> Option<SnmpCounters> {
        self.counters.snmp_counters()
    }
    fn pressure(&self) -> Vec<PressureReading> {
        self.counters.pressure()
    }
    fn entropy_bits(&self) -> Option<u64> {
        self.counters.entropy_bits()
    }
    fn file_handles(&self) -> Option<FileHandles> {
        self.counters.file_handles()
    }
    fn fans(&self) -> Vec<FanReading> {
        self.counters.fans()
    }
    fn power_supplies(&self) -> Vec<PowerSupply> {
        self.counters.power_supplies()
    }
    fn inode_usage(&self, mount: &str) -> Option<InodeUsage> {
        self.counters.inode_usage(mount)
    }
}

#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod tests;
