//! Linux: the per-core time counters from `/proc/stat` and the block-device counters from
//! `/proc/diskstats`. The parsers are the old collectors' (`metrics/cpu.rs`, `metrics/disk.rs`) as
//! functions of the text, so that a fixture of either file is a test; the files are read from a
//! root directory (`/proc`), so that a test can give a directory of its own.

use std::io::BufReader;
use std::path::PathBuf;

use super::KernelCounters;
use crate::ports::platform::{
    CoreTimes, DiskCounters, DiskDetail, FanReading, FileHandles, InodeUsage, LoadAverage,
    MemoryDetail, NetCounters, NetLink, PowerSupply, PressureReading, SensorReading, SnmpCounters,
    SocketStats, SystemCounters, TcpStates, Uptime, VmCounters,
};

// the parsers of the host-metric breadth (VEZHA-208 S1b), one module per family of files
mod diskstat;
mod network;
mod sensors;
mod system;
mod text;

pub(super) fn native_counters() -> Box<dyn KernelCounters> {
    Box::new(ProcfsCounters::at("/proc"))
}

/// Reads the counters from the procfs at `root` (and the sysfs at `sys`).
pub(super) struct ProcfsCounters {
    root: PathBuf,
    sys: PathBuf,
    page_size_kib: u64,
}

impl ProcfsCounters {
    pub(super) fn at(root: impl Into<PathBuf>) -> Self {
        Self::with_roots(root, "/sys")
    }

    /// A procfs and a sysfs of their own (a test gives directories it filled).
    pub(super) fn with_roots(root: impl Into<PathBuf>, sys: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            sys: sys.into(),
            page_size_kib: text::page_size_kib(),
        }
    }

    #[cfg(test)]
    pub(super) fn with_page_size_kib(mut self, kib: u64) -> Self {
        self.page_size_kib = kib;
        self
    }

    fn proc_text(&self, relative: &str) -> Option<String> {
        text::read_lossy(&self.root.join(relative))
    }
}

impl KernelCounters for ProcfsCounters {
    fn load_average(&self) -> Option<LoadAverage> {
        system::parse_loadavg(&self.proc_text("loadavg")?)
    }

    fn uptime(&self) -> Option<Uptime> {
        system::parse_uptime(&self.proc_text("uptime")?)
    }

    fn memory_detail(&self) -> Option<MemoryDetail> {
        system::parse_meminfo(&self.proc_text("meminfo")?)
    }

    fn system_counters(&self) -> Option<SystemCounters> {
        system::parse_system_counters(&self.proc_text("stat")?)
    }

    fn vm_counters(&self) -> Option<VmCounters> {
        system::parse_vmstat(&self.proc_text("vmstat")?, self.page_size_kib)
    }

    fn disk_detail(&self) -> Vec<DiskDetail> {
        let Some(text) = self.proc_text("diskstats") else {
            return Vec::new();
        };
        let mut devices = diskstat::parse_disk_detail(&text, is_real_device);
        let sys_block = self.sys.join("block");
        for d in &mut devices {
            d.io_errors = diskstat::read_io_errors(&sys_block, &d.device);
        }
        devices
    }

    fn net_counters(&self) -> Vec<NetCounters> {
        self.proc_text("net/dev")
            .map(|t| network::parse_net_dev(&t))
            .unwrap_or_default()
    }

    fn net_links(&self) -> Vec<NetLink> {
        let sys_net = self.sys.join("class").join("net");
        let Ok(dir) = std::fs::read_dir(&sys_net) else {
            return Vec::new();
        };
        let mut names: Vec<String> = dir
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
            .iter()
            .map(|name| network::read_link(&sys_net, name))
            .collect()
    }

    fn tcp_states(&self) -> Option<TcpStates> {
        let mut states = TcpStates::default();
        let mut opened = false;
        for table in ["net/tcp", "net/tcp6"] {
            if let Ok(file) = std::fs::File::open(self.root.join(table)) {
                opened = true;
                let reader = BufReader::with_capacity(64 * 1024, file);
                network::count_tcp_states(reader, &mut states, network::TCP_LINE_LIMIT);
            }
        }
        opened.then_some(states)
    }

    fn socket_stats(&self) -> Option<SocketStats> {
        let v4 = self.proc_text("net/sockstat");
        let v6 = self.proc_text("net/sockstat6");
        if v4.is_none() && v6.is_none() {
            return None;
        }
        network::parse_sockstat(
            v4.as_deref().unwrap_or(""),
            v6.as_deref().unwrap_or(""),
            self.page_size_kib,
        )
    }

    fn snmp_counters(&self) -> Option<SnmpCounters> {
        network::parse_snmp(&self.proc_text("net/snmp")?)
    }

    fn pressure(&self) -> Vec<PressureReading> {
        ["cpu", "memory", "io"]
            .into_iter()
            .filter_map(|resource| {
                let text = self.proc_text(&format!("pressure/{resource}"))?;
                sensors::parse_pressure(resource, &text)
            })
            .collect()
    }

    fn entropy_bits(&self) -> Option<u64> {
        system::parse_single_u64(&self.proc_text("sys/kernel/random/entropy_avail")?)
    }

    fn file_handles(&self) -> Option<FileHandles> {
        system::parse_file_nr(&self.proc_text("sys/fs/file-nr")?)
    }

    fn sensors(&self) -> Vec<SensorReading> {
        sensors::read_hwmon(&self.sys.join("class")).0
    }

    fn fans(&self) -> Vec<FanReading> {
        sensors::read_hwmon(&self.sys.join("class")).1
    }

    fn power_supplies(&self) -> Vec<PowerSupply> {
        sensors::read_power_supplies(&self.sys.join("class"))
    }

    fn inode_usage(&self, mount: &str) -> Option<InodeUsage> {
        let stat = nix::sys::statvfs::statvfs(std::path::Path::new(mount)).ok()?;
        let total = stat.files() as u64;
        // a filesystem with no inode table (btrfs, some FUSE ones) reports 0: nothing to say
        (total > 0).then(|| InodeUsage {
            total,
            free: (stat.files_free() as u64).min(total),
        })
    }

    fn cpu_times(&self) -> Vec<CoreTimes> {
        match std::fs::read_to_string(self.root.join("stat")) {
            Ok(text) => parse_cpu_times(&text),
            Err(_) => Vec::new(),
        }
    }

    fn disk_counters(&self) -> Vec<DiskCounters> {
        match std::fs::read_to_string(self.root.join("diskstats")) {
            Ok(text) => parse_disk_counters(&text),
            Err(_) => Vec::new(),
        }
    }
}

/// Per-core lines of `/proc/stat`: `cpuN user nice system idle iowait irq softirq steal ...`. The
/// aggregate `cpu` line is skipped; so is a line with fewer than five numbers or all zeros (a core
/// that has not counted a tick yet). Numbers that do not parse are dropped from the line, which
/// shifts the ones after them (as the old parser did).
pub(super) fn parse_cpu_times(text: &str) -> Vec<CoreTimes> {
    let mut results = Vec::new();
    for line in text.lines() {
        // match per-core lines like "cpu0 ...", skip the aggregate "cpu "
        if !line.starts_with("cpu") {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() || fields[0] == "cpu" {
            continue;
        }
        let Some(core_id_str) = fields[0].strip_prefix("cpu") else {
            continue;
        };
        let Ok(core) = core_id_str.parse::<usize>() else {
            continue;
        };
        if fields.len() < 6 {
            continue;
        }
        let values: Vec<f64> = fields[1..]
            .iter()
            .filter_map(|f| f.parse::<f64>().ok())
            .collect();
        if values.len() < 5 {
            continue;
        }
        let total: f64 = values.iter().sum();
        if total == 0.0 {
            continue;
        }
        let at = |i: usize| values.get(i).copied().unwrap_or(0.0);
        results.push(CoreTimes {
            core,
            user: at(0),
            nice: at(1),
            system: at(2),
            idle: at(3),
            iowait: at(4),
            irq: at(5),
            softirq: at(6),
            steal: at(7),
            total,
            guest: at(8),
            guest_nice: at(9),
        });
    }
    results
}

/// Whole block devices only: not a loop, ram or device-mapper entry and not a partition.
fn is_real_device(name: &str) -> bool {
    // Skip common virtual/partition entries.
    if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-") {
        return false;
    }
    // Skip partitions: sda is a disk, sda1 is a partition. Heuristic, kept as it was: the suffix
    // is cut at byte 3, so `xvda1` and `mmcblk0p1` are kept. (A name shorter than 3 bytes has no
    // suffix; the old code sliced past its end and panicked.)
    if name.starts_with("sd")
        || name.starts_with("vd")
        || name.starts_with("xvd")
        || name.starts_with("hd")
    {
        let suffix = name.get(3..).unwrap_or("");
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            return false; // partition like sda1
        }
    }
    if name.starts_with("nvme") && name.contains('p') {
        // nvme0n1 is a disk, nvme0n1p1 is a partition
        let after_n = name.rfind('n').map(|i| &name[i + 1..]).unwrap_or("");
        if after_n.contains('p') {
            return false;
        }
    }
    true
}

/// `/proc/diskstats`: `major minor name reads merged sectors-read ms writes merged sectors-written ...`.
/// A line with fewer than 11 fields is skipped; a counter that does not parse is 0.
pub(super) fn parse_disk_counters(text: &str) -> Vec<DiskCounters> {
    let mut devices = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 11 {
            continue;
        }
        let device = fields[2];
        if !is_real_device(device) {
            continue;
        }
        devices.push(DiskCounters {
            device: device.to_string(),
            reads_completed: fields[3].parse().unwrap_or(0),
            sectors_read: fields[5].parse().unwrap_or(0),
            writes_completed: fields[7].parse().unwrap_or(0),
            sectors_written: fields[9].parse().unwrap_or(0),
        });
    }
    devices
}

#[cfg(test)]
mod breadth_tests;
#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod tests;
