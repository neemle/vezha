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
/// `cpu` collector of S1 reads `iowait` and `total`; the `cpu_detail` collector of S1b reads the states
/// and takes their differences.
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
    /// Time spent running a guest (already counted in `user`) and a niced guest (in `nice`); S1b.
    pub guest: f64,
    pub guest_nice: f64,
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

/// A temperature sensor (`/sys/class/hwmon` on Linux).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SensorReading {
    pub chip: String,
    pub label: String,
    pub celsius: f64,
}

// ── the readings of the host-metric breadth (VEZHA-208 S1b) ─────────────────────────────────────
//
// Plain data, raw as the kernel counts: a counter is the cumulative value, a gauge the value now, a
// field the platform does not report is `None`. The collectors (`adapters::collectors`) turn them
// into rates and percentages; nothing here is a metric point. Each probe method below has a default
// answer of "nothing" so that a platform without the source (macOS, Windows, a container without
// the file) is silent, not an error.

/// `/proc/loadavg`: the three load averages and the scheduler's task counts.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LoadAverage {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
    /// Kernel scheduling entities that are runnable now.
    pub running: u64,
    /// Kernel scheduling entities that exist (threads, not only processes).
    pub tasks: u64,
}

/// `/proc/uptime`, in seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Uptime {
    pub up_seconds: f64,
    pub idle_seconds: f64,
}

/// `/proc/meminfo`, in bytes (the file counts kB). A line the kernel does not print is `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryDetail {
    pub mem_total: Option<u64>,
    pub mem_free: Option<u64>,
    pub mem_available: Option<u64>,
    pub buffers: Option<u64>,
    pub cached: Option<u64>,
    pub swap_total: Option<u64>,
    pub swap_free: Option<u64>,
    pub dirty: Option<u64>,
    pub writeback: Option<u64>,
    pub anon_pages: Option<u64>,
    pub mapped: Option<u64>,
    pub shmem: Option<u64>,
    pub slab: Option<u64>,
    pub sreclaimable: Option<u64>,
    pub sunreclaimable: Option<u64>,
    pub committed_as: Option<u64>,
    pub hugepages_total: Option<u64>,
    pub hugepages_free: Option<u64>,
    pub hugepage_size: Option<u64>,
}

/// The system-wide counters of `/proc/stat` that are not per core. Cumulative, except the two gauges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemCounters {
    pub context_switches: Option<u64>,
    pub interrupts: Option<u64>,
    pub softirqs: Option<u64>,
    /// Processes and threads created since boot (`processes`).
    pub forks: Option<u64>,
    /// Gauge: tasks in the running state.
    pub procs_running: Option<u64>,
    /// Gauge: tasks blocked on I/O.
    pub procs_blocked: Option<u64>,
}

/// The virtual-memory counters of `/proc/vmstat`, cumulative.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmCounters {
    /// Pages swapped in / out (a page is `page_size_kib`).
    pub swap_in_pages: Option<u64>,
    pub swap_out_pages: Option<u64>,
    /// Kibibytes paged in from / out to the block devices.
    pub pgpgin_kib: Option<u64>,
    pub pgpgout_kib: Option<u64>,
    pub page_faults: Option<u64>,
    pub major_faults: Option<u64>,
    pub oom_kills: Option<u64>,
    pub page_size_kib: u64,
}

/// A block device with every column of `/proc/diskstats` the disk metrics need, cumulative.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskDetail {
    pub device: String,
    pub reads_completed: u64,
    pub reads_merged: u64,
    pub sectors_read: u64,
    /// Milliseconds spent reading and writing (summed over the requests: they overlap).
    pub read_ms: u64,
    pub writes_completed: u64,
    pub writes_merged: u64,
    pub sectors_written: u64,
    pub write_ms: u64,
    /// Gauge: requests in flight now.
    pub in_flight: u64,
    /// Milliseconds the device had at least one request in flight (the utilisation).
    pub io_ms: u64,
    /// Weighted milliseconds in the queue (queue length times time).
    pub weighted_io_ms: u64,
    /// `/sys/block/<dev>/device/ioerr_cnt`, cumulative, where the driver has it.
    pub io_errors: Option<u64>,
}

/// An interface's packet counters (`/proc/net/dev`), cumulative.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetCounters {
    pub name: String,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

/// An interface's link state (`/sys/class/net`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetLink {
    pub name: String,
    /// Mbit/s; `None` where the interface has no speed (virtual ones answer -1 or an error).
    pub speed_mbit: Option<u64>,
}

/// The TCP states a socket can be in as `/proc/net/tcp` lists them (code 1 to 11).
pub const TCP_STATES: [&str; 11] = [
    "established",
    "syn_sent",
    "syn_recv",
    "fin_wait1",
    "fin_wait2",
    "time_wait",
    "close",
    "close_wait",
    "last_ack",
    "listen",
    "closing",
];

/// How many TCP sockets are in each state (IPv4 and IPv6), indexed like [`TCP_STATES`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpStates {
    pub counts: [u64; 11],
}

/// `/proc/net/sockstat` and `sockstat6`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocketStats {
    pub sockets_used: Option<u64>,
    /// Sockets in use by protocol (`tcp`, `udp`, `udplite`, `raw`, `frag`, and the `6` forms).
    pub in_use: Vec<(String, u64)>,
    pub tcp_orphans: Option<u64>,
    pub tcp_allocated: Option<u64>,
    /// Kibibytes of memory the TCP and UDP sockets hold (the file counts pages).
    pub tcp_mem_kib: Option<u64>,
    pub udp_mem_kib: Option<u64>,
}

/// The cumulative protocol counters of `/proc/net/snmp` that the host metrics use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnmpCounters {
    pub tcp_active_opens: Option<u64>,
    pub tcp_passive_opens: Option<u64>,
    pub tcp_attempt_fails: Option<u64>,
    pub tcp_estab_resets: Option<u64>,
    pub tcp_retrans_segs: Option<u64>,
    pub tcp_in_errors: Option<u64>,
    pub tcp_out_resets: Option<u64>,
    pub udp_in_datagrams: Option<u64>,
    pub udp_out_datagrams: Option<u64>,
    pub udp_in_errors: Option<u64>,
    pub udp_no_ports: Option<u64>,
    pub udp_rcvbuf_errors: Option<u64>,
    pub udp_sndbuf_errors: Option<u64>,
    pub ip_in_discards: Option<u64>,
    pub ip_out_discards: Option<u64>,
}

/// One line of `/proc/pressure/<resource>` (pressure stall information): the share of the time some
/// (or all) tasks were stalled, averaged over 10, 60 and 300 seconds, in percent.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PressureLine {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
}

/// The pressure of one resource: `cpu`, `memory` or `io`. `full` is absent where the kernel has no
/// such line (for the CPU).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PressureReading {
    pub resource: String,
    pub some: PressureLine,
    pub full: Option<PressureLine>,
}

/// `/proc/sys/fs/file-nr`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileHandles {
    pub allocated: u64,
    pub max: u64,
}

/// A fan (`fan*_input` of hwmon), in revolutions per minute.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FanReading {
    pub chip: String,
    pub label: String,
    pub rpm: f64,
}

/// A battery's or an adapter's state (`/sys/class/power_supply`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PowerSupply {
    pub name: String,
    /// `Battery` or `Mains`, as the kernel says (any other type is left out).
    pub kind: String,
    pub capacity_pct: Option<f64>,
    pub online: Option<bool>,
}

/// The inodes of a mounted filesystem.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InodeUsage {
    pub total: u64,
    pub free: u64,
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
    /// The temperature sensors; empty where the platform has none (no hwmon, a container).
    fn sensors(&self) -> Vec<SensorReading>;

    // ── the host-metric breadth (S1b): every method answers "nothing" unless an adapter knows better ──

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
    /// Whole block devices with every `/proc/diskstats` column, in the order of the file.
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
    /// Pressure stall information; empty where the kernel has none (a container, an old kernel).
    fn pressure(&self) -> Vec<PressureReading> {
        Vec::new()
    }
    /// Bits of entropy in the kernel pool.
    fn entropy_bits(&self) -> Option<u64> {
        None
    }
    fn file_handles(&self) -> Option<FileHandles> {
        None
    }
    fn fans(&self) -> Vec<FanReading> {
        Vec::new()
    }
    fn power_supplies(&self) -> Vec<PowerSupply> {
        Vec::new()
    }
    /// The inodes of the filesystem mounted at `mount`; `None` where the platform cannot say or the
    /// filesystem has no inode count.
    fn inode_usage(&self, _mount: &str) -> Option<InodeUsage> {
        None
    }
}
