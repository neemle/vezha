//! The descriptors of the host metric keys (VEZHA-208 S1b): for every key the host collectors emit,
//! its unit, whether it is a gauge or a rate, the label names of its series, its group and a
//! sentence of description. ONE table, [`HOST_METRICS`], is the place the frontend's metric catalog
//! (the typed `MetricCatalog` of S13a: key or pattern, label, unit, kind, group, description) is fed
//! from; a collector that emits a key without a row here, or a row nobody emits, fails
//! `descriptor_tests.rs`.
//!
//! The table lists the keys of the five host collectors of S1 (`collector` = `cpu`, `memory`, `network`,
//! `disk`, `filesystem`; pinned and unchanged) and the keys of the breadth collectors of S1b. The ssl and
//! web keys are not host metrics and are not here.
//!
//! Kinds. Every point the agent sends is the value of a moment: `Gauge` is a level (a percentage, a size,
//! a count of things now), `Rate` is a per-second rate the agent computed from a cumulative kernel counter
//! over the measured time between two runs, `Counter` is a cumulative value as the kernel keeps it (none of
//! the host keys is one today: the agent sends rates so that a chart and a threshold need no
//! differencing; the variant is there for the collectors of S2 that read counters from a scrape).

/// What a series of the key is.
#[allow(dead_code)] // read by the catalog export (a probe) and the tests; no runtime consumer until S13a's feed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricKind {
    Gauge,
    Rate,
    #[allow(dead_code)]
    Counter,
}

/// One host metric key.
#[allow(dead_code)] // see MetricKind
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricDescriptor {
    pub key: &'static str,
    /// One of [`UNITS`].
    pub unit: &'static str,
    pub kind: MetricKind,
    /// The chart group: one of [`GROUPS`].
    pub group: &'static str,
    /// The label names of a series of the key, sorted; empty = one series per host.
    pub labels: &'static [&'static str],
    pub description: &'static str,
    /// The id of the collector that emits it (`Collector::describe().id`).
    pub collector: &'static str,
}

/// The units a descriptor may name.
#[allow(dead_code)]
pub const UNITS: &[&str] = &[
    "percent",
    "mib",
    "kib",
    "kib_s",
    "mbit_s",
    "seconds",
    "milliseconds",
    "count",
    "per_second",
    "celsius",
    "rpm",
    "bits",
    "load",
    "boolean",
];

/// The groups a descriptor may name.
#[allow(dead_code)]
pub const GROUPS: &[&str] = &[
    "cpu",
    "load",
    "processes",
    "system",
    "memory",
    "swap",
    "vm",
    "disk",
    "network",
    "sockets",
    "tcp",
    "udp",
    "ip",
    "filesystem",
    "pressure",
    "sensors",
    "power",
];

const fn d(
    collector: &'static str,
    key: &'static str,
    unit: &'static str,
    kind: MetricKind,
    group: &'static str,
    labels: &'static [&'static str],
    description: &'static str,
) -> MetricDescriptor {
    MetricDescriptor {
        key,
        unit,
        kind,
        group,
        labels,
        description,
        collector,
    }
}

use MetricKind::{Gauge, Rate};

/// Every host metric key, by collector, in the order the collectors run. One row a line, so that the
/// table reads as a table (and a row is one diff line).
#[rustfmt::skip]
pub const HOST_METRICS: &[MetricDescriptor] = &[
    // ── cpu (S1) ──
    d("cpu", "cpu.total_pct", "percent", Gauge, "cpu", &[], "CPU in use, average over all cores."),
    d("cpu", "cpu.core_pct", "percent", Gauge, "cpu", &["core"], "CPU in use on one core."),
    d("cpu", "cpu.iowait_pct", "percent", Gauge, "cpu", &[], "Share of CPU time spent waiting for I/O since boot, averaged over the cores. It is a ratio of two counters since boot: it hardly moves on a machine that has been up a while; see cpu.iowait_now_pct."),
    d("cpu", "cpu.core_iowait_pct", "percent", Gauge, "cpu", &["core"], "The same since-boot iowait share, per core."),
    // ── memory (S1) ──
    d("memory", "mem.ram_used_mib", "mib", Gauge, "memory", &[], "RAM in use (total minus available)."),
    d("memory", "mem.ram_total_mib", "mib", Gauge, "memory", &[], "Installed RAM."),
    d("memory", "mem.free_mib", "mib", Gauge, "memory", &[], "RAM not in use (total minus used)."),
    d("memory", "mem.free_pct", "percent", Gauge, "memory", &[], "RAM not in use, as a share of the total."),
    // ── network (S1) ──
    d("network", "net.rx_kib_s", "kib_s", Rate, "network", &["iface"], "Bytes received on an interface in the last second."),
    d("network", "net.tx_kib_s", "kib_s", Rate, "network", &["iface"], "Bytes sent on an interface in the last second."),
    // ── disk (S1) ──
    d("disk", "disk.read_iops", "per_second", Rate, "disk", &["device"], "Read requests completed in the last second."),
    d("disk", "disk.write_iops", "per_second", Rate, "disk", &["device"], "Write requests completed in the last second."),
    d("disk", "disk.read_kib_s", "kib_s", Rate, "disk", &["device"], "Data read from a device in the last second."),
    d("disk", "disk.write_kib_s", "kib_s", Rate, "disk", &["device"], "Data written to a device in the last second."),
    // ── filesystem (S1) ──
    d("filesystem", "fs.total_mib", "mib", Gauge, "filesystem", &["mount"], "Size of a mounted filesystem."),
    d("filesystem", "fs.free_mib", "mib", Gauge, "filesystem", &["mount"], "Space available to unprivileged users on a filesystem."),
    d("filesystem", "fs.free_pct", "percent", Gauge, "filesystem", &["mount"], "Available space as a share of the size."),
    // ── cpu_detail (S1b) ──
    d("cpu_detail", "cpu.user_pct", "percent", Gauge, "cpu", &[], "Share of the CPU time of the last interval spent in user mode, guest time excluded."),
    d("cpu_detail", "cpu.nice_pct", "percent", Gauge, "cpu", &[], "Share spent in user mode at a lowered priority (nice), guest time excluded."),
    d("cpu_detail", "cpu.system_pct", "percent", Gauge, "cpu", &[], "Share spent in kernel mode, interrupt handling excluded."),
    d("cpu_detail", "cpu.idle_pct", "percent", Gauge, "cpu", &[], "Share spent idle."),
    d("cpu_detail", "cpu.iowait_now_pct", "percent", Gauge, "cpu", &[], "Share spent idle with a request on a disk outstanding, in the last interval."),
    d("cpu_detail", "cpu.irq_pct", "percent", Gauge, "cpu", &[], "Share spent servicing hardware interrupts."),
    d("cpu_detail", "cpu.softirq_pct", "percent", Gauge, "cpu", &[], "Share spent servicing software interrupts."),
    d("cpu_detail", "cpu.steal_pct", "percent", Gauge, "cpu", &[], "Share the hypervisor ran something else while this machine had work (virtual machines)."),
    d("cpu_detail", "cpu.guest_pct", "percent", Gauge, "cpu", &[], "Share spent running virtual CPUs of guests (guest and guest_nice)."),
    d("cpu_detail", "load.avg_1m", "load", Gauge, "load", &[], "Load average over 1 minute: runnable plus uninterruptible tasks."),
    d("cpu_detail", "load.avg_5m", "load", Gauge, "load", &[], "Load average over 5 minutes."),
    d("cpu_detail", "load.avg_15m", "load", Gauge, "load", &[], "Load average over 15 minutes."),
    d("cpu_detail", "sys.context_switches_s", "per_second", Rate, "system", &[], "Context switches per second."),
    d("cpu_detail", "sys.interrupts_s", "per_second", Rate, "system", &[], "Hardware interrupts per second."),
    d("cpu_detail", "sys.softirqs_s", "per_second", Rate, "system", &[], "Software interrupts per second."),
    d("cpu_detail", "proc.running", "count", Gauge, "processes", &[], "Tasks in the running state."),
    d("cpu_detail", "proc.blocked", "count", Gauge, "processes", &[], "Tasks blocked waiting for I/O."),
    d("cpu_detail", "proc.tasks_total", "count", Gauge, "processes", &[], "Kernel scheduling entities that exist (threads and processes)."),
    d("cpu_detail", "proc.forks_s", "per_second", Rate, "processes", &[], "Processes and threads created per second."),
    // ── memory_detail (S1b) ──
    d("memory_detail", "mem.available_mib", "mib", Gauge, "memory", &[], "Memory available for new work without swapping (the kernel's estimate)."),
    d("memory_detail", "mem.available_pct", "percent", Gauge, "memory", &[], "Available memory as a share of the total."),
    d("memory_detail", "mem.buffers_mib", "mib", Gauge, "memory", &[], "Memory in block-device buffers."),
    d("memory_detail", "mem.cached_mib", "mib", Gauge, "memory", &[], "Memory in the page cache."),
    d("memory_detail", "mem.slab_mib", "mib", Gauge, "memory", &[], "Memory in kernel slab caches."),
    d("memory_detail", "mem.slab_reclaimable_mib", "mib", Gauge, "memory", &[], "The part of the slab the kernel can reclaim."),
    d("memory_detail", "mem.slab_unreclaimable_mib", "mib", Gauge, "memory", &[], "The part of the slab that cannot be reclaimed."),
    d("memory_detail", "mem.dirty_mib", "mib", Gauge, "memory", &[], "Memory waiting to be written back to disk."),
    d("memory_detail", "mem.writeback_mib", "mib", Gauge, "memory", &[], "Memory being written back to disk now."),
    d("memory_detail", "mem.shmem_mib", "mib", Gauge, "memory", &[], "Shared memory and tmpfs."),
    d("memory_detail", "mem.mapped_mib", "mib", Gauge, "memory", &[], "Files mapped into the address space of processes."),
    d("memory_detail", "mem.anon_mib", "mib", Gauge, "memory", &[], "Memory of processes that is not backed by a file."),
    d("memory_detail", "mem.committed_mib", "mib", Gauge, "memory", &[], "Memory promised to processes (the sum of what they asked for)."),
    d("memory_detail", "mem.hugepages_total", "count", Gauge, "memory", &[], "Huge pages reserved (only on hosts that reserve any)."),
    d("memory_detail", "mem.hugepages_free", "count", Gauge, "memory", &[], "Huge pages reserved and not in use."),
    d("memory_detail", "mem.hugepages_total_mib", "mib", Gauge, "memory", &[], "Memory held by the reserved huge pages."),
    d("memory_detail", "swap.total_mib", "mib", Gauge, "swap", &[], "Swap space (0 on a host without swap)."),
    d("memory_detail", "swap.free_mib", "mib", Gauge, "swap", &[], "Swap space not in use."),
    d("memory_detail", "swap.used_mib", "mib", Gauge, "swap", &[], "Swap space in use."),
    d("memory_detail", "swap.used_pct", "percent", Gauge, "swap", &[], "Swap in use as a share of the swap space."),
    d("memory_detail", "swap.in_kib_s", "kib_s", Rate, "swap", &[], "Data read back from swap per second."),
    d("memory_detail", "swap.out_kib_s", "kib_s", Rate, "swap", &[], "Data written out to swap per second."),
    d("memory_detail", "vm.page_faults_s", "per_second", Rate, "vm", &[], "Page faults per second (minor and major)."),
    d("memory_detail", "vm.major_faults_s", "per_second", Rate, "vm", &[], "Page faults that needed disk I/O, per second."),
    d("memory_detail", "vm.paged_in_kib_s", "kib_s", Rate, "vm", &[], "Data paged in from block devices per second."),
    d("memory_detail", "vm.paged_out_kib_s", "kib_s", Rate, "vm", &[], "Data paged out to block devices per second."),
    d("memory_detail", "vm.oom_kills_s", "per_second", Rate, "vm", &[], "Processes killed by the out-of-memory killer, per second."),
    // ── network_detail (S1b) ──
    d("network_detail", "net.rx_packets_s", "per_second", Rate, "network", &["iface"], "Packets received per second."),
    d("network_detail", "net.tx_packets_s", "per_second", Rate, "network", &["iface"], "Packets sent per second."),
    d("network_detail", "net.rx_errors_s", "per_second", Rate, "network", &["iface"], "Receive errors per second."),
    d("network_detail", "net.tx_errors_s", "per_second", Rate, "network", &["iface"], "Transmit errors per second."),
    d("network_detail", "net.rx_drops_s", "per_second", Rate, "network", &["iface"], "Received packets dropped per second."),
    d("network_detail", "net.tx_drops_s", "per_second", Rate, "network", &["iface"], "Packets to send that were dropped, per second."),
    // ── disk_detail (S1b) ──
    d("disk_detail", "disk.util_pct", "percent", Gauge, "disk", &["device"], "Share of the last interval the device had a request in flight (iostat %util)."),
    d("disk_detail", "disk.await_ms", "milliseconds", Gauge, "disk", &["device"], "Mean time a request took, queue included (iostat await)."),
    d("disk_detail", "disk.read_await_ms", "milliseconds", Gauge, "disk", &["device"], "Mean time a read request took."),
    d("disk_detail", "disk.write_await_ms", "milliseconds", Gauge, "disk", &["device"], "Mean time a write request took."),
    d("disk_detail", "disk.avg_queue", "count", Gauge, "disk", &["device"], "Mean number of requests in the queue (iostat aqu-sz)."),
    d("disk_detail", "disk.inflight", "count", Gauge, "disk", &["device"], "Requests in flight now."),
    d("disk_detail", "disk.read_merged_s", "per_second", Rate, "disk", &["device"], "Read requests merged with an adjacent one, per second."),
    d("disk_detail", "disk.write_merged_s", "per_second", Rate, "disk", &["device"], "Write requests merged with an adjacent one, per second."),
    d("disk_detail", "disk.io_errors_s", "per_second", Rate, "disk", &["device"], "I/O errors counted by the driver, per second (where the driver counts them)."),
    // ── network_state (S1b) ──
    d("network_state", "tcp.connections", "count", Gauge, "tcp", &["state"], "TCP sockets in one state: established, syn_sent, syn_recv, fin_wait1, fin_wait2, time_wait, close, close_wait, last_ack, listen, closing."),
    d("network_state", "sock.total", "count", Gauge, "sockets", &[], "Sockets in use on the host."),
    d("network_state", "sock.in_use", "count", Gauge, "sockets", &["proto"], "Sockets in use by protocol (tcp, udp, udplite, raw, frag and the IPv6 forms)."),
    d("network_state", "sock.tcp_orphans", "count", Gauge, "sockets", &[], "TCP sockets no process holds any more."),
    d("network_state", "sock.tcp_allocated", "count", Gauge, "sockets", &[], "TCP sockets allocated."),
    d("network_state", "sock.tcp_mem_kib", "kib", Gauge, "sockets", &[], "Memory held by TCP sockets."),
    d("network_state", "sock.udp_mem_kib", "kib", Gauge, "sockets", &[], "Memory held by UDP sockets."),
    d("network_state", "tcp.retrans_segs_s", "per_second", Rate, "tcp", &[], "TCP segments retransmitted per second."),
    d("network_state", "tcp.active_opens_s", "per_second", Rate, "tcp", &[], "Connections this host opened per second."),
    d("network_state", "tcp.passive_opens_s", "per_second", Rate, "tcp", &[], "Connections this host accepted per second."),
    d("network_state", "tcp.attempt_fails_s", "per_second", Rate, "tcp", &[], "Failed connection attempts per second."),
    d("network_state", "tcp.estab_resets_s", "per_second", Rate, "tcp", &[], "Established connections reset per second."),
    d("network_state", "tcp.in_errors_s", "per_second", Rate, "tcp", &[], "TCP segments received in error per second."),
    d("network_state", "tcp.out_resets_s", "per_second", Rate, "tcp", &[], "TCP reset segments sent per second."),
    d("network_state", "udp.in_datagrams_s", "per_second", Rate, "udp", &[], "UDP datagrams received per second."),
    d("network_state", "udp.out_datagrams_s", "per_second", Rate, "udp", &[], "UDP datagrams sent per second."),
    d("network_state", "udp.in_errors_s", "per_second", Rate, "udp", &[], "UDP datagrams received in error per second."),
    d("network_state", "udp.no_ports_s", "per_second", Rate, "udp", &[], "UDP datagrams for a port nobody listens on, per second."),
    d("network_state", "udp.rcvbuf_errors_s", "per_second", Rate, "udp", &[], "UDP datagrams lost to a full receive buffer, per second."),
    d("network_state", "udp.sndbuf_errors_s", "per_second", Rate, "udp", &[], "UDP datagrams not sent for a full send buffer, per second."),
    d("network_state", "ip.in_discards_s", "per_second", Rate, "ip", &[], "IP packets discarded on receive per second (no error in them)."),
    d("network_state", "ip.out_discards_s", "per_second", Rate, "ip", &[], "IP packets discarded on send per second."),
    d("network_state", "net.speed_mbit", "mbit_s", Gauge, "network", &["iface"], "Negotiated link speed of an interface that has one."),
    // ── inodes (S1b) ──
    d("inodes", "fs.inodes_total", "count", Gauge, "filesystem", &["mount"], "Inodes of a filesystem."),
    d("inodes", "fs.inodes_free", "count", Gauge, "filesystem", &["mount"], "Inodes not in use."),
    d("inodes", "fs.inodes_used_pct", "percent", Gauge, "filesystem", &["mount"], "Inodes in use as a share of all of them."),
    // ── system (S1b) ──
    d("system", "sys.uptime_s", "seconds", Gauge, "system", &[], "Seconds since boot."),
    d("system", "sys.entropy_bits", "bits", Gauge, "system", &[], "Bits in the kernel's entropy pool."),
    d("system", "sys.fd_allocated", "count", Gauge, "system", &[], "File handles allocated, system-wide."),
    d("system", "sys.fd_max", "count", Gauge, "system", &[], "The system-wide limit of file handles."),
    d("system", "sys.fd_used_pct", "percent", Gauge, "system", &[], "File handles allocated as a share of the limit."),
    d("system", "psi.some_pct", "percent", Gauge, "pressure", &["resource", "window"], "Share of time at least one task was stalled on cpu, memory or io, averaged over 10, 60 and 300 seconds (pressure stall information)."),
    d("system", "psi.full_pct", "percent", Gauge, "pressure", &["resource", "window"], "Share of time all tasks were stalled on memory or io (and cpu on newer kernels)."),
    d("system", "sensor.temp_celsius", "celsius", Gauge, "sensors", &["chip", "label"], "Temperature of a hardware sensor."),
    d("system", "sensor.fan_rpm", "rpm", Gauge, "sensors", &["chip", "label"], "Fan speed."),
    d("system", "power.battery_pct", "percent", Gauge, "power", &["supply"], "Battery charge."),
    d("system", "power.ac_online", "boolean", Gauge, "power", &["supply"], "1 when a mains adapter is plugged in."),
];

/// The descriptor of a metric key, if the host collectors know it.
#[allow(dead_code)]
pub fn descriptor(key: &str) -> Option<&'static MetricDescriptor> {
    HOST_METRICS.iter().find(|m| m.key == key)
}
