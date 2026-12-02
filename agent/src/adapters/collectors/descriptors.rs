//! The descriptors of the host metric keys (VEZHA-208 S1b, S1c): for every key the host collectors emit,
//! its unit, whether it is a gauge or a rate, the label names of its series, its group, a sentence of
//! description and (S1c) HOW IT IS COLLECTED BY DEFAULT. ONE table, [`HOST_METRICS`], is the place the
//! frontend's metric catalog (the typed `MetricCatalog` of S13a: key or pattern, label, unit, kind, group,
//! description) is fed from; a collector that emits a key without a row here, or a row nobody emits, fails
//! the tests of `breadth_tests.rs`.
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
//!
//! Default class (S1c). Every key says how often the agent sends it unless the operator says otherwise, and
//! why: `default` is [`DefaultClass::Always`] (every second), [`DefaultClass::Slow`] (every ten seconds) or
//! [`DefaultClass::OptIn`] (not at all, until the operator names it in `[host_metrics] extra = [..]`),
//! `interval_s` the period in seconds (for an opt-in key: the period it has once switched on), `extra_set`
//! (opt-in keys only) the name of the group of keys the operator switches on together, and `why` the reason,
//! in a sentence. The rule behind the classes: a key is `Always` when its chart or its alert needs the
//! second (the five S1 collectors, the CPU states, swapping, major faults, OOM kills); `Slow` when its value
//! cannot move in a second or is for troubleshooting (a counter read once every ten seconds is the average
//! of the ten); `OptIn` when it is a detail of a detail, a counter few machines keep, or a series that is
//! flat on most hosts. The cadence and the selection are carried out by `cadence.rs`; this table is the
//! one place that decides them.

/// What a series of the key is.
#[allow(dead_code)] // read by the catalog export (a probe) and the tests; no runtime consumer until S13a's feed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricKind {
    Gauge,
    Rate,
    #[allow(dead_code)]
    Counter,
}

/// How a key is collected by default (VEZHA-208 S1c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultClass {
    /// Every second.
    Always,
    /// Every ten seconds.
    Slow,
    /// Not collected until the operator names it (or its group) in `[host_metrics] extra`.
    OptIn,
}

impl DefaultClass {
    /// The name the catalog and the operator's documentation use.
    #[allow(dead_code)] // the catalog export (a probe) and the tests
    pub const fn name(self) -> &'static str {
        match self {
            DefaultClass::Always => "always",
            DefaultClass::Slow => "slow",
            DefaultClass::OptIn => "opt_in",
        }
    }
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
    /// How the key is collected by default (S1c).
    pub default: DefaultClass,
    /// The period of the key in seconds: [`FAST_S`] or [`SLOW_S`]. For an opt-in key, the period it has
    /// once the operator switched it on.
    pub interval_s: u32,
    /// An opt-in key's group, one of [`EXTRA_SETS`]; `None` for the others.
    pub extra_set: Option<&'static str>,
    /// Why the key has this class, in a sentence.
    pub why: &'static str,
}

/// The period of a key of the class `Always`, in seconds (the loop's own tick).
pub const FAST_S: u32 = 1;
/// The period of a key of the class `Slow` (and of an opt-in key once switched on), in seconds.
pub const SLOW_S: u32 = 10;

/// The default class of a row, its period and its opt-in group, in one value so that a row cannot say
/// one without the other.
#[derive(Clone, Copy)]
struct Class {
    default: DefaultClass,
    interval_s: u32,
    extra_set: Option<&'static str>,
}

const ALWAYS: Class = Class {
    default: DefaultClass::Always,
    interval_s: FAST_S,
    extra_set: None,
};
const SLOW: Class = Class {
    default: DefaultClass::Slow,
    interval_s: SLOW_S,
    extra_set: None,
};
const fn opt_in(set: &'static str) -> Class {
    Class {
        default: DefaultClass::OptIn,
        interval_s: SLOW_S,
        extra_set: Some(set),
    }
}

/// The groups of opt-in keys the operator may name in `[host_metrics] extra`, with what each is for. A
/// name here is also accepted for each of its keys singly (`psi.full_pct`), and `all` takes them all.
#[allow(dead_code)] // the operator's names are resolved from it by host_config.rs; the tests read the about text
pub const EXTRA_SETS: &[(&str, &str)] = &[
    ("disk_io_detail", "merged requests and driver I/O errors per disk"),
    ("hugepages", "huge pages reserved, free and their size (hosts that reserve them: databases, virtual machines)"),
    ("network_errors", "the rare UDP and IP drop and buffer-error rates"),
    ("psi_full", "pressure stall time of all tasks (the `full` line) for cpu, memory and io"),
    ("slab_detail", "the reclaimable and unreclaimable parts of the kernel slab"),
    ("socket_detail", "sockets by protocol, allocated TCP sockets, UDP socket memory"),
    ("system_limits", "the entropy pool and the system-wide file handle limit"),
];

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

#[allow(clippy::too_many_arguments)]
const fn d(
    collector: &'static str,
    key: &'static str,
    unit: &'static str,
    kind: MetricKind,
    group: &'static str,
    labels: &'static [&'static str],
    description: &'static str,
    class: Class,
    why: &'static str,
) -> MetricDescriptor {
    MetricDescriptor {
        key,
        unit,
        kind,
        group,
        labels,
        description,
        collector,
        default: class.default,
        interval_s: class.interval_s,
        extra_set: class.extra_set,
        why,
    }
}

use MetricKind::{Gauge, Rate};

// The reasons, once each: a row names the reason that is true of it.
const W_S1: &str = "A key of S1: byte-identical and at its S1 cadence of one second; the live charts and the stock alerts read it.";
const W_CPU_STATE: &str = "The CPU chart stacks all nine states in one second resolution: a state held back would leave a hole in the stack.";
const W_SWAP_RATE: &str =
    "Swapping is what makes a host slow and it comes in bursts: the rate is kept at the second.";
const W_FAULT_RATE: &str =
    "Faults that need the disk show thrashing next to swap traffic: kept at the second.";
const W_OOM: &str = "An event, not a level: a kill must show at the second it happened.";
const W_LOAD: &str = "The kernel recomputes the load averages every five seconds: a one-second sample repeats a value.";
const W_SYS_RATE: &str =
    "A rate whose ten-second average serves a chart as well as the second does: read once a cycle.";
const W_TASKS: &str = "A count of tasks for context beside the CPU states: a spike shorter than ten seconds is the CPU chart's job.";
const W_MEM_LEVEL: &str = "A level of memory that does not move in a second: ten seconds loses nothing a chart or a threshold needs.";
const W_SWAP_SIZE: &str = "The size of swap in use changes with swapping, which has its own rates at one second: the level is read every ten.";
const W_PAGING: &str = "Paging traffic for troubleshooting: the average of ten seconds is the figure an operator reads.";
const W_NET_DETAIL: &str = "Packet, error and drop counts per interface are for troubleshooting; the S1 throughput keys keep the second.";
const W_DISK_DETAIL: &str = "The iostat view of a disk is for troubleshooting a slow disk: a ten-second average is the figure iostat is read at.";
const W_TCP: &str = "Connection and retransmission counters are read as trends: a ten-second average is the figure.";
const W_TCP_STATE: &str =
    "The count of sockets by state changes slowly except in an incident: read every ten seconds.";
const W_SOCK: &str = "A socket count or its memory: a level that moves slowly.";
const W_UDP: &str = "A datagram counter: a ten-second average is the figure.";
const W_LINK: &str =
    "The negotiated speed of a link changes when a cable does: read every ten seconds.";
const W_INODES: &str =
    "Inodes of a filesystem fill over hours: read every ten seconds (one statvfs per mount).";
const W_SYSTEM: &str =
    "A host state that does not move in a second (uptime, handle counts): read every ten seconds.";
const W_PSI_SOME: &str = "Pressure averages are already averaged over 10, 60 and 300 seconds by the kernel: a one-second read repeats them.";
const W_HARDWARE: &str = "A hardware reading (temperature, fan, battery) that moves over minutes: read every ten seconds.";
const W_MERGE: &str = "A detail of a detail: how requests were merged says little beyond the iops and the utilisation, and it is a series per disk.";
const W_IOERR: &str = "A counter few drivers keep (zeros on most disks): a flat series per disk is a row per cycle that says nothing.";
const W_HUGE: &str = "Only hosts that reserve huge pages (databases, virtual machines) have a value: a series nobody else needs.";
const W_SLAB: &str =
    "The two parts of the slab only matter to someone chasing a kernel leak; the total is kept.";
const W_SOCK_DETAIL: &str = "A split of the socket count by protocol, and two figures the totals cover: a flat series per protocol.";
const W_NET_ERR: &str = "Rare UDP and IP error counters, flat on healthy hosts: switched on when a network problem is being chased.";
const W_PSI_FULL: &str = "The `full` pressure line repeats the some line on most hosts and is flat when nothing is stalled: nine series.";
const W_LIMITS: &str = "The entropy pool is constant on current kernels and the file-handle limit is a setting: the use percent is kept.";

/// Every host metric key, by collector, in the order the collectors run. One row a line, so that the
/// table reads as a table (and a row is one diff line).
#[rustfmt::skip]
pub const HOST_METRICS: &[MetricDescriptor] = &[
    // ── cpu (S1) ──
    d("cpu", "cpu.total_pct", "percent", Gauge, "cpu", &[], "CPU in use, average over all cores.", ALWAYS, W_S1),
    d("cpu", "cpu.core_pct", "percent", Gauge, "cpu", &["core"], "CPU in use on one core.", ALWAYS, W_S1),
    d("cpu", "cpu.iowait_pct", "percent", Gauge, "cpu", &[], "Share of CPU time spent waiting for I/O since boot, averaged over the cores. It is a ratio of two counters since boot: it hardly moves on a machine that has been up a while; see cpu.iowait_now_pct.", ALWAYS, W_S1),
    d("cpu", "cpu.core_iowait_pct", "percent", Gauge, "cpu", &["core"], "The same since-boot iowait share, per core.", ALWAYS, W_S1),
    // ── memory (S1) ──
    d("memory", "mem.ram_used_mib", "mib", Gauge, "memory", &[], "RAM in use (total minus available).", ALWAYS, W_S1),
    d("memory", "mem.ram_total_mib", "mib", Gauge, "memory", &[], "Installed RAM.", ALWAYS, W_S1),
    d("memory", "mem.free_mib", "mib", Gauge, "memory", &[], "RAM not in use (total minus used).", ALWAYS, W_S1),
    d("memory", "mem.free_pct", "percent", Gauge, "memory", &[], "RAM not in use, as a share of the total.", ALWAYS, W_S1),
    // ── network (S1) ──
    d("network", "net.rx_kib_s", "kib_s", Rate, "network", &["iface"], "Bytes received on an interface in the last second.", ALWAYS, W_S1),
    d("network", "net.tx_kib_s", "kib_s", Rate, "network", &["iface"], "Bytes sent on an interface in the last second.", ALWAYS, W_S1),
    // ── disk (S1) ──
    d("disk", "disk.read_iops", "per_second", Rate, "disk", &["device"], "Read requests completed in the last second.", ALWAYS, W_S1),
    d("disk", "disk.write_iops", "per_second", Rate, "disk", &["device"], "Write requests completed in the last second.", ALWAYS, W_S1),
    d("disk", "disk.read_kib_s", "kib_s", Rate, "disk", &["device"], "Data read from a device in the last second.", ALWAYS, W_S1),
    d("disk", "disk.write_kib_s", "kib_s", Rate, "disk", &["device"], "Data written to a device in the last second.", ALWAYS, W_S1),
    // ── filesystem (S1) ──
    d("filesystem", "fs.total_mib", "mib", Gauge, "filesystem", &["mount"], "Size of a mounted filesystem.", ALWAYS, W_S1),
    d("filesystem", "fs.free_mib", "mib", Gauge, "filesystem", &["mount"], "Space available to unprivileged users on a filesystem.", ALWAYS, W_S1),
    d("filesystem", "fs.free_pct", "percent", Gauge, "filesystem", &["mount"], "Available space as a share of the size.", ALWAYS, W_S1),
    // ── cpu_detail (S1b) ──
    d("cpu_detail", "cpu.user_pct", "percent", Gauge, "cpu", &[], "Share of the CPU time of the last interval spent in user mode, guest time excluded.", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "cpu.nice_pct", "percent", Gauge, "cpu", &[], "Share spent in user mode at a lowered priority (nice), guest time excluded.", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "cpu.system_pct", "percent", Gauge, "cpu", &[], "Share spent in kernel mode, interrupt handling excluded.", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "cpu.idle_pct", "percent", Gauge, "cpu", &[], "Share spent idle.", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "cpu.iowait_now_pct", "percent", Gauge, "cpu", &[], "Share spent idle with a request on a disk outstanding, in the last interval.", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "cpu.irq_pct", "percent", Gauge, "cpu", &[], "Share spent servicing hardware interrupts.", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "cpu.softirq_pct", "percent", Gauge, "cpu", &[], "Share spent servicing software interrupts.", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "cpu.steal_pct", "percent", Gauge, "cpu", &[], "Share the hypervisor ran something else while this machine had work (virtual machines).", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "cpu.guest_pct", "percent", Gauge, "cpu", &[], "Share spent running virtual CPUs of guests (guest and guest_nice).", ALWAYS, W_CPU_STATE),
    d("cpu_detail", "load.avg_1m", "load", Gauge, "load", &[], "Load average over 1 minute: runnable plus uninterruptible tasks.", SLOW, W_LOAD),
    d("cpu_detail", "load.avg_5m", "load", Gauge, "load", &[], "Load average over 5 minutes.", SLOW, W_LOAD),
    d("cpu_detail", "load.avg_15m", "load", Gauge, "load", &[], "Load average over 15 minutes.", SLOW, W_LOAD),
    d("cpu_detail", "sys.context_switches_s", "per_second", Rate, "system", &[], "Context switches per second.", SLOW, W_SYS_RATE),
    d("cpu_detail", "sys.interrupts_s", "per_second", Rate, "system", &[], "Hardware interrupts per second.", SLOW, W_SYS_RATE),
    d("cpu_detail", "sys.softirqs_s", "per_second", Rate, "system", &[], "Software interrupts per second.", SLOW, W_SYS_RATE),
    d("cpu_detail", "proc.running", "count", Gauge, "processes", &[], "Tasks in the running state.", SLOW, W_TASKS),
    d("cpu_detail", "proc.blocked", "count", Gauge, "processes", &[], "Tasks blocked waiting for I/O.", SLOW, W_TASKS),
    d("cpu_detail", "proc.tasks_total", "count", Gauge, "processes", &[], "Kernel scheduling entities that exist (threads and processes).", SLOW, W_TASKS),
    d("cpu_detail", "proc.forks_s", "per_second", Rate, "processes", &[], "Processes and threads created per second.", SLOW, W_SYS_RATE),
    // ── memory_detail (S1b) ──
    d("memory_detail", "mem.available_mib", "mib", Gauge, "memory", &[], "Memory available for new work without swapping (the kernel's estimate).", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.available_pct", "percent", Gauge, "memory", &[], "Available memory as a share of the total.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.buffers_mib", "mib", Gauge, "memory", &[], "Memory in block-device buffers.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.cached_mib", "mib", Gauge, "memory", &[], "Memory in the page cache.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.slab_mib", "mib", Gauge, "memory", &[], "Memory in kernel slab caches.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.slab_reclaimable_mib", "mib", Gauge, "memory", &[], "The part of the slab the kernel can reclaim.", opt_in("slab_detail"), W_SLAB),
    d("memory_detail", "mem.slab_unreclaimable_mib", "mib", Gauge, "memory", &[], "The part of the slab that cannot be reclaimed.", opt_in("slab_detail"), W_SLAB),
    d("memory_detail", "mem.dirty_mib", "mib", Gauge, "memory", &[], "Memory waiting to be written back to disk.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.writeback_mib", "mib", Gauge, "memory", &[], "Memory being written back to disk now.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.shmem_mib", "mib", Gauge, "memory", &[], "Shared memory and tmpfs.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.mapped_mib", "mib", Gauge, "memory", &[], "Files mapped into the address space of processes.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.anon_mib", "mib", Gauge, "memory", &[], "Memory of processes that is not backed by a file.", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.committed_mib", "mib", Gauge, "memory", &[], "Memory promised to processes (the sum of what they asked for).", SLOW, W_MEM_LEVEL),
    d("memory_detail", "mem.hugepages_total", "count", Gauge, "memory", &[], "Huge pages reserved (only on hosts that reserve any).", opt_in("hugepages"), W_HUGE),
    d("memory_detail", "mem.hugepages_free", "count", Gauge, "memory", &[], "Huge pages reserved and not in use.", opt_in("hugepages"), W_HUGE),
    d("memory_detail", "mem.hugepages_total_mib", "mib", Gauge, "memory", &[], "Memory held by the reserved huge pages.", opt_in("hugepages"), W_HUGE),
    d("memory_detail", "swap.total_mib", "mib", Gauge, "swap", &[], "Swap space (0 on a host without swap).", SLOW, W_SWAP_SIZE),
    d("memory_detail", "swap.free_mib", "mib", Gauge, "swap", &[], "Swap space not in use.", SLOW, W_SWAP_SIZE),
    d("memory_detail", "swap.used_mib", "mib", Gauge, "swap", &[], "Swap space in use.", SLOW, W_SWAP_SIZE),
    d("memory_detail", "swap.used_pct", "percent", Gauge, "swap", &[], "Swap in use as a share of the swap space.", SLOW, W_SWAP_SIZE),
    d("memory_detail", "swap.in_kib_s", "kib_s", Rate, "swap", &[], "Data read back from swap per second.", ALWAYS, W_SWAP_RATE),
    d("memory_detail", "swap.out_kib_s", "kib_s", Rate, "swap", &[], "Data written out to swap per second.", ALWAYS, W_SWAP_RATE),
    d("memory_detail", "vm.page_faults_s", "per_second", Rate, "vm", &[], "Page faults per second (minor and major).", SLOW, W_PAGING),
    d("memory_detail", "vm.major_faults_s", "per_second", Rate, "vm", &[], "Page faults that needed disk I/O, per second.", ALWAYS, W_FAULT_RATE),
    d("memory_detail", "vm.paged_in_kib_s", "kib_s", Rate, "vm", &[], "Data paged in from block devices per second.", SLOW, W_PAGING),
    d("memory_detail", "vm.paged_out_kib_s", "kib_s", Rate, "vm", &[], "Data paged out to block devices per second.", SLOW, W_PAGING),
    d("memory_detail", "vm.oom_kills_s", "per_second", Rate, "vm", &[], "Processes killed by the out-of-memory killer, per second.", ALWAYS, W_OOM),
    // ── network_detail (S1b) ──
    d("network_detail", "net.rx_packets_s", "per_second", Rate, "network", &["iface"], "Packets received per second.", SLOW, W_NET_DETAIL),
    d("network_detail", "net.tx_packets_s", "per_second", Rate, "network", &["iface"], "Packets sent per second.", SLOW, W_NET_DETAIL),
    d("network_detail", "net.rx_errors_s", "per_second", Rate, "network", &["iface"], "Receive errors per second.", SLOW, W_NET_DETAIL),
    d("network_detail", "net.tx_errors_s", "per_second", Rate, "network", &["iface"], "Transmit errors per second.", SLOW, W_NET_DETAIL),
    d("network_detail", "net.rx_drops_s", "per_second", Rate, "network", &["iface"], "Received packets dropped per second.", SLOW, W_NET_DETAIL),
    d("network_detail", "net.tx_drops_s", "per_second", Rate, "network", &["iface"], "Packets to send that were dropped, per second.", SLOW, W_NET_DETAIL),
    // ── disk_detail (S1b) ──
    d("disk_detail", "disk.util_pct", "percent", Gauge, "disk", &["device"], "Share of the last interval the device had a request in flight (iostat %util).", SLOW, W_DISK_DETAIL),
    d("disk_detail", "disk.await_ms", "milliseconds", Gauge, "disk", &["device"], "Mean time a request took, queue included (iostat await).", SLOW, W_DISK_DETAIL),
    d("disk_detail", "disk.read_await_ms", "milliseconds", Gauge, "disk", &["device"], "Mean time a read request took.", SLOW, W_DISK_DETAIL),
    d("disk_detail", "disk.write_await_ms", "milliseconds", Gauge, "disk", &["device"], "Mean time a write request took.", SLOW, W_DISK_DETAIL),
    d("disk_detail", "disk.avg_queue", "count", Gauge, "disk", &["device"], "Mean number of requests in the queue (iostat aqu-sz).", SLOW, W_DISK_DETAIL),
    d("disk_detail", "disk.inflight", "count", Gauge, "disk", &["device"], "Requests in flight now.", SLOW, W_DISK_DETAIL),
    d("disk_detail", "disk.read_merged_s", "per_second", Rate, "disk", &["device"], "Read requests merged with an adjacent one, per second.", opt_in("disk_io_detail"), W_MERGE),
    d("disk_detail", "disk.write_merged_s", "per_second", Rate, "disk", &["device"], "Write requests merged with an adjacent one, per second.", opt_in("disk_io_detail"), W_MERGE),
    d("disk_detail", "disk.io_errors_s", "per_second", Rate, "disk", &["device"], "I/O errors counted by the driver, per second (where the driver counts them).", opt_in("disk_io_detail"), W_IOERR),
    // ── network_state (S1b) ──
    d("network_state", "tcp.connections", "count", Gauge, "tcp", &["state"], "TCP sockets in one state: established, syn_sent, syn_recv, fin_wait1, fin_wait2, time_wait, close, close_wait, last_ack, listen, closing.", SLOW, W_TCP_STATE),
    d("network_state", "sock.total", "count", Gauge, "sockets", &[], "Sockets in use on the host.", SLOW, W_SOCK),
    d("network_state", "sock.in_use", "count", Gauge, "sockets", &["proto"], "Sockets in use by protocol (tcp, udp, udplite, raw, frag and the IPv6 forms).", opt_in("socket_detail"), W_SOCK_DETAIL),
    d("network_state", "sock.tcp_orphans", "count", Gauge, "sockets", &[], "TCP sockets no process holds any more.", SLOW, W_SOCK),
    d("network_state", "sock.tcp_allocated", "count", Gauge, "sockets", &[], "TCP sockets allocated.", opt_in("socket_detail"), W_SOCK_DETAIL),
    d("network_state", "sock.tcp_mem_kib", "kib", Gauge, "sockets", &[], "Memory held by TCP sockets.", SLOW, W_SOCK),
    d("network_state", "sock.udp_mem_kib", "kib", Gauge, "sockets", &[], "Memory held by UDP sockets.", opt_in("socket_detail"), W_SOCK_DETAIL),
    d("network_state", "tcp.retrans_segs_s", "per_second", Rate, "tcp", &[], "TCP segments retransmitted per second.", SLOW, W_TCP),
    d("network_state", "tcp.active_opens_s", "per_second", Rate, "tcp", &[], "Connections this host opened per second.", SLOW, W_TCP),
    d("network_state", "tcp.passive_opens_s", "per_second", Rate, "tcp", &[], "Connections this host accepted per second.", SLOW, W_TCP),
    d("network_state", "tcp.attempt_fails_s", "per_second", Rate, "tcp", &[], "Failed connection attempts per second.", SLOW, W_TCP),
    d("network_state", "tcp.estab_resets_s", "per_second", Rate, "tcp", &[], "Established connections reset per second.", SLOW, W_TCP),
    d("network_state", "tcp.in_errors_s", "per_second", Rate, "tcp", &[], "TCP segments received in error per second.", SLOW, W_TCP),
    d("network_state", "tcp.out_resets_s", "per_second", Rate, "tcp", &[], "TCP reset segments sent per second.", SLOW, W_TCP),
    d("network_state", "udp.in_datagrams_s", "per_second", Rate, "udp", &[], "UDP datagrams received per second.", SLOW, W_UDP),
    d("network_state", "udp.out_datagrams_s", "per_second", Rate, "udp", &[], "UDP datagrams sent per second.", SLOW, W_UDP),
    d("network_state", "udp.in_errors_s", "per_second", Rate, "udp", &[], "UDP datagrams received in error per second.", SLOW, W_UDP),
    d("network_state", "udp.no_ports_s", "per_second", Rate, "udp", &[], "UDP datagrams for a port nobody listens on, per second.", opt_in("network_errors"), W_NET_ERR),
    d("network_state", "udp.rcvbuf_errors_s", "per_second", Rate, "udp", &[], "UDP datagrams lost to a full receive buffer, per second.", opt_in("network_errors"), W_NET_ERR),
    d("network_state", "udp.sndbuf_errors_s", "per_second", Rate, "udp", &[], "UDP datagrams not sent for a full send buffer, per second.", opt_in("network_errors"), W_NET_ERR),
    d("network_state", "ip.in_discards_s", "per_second", Rate, "ip", &[], "IP packets discarded on receive per second (no error in them).", opt_in("network_errors"), W_NET_ERR),
    d("network_state", "ip.out_discards_s", "per_second", Rate, "ip", &[], "IP packets discarded on send per second.", opt_in("network_errors"), W_NET_ERR),
    d("network_state", "net.speed_mbit", "mbit_s", Gauge, "network", &["iface"], "Negotiated link speed of an interface that has one.", SLOW, W_LINK),
    // ── inodes (S1b) ──
    d("inodes", "fs.inodes_total", "count", Gauge, "filesystem", &["mount"], "Inodes of a filesystem.", SLOW, W_INODES),
    d("inodes", "fs.inodes_free", "count", Gauge, "filesystem", &["mount"], "Inodes not in use.", SLOW, W_INODES),
    d("inodes", "fs.inodes_used_pct", "percent", Gauge, "filesystem", &["mount"], "Inodes in use as a share of all of them.", SLOW, W_INODES),
    // ── system (S1b) ──
    d("system", "sys.uptime_s", "seconds", Gauge, "system", &[], "Seconds since boot.", SLOW, W_SYSTEM),
    d("system", "sys.entropy_bits", "bits", Gauge, "system", &[], "Bits in the kernel's entropy pool.", opt_in("system_limits"), W_LIMITS),
    d("system", "sys.fd_allocated", "count", Gauge, "system", &[], "File handles allocated, system-wide.", SLOW, W_SYSTEM),
    d("system", "sys.fd_max", "count", Gauge, "system", &[], "The system-wide limit of file handles.", opt_in("system_limits"), W_LIMITS),
    d("system", "sys.fd_used_pct", "percent", Gauge, "system", &[], "File handles allocated as a share of the limit.", SLOW, W_SYSTEM),
    d("system", "psi.some_pct", "percent", Gauge, "pressure", &["resource", "window"], "Share of time at least one task was stalled on cpu, memory or io, averaged over 10, 60 and 300 seconds (pressure stall information).", SLOW, W_PSI_SOME),
    d("system", "psi.full_pct", "percent", Gauge, "pressure", &["resource", "window"], "Share of time all tasks were stalled on memory or io (and cpu on newer kernels).", opt_in("psi_full"), W_PSI_FULL),
    d("system", "sensor.temp_celsius", "celsius", Gauge, "sensors", &["chip", "label"], "Temperature of a hardware sensor.", SLOW, W_HARDWARE),
    d("system", "sensor.fan_rpm", "rpm", Gauge, "sensors", &["chip", "label"], "Fan speed.", SLOW, W_HARDWARE),
    d("system", "power.battery_pct", "percent", Gauge, "power", &["supply"], "Battery charge.", SLOW, W_HARDWARE),
    d("system", "power.ac_online", "boolean", Gauge, "power", &["supply"], "1 when a mains adapter is plugged in.", SLOW, W_HARDWARE),
];

/// The descriptor of a metric key, if the host collectors know it.
#[allow(dead_code)]
pub fn descriptor(key: &str) -> Option<&'static MetricDescriptor> {
    HOST_METRICS.iter().find(|m| m.key == key)
}
