//! Which metric keys an alert rule may be made on (VEZHA-208 S11a, orchestrator decision (a) of the S1c QA).
//!
//! The agent sends every host key at the interval of its default class (S1c): `always` every second, `slow` every ten
//! seconds, `opt_in` only when the operator names it. The alert window learns the rhythm of a key
//! (`alerting_cadence`), but until the owner decides that a slow key is a key to alert on, a rule on one is refused
//! when it is made, instead of being stored and never fired. [`ALERT_CATALOG`] is that decision as DATA: one row per
//! key, with its class and the flag [`CatalogKey::alertable`] the owner (and the frontend catalog) flips. The default
//! is the class: only the `always` keys are alertable.
//!
//! The table is a copy of the agent's descriptor table (`agent/src/adapters/collectors/descriptors.rs`, `HOST_METRICS`:
//! key and default class) plus the keys of the agent's other one-second collectors (ssl, web, process) and the licence
//! key the backend injects itself. The crates are separate trees, so the copy is held to the agent's table by a source
//! scan (`vezha-backend`, `alert_catalog_scan_tests.rs`): a row the agent does not have, a key the agent has that this
//! table lacks, or a class that differs, fails it.
//!
//! A key the table does not know is [`Evaluability::Unknown`]: whether it is refused is the policy [`UnknownKeys`] the
//! caller names (the rule form's refusal allows them: a collector the table does not list yet, and the mock agent, must
//! not become unusable for alerting). QA of S11a: such a key is judged with the successor rule of before the slice, so a
//! rule on one works only if the key is sent every second; the `app.` keys of the declarative collectors are the
//! exception (they learn, see below).
//! The check is pure: it takes the catalog as an argument.
//!
//! The same table tells the alert window which keys learn their cadence ([`cadence_policy_for`]): the `slow` and
//! `opt-in` keys do, and so does a key of a declarative collector (the `app.` prefix, QA of S11a, F-2); every other key
//! keeps the successor rule of before the slice.
use crate::alerting_cadence::CadencePolicy;

/// How the agent collects a key by default (the S1c classification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultClass {
    /// Every second.
    Always,
    /// Every ten seconds.
    Slow,
    /// Not at all until the operator names it.
    OptIn,
}

impl DefaultClass {
    /// The ticks (seconds) between two samples of a key of the class: 1 for `always`, 10 for `slow` and for
    /// `opt-in` (the period an opt-in key has once the operator switches it on): the agent's `FAST_S` and `SLOW_S`.
    pub const fn interval_ticks(self) -> u16 {
        match self {
            DefaultClass::Always => 1,
            DefaultClass::Slow | DefaultClass::OptIn => 10,
        }
    }
}

/// One row of the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogKey {
    pub key: &'static str,
    pub class: DefaultClass,
    /// Whether a rule may be made on the key. The default is "the key is `always`"; the owner flips a slow key
    /// here once it is to be offered (the window evaluates it, see `alerting_cadence`).
    pub alertable: bool,
}

/// What the catalog says about a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evaluability {
    /// The key is in the catalog and alertable.
    Evaluable,
    /// The key is in the catalog and not alertable (the class says why).
    NotAlertable(DefaultClass),
    /// The catalog has no row for the key.
    Unknown,
}

/// What to do with a key the catalog does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownKeys {
    Allow,
    Refuse,
}

/// The policy of the rule form today: unknown keys are allowed (see the module text).
pub const UNKNOWN_KEYS: UnknownKeys = UnknownKeys::Allow;

/// Why a key is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRefusal {
    /// A known key that is not alertable.
    NotAlertable(DefaultClass),
    /// An unknown key under [`UnknownKeys::Refuse`].
    Unknown,
}

const fn row(key: &'static str, class: DefaultClass) -> CatalogKey {
    CatalogKey {
        key,
        class,
        alertable: matches!(class, DefaultClass::Always),
    }
}

use DefaultClass::{Always as A, OptIn as O, Slow as S};

/// Every key of the catalog. One row a line, in the order of the agent's table, the other collectors after it.
#[rustfmt::skip]
pub const ALERT_CATALOG: &[CatalogKey] = &[
    // cpu (S1)
    row("cpu.total_pct", A), row("cpu.core_pct", A), row("cpu.iowait_pct", A), row("cpu.core_iowait_pct", A),
    // memory (S1)
    row("mem.ram_used_mib", A), row("mem.ram_total_mib", A), row("mem.free_mib", A), row("mem.free_pct", A),
    // network (S1)
    row("net.rx_kib_s", A), row("net.tx_kib_s", A),
    // disk (S1)
    row("disk.read_iops", A), row("disk.write_iops", A), row("disk.read_kib_s", A), row("disk.write_kib_s", A),
    // filesystem (S1)
    row("fs.total_mib", A), row("fs.free_mib", A), row("fs.free_pct", A),
    // cpu_detail (S1b)
    row("cpu.user_pct", A), row("cpu.nice_pct", A), row("cpu.system_pct", A), row("cpu.idle_pct", A),
    row("cpu.iowait_now_pct", A), row("cpu.irq_pct", A), row("cpu.softirq_pct", A), row("cpu.steal_pct", A),
    row("cpu.guest_pct", A),
    row("load.avg_1m", S), row("load.avg_5m", S), row("load.avg_15m", S),
    row("sys.context_switches_s", S), row("sys.interrupts_s", S), row("sys.softirqs_s", S),
    row("proc.running", S), row("proc.blocked", S), row("proc.tasks_total", S), row("proc.forks_s", S),
    // memory_detail (S1b)
    row("mem.available_mib", S), row("mem.available_pct", S), row("mem.buffers_mib", S), row("mem.cached_mib", S),
    row("mem.slab_mib", S), row("mem.slab_reclaimable_mib", O), row("mem.slab_unreclaimable_mib", O),
    row("mem.dirty_mib", S), row("mem.writeback_mib", S), row("mem.shmem_mib", S), row("mem.mapped_mib", S),
    row("mem.anon_mib", S), row("mem.committed_mib", S),
    row("mem.hugepages_total", O), row("mem.hugepages_free", O), row("mem.hugepages_total_mib", O),
    row("swap.total_mib", S), row("swap.free_mib", S), row("swap.used_mib", S), row("swap.used_pct", S),
    row("swap.in_kib_s", A), row("swap.out_kib_s", A),
    row("vm.page_faults_s", S), row("vm.major_faults_s", A), row("vm.paged_in_kib_s", S),
    row("vm.paged_out_kib_s", S), row("vm.oom_kills_s", A),
    // network_detail (S1b)
    row("net.rx_packets_s", S), row("net.tx_packets_s", S), row("net.rx_errors_s", S), row("net.tx_errors_s", S),
    row("net.rx_drops_s", S), row("net.tx_drops_s", S),
    // disk_detail (S1b)
    row("disk.util_pct", S), row("disk.await_ms", S), row("disk.read_await_ms", S), row("disk.write_await_ms", S),
    row("disk.avg_queue", S), row("disk.inflight", S),
    row("disk.read_merged_s", O), row("disk.write_merged_s", O), row("disk.io_errors_s", O),
    // network_state (S1b)
    row("tcp.connections", S), row("sock.total", S), row("sock.in_use", O), row("sock.tcp_orphans", S),
    row("sock.tcp_allocated", O), row("sock.tcp_mem_kib", S), row("sock.udp_mem_kib", O),
    row("tcp.retrans_segs_s", S), row("tcp.active_opens_s", S), row("tcp.passive_opens_s", S),
    row("tcp.attempt_fails_s", S), row("tcp.estab_resets_s", S), row("tcp.in_errors_s", S),
    row("tcp.out_resets_s", S),
    row("udp.in_datagrams_s", S), row("udp.out_datagrams_s", S), row("udp.in_errors_s", S),
    row("udp.no_ports_s", O), row("udp.rcvbuf_errors_s", O), row("udp.sndbuf_errors_s", O),
    row("ip.in_discards_s", O), row("ip.out_discards_s", O), row("net.speed_mbit", S),
    // inodes (S1b)
    row("fs.inodes_total", S), row("fs.inodes_free", S), row("fs.inodes_used_pct", S),
    // system (S1b)
    row("sys.uptime_s", S), row("sys.entropy_bits", O), row("sys.fd_allocated", S), row("sys.fd_max", O),
    row("sys.fd_used_pct", S), row("psi.some_pct", S), row("psi.full_pct", O),
    row("sensor.temp_celsius", S), row("sensor.fan_rpm", S), row("power.battery_pct", S), row("power.ac_online", S),
    // the other collectors of the agent that send every second: ssl, web statistics, processes
    row("ssl.days_until_expiry", A),
    row("web.requests_per_min", A), row("web.requests_per_sec", A), row("web.error_rate_pct", A),
    row("web.2xx_per_min", A), row("web.3xx_per_min", A), row("web.4xx_per_min", A), row("web.5xx_per_min", A),
    row("proc.cpu_pct", A), row("proc.rss_mib", A), row("proc.iowait_ticks", A), row("proc.read_kib_s", A),
    row("proc.write_kib_s", A),
    // injected by the backend into every message of a licensed server (alert_eval::inject_license_metric)
    row("license.days_until_expiry", A),
];

/// What `catalog` says about `key` (exact match, case sensitive).
pub fn is_evaluable(key: &str, catalog: &[CatalogKey]) -> Evaluability {
    match catalog.iter().find(|row| row.key == key) {
        Some(row) if row.alertable => Evaluability::Evaluable,
        Some(row) => Evaluability::NotAlertable(row.class),
        None => Evaluability::Unknown,
    }
}

/// How the alert window keeps a series of `key` (VEZHA-208 S11a, `alerting_cadence`): a key the catalog lists as
/// `slow` or `opt-in` learns its cadence, starting from the interval of its class; every other key, the one-second
/// keys and the keys the catalog does not know, is [`CadencePolicy::Fixed`], the successor rule of before the slice,
/// so that nothing that works today can change. The one exception is the namespace of the declarative collectors,
/// `app.<definition>.<metric>` ([`is_declarative_key`], the QA of S11a): the operator names those, no table lists them,
/// and their default interval is ten seconds, so they learn from 10 like a `slow` key.
pub fn cadence_policy_for(key: &str, catalog: &[CatalogKey]) -> CadencePolicy {
    match catalog.iter().find(|row| row.key == key) {
        Some(row) if row.class != DefaultClass::Always => CadencePolicy::Learn {
            start: row.class.interval_ticks(),
        },
        Some(_) => CadencePolicy::Fixed,
        // QA of S11a (F-2): a key of a declarative collector (`app.<definition>.<name>`, agent S2/S3) is sent at the
        // `interval_secs` of its collector, ten seconds by default, and no catalog can list it (the names are the
        // operator's). Left `Fixed` such a rule was accepted by the form and never averaged: the trap of F-1 again.
        None if is_declarative_key(key) => CadencePolicy::Learn {
            start: DefaultClass::Slow.interval_ticks(),
        },
        None => CadencePolicy::Fixed,
    }
}

/// The namespace of the declarative collectors of the agent: every key `app.<definition id>.<metric>`
/// (`adapters/declarative/naming.rs::metric_key`).
pub const DECLARATIVE_PREFIX: &str = "app.";

/// Whether `key` is a key of a declarative collector of the agent (the prefix and at least one more character).
pub fn is_declarative_key(key: &str) -> bool {
    key.len() > DECLARATIVE_PREFIX.len() && key.starts_with(DECLARATIVE_PREFIX)
}

/// Whether a rule may be made on `key`: the answer of [`is_evaluable`] under the policy for unknown keys.
pub fn check_alertable_key(
    key: &str,
    catalog: &[CatalogKey],
    unknown: UnknownKeys,
) -> Result<(), KeyRefusal> {
    match is_evaluable(key, catalog) {
        Evaluability::Evaluable => Ok(()),
        Evaluability::NotAlertable(class) => Err(KeyRefusal::NotAlertable(class)),
        Evaluability::Unknown => match unknown {
            UnknownKeys::Allow => Ok(()),
            UnknownKeys::Refuse => Err(KeyRefusal::Unknown),
        },
    }
}
