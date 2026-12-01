//! The system-wide files of the breadth (VEZHA-208 S1b): `/proc/loadavg`, `/proc/uptime`, the
//! counters of `/proc/stat` that are not per core, `/proc/vmstat`, `/proc/meminfo`, the entropy
//! pool and the file-handle table. Each parser is a function of the text, so that a fixture of the
//! file (or a damaged one) is a test; none of them panics on any text.

use super::text::{kib_to_bytes, parse_f64, parse_u64};
use crate::ports::platform::{
    FileHandles, LoadAverage, MemoryDetail, SystemCounters, Uptime, VmCounters,
};

/// `0.52 0.58 0.59 3/602 12345`: three averages, `running/tasks`, the last pid. The averages and the
/// task counts are all required; a line that lacks one is no reading.
pub(super) fn parse_loadavg(text: &str) -> Option<LoadAverage> {
    let mut fields = text.split_whitespace();
    let one = parse_f64(fields.next()?)?;
    let five = parse_f64(fields.next()?)?;
    let fifteen = parse_f64(fields.next()?)?;
    let (running, tasks) = fields.next()?.split_once('/')?;
    Some(LoadAverage {
        one: one.max(0.0),
        five: five.max(0.0),
        fifteen: fifteen.max(0.0),
        running: parse_u64(running)?,
        tasks: parse_u64(tasks)?,
    })
}

/// `350735.47 234388.90`: seconds up, seconds idle (summed over the cores, so it can exceed the
/// uptime). Only the first is required.
pub(super) fn parse_uptime(text: &str) -> Option<Uptime> {
    let mut fields = text.split_whitespace();
    let up = parse_f64(fields.next()?)?;
    let idle = fields.next().and_then(parse_f64).unwrap_or(0.0);
    Some(Uptime {
        up_seconds: up.max(0.0),
        idle_seconds: idle.max(0.0),
    })
}

/// The lines of `/proc/stat` that are not `cpu*`: `ctxt N`, `intr TOTAL per-irq...`, `softirq
/// TOTAL per-softirq...`, `processes N`, `procs_running N`, `procs_blocked N`. `None` when the text
/// has none of them.
pub(super) fn parse_system_counters(text: &str) -> Option<SystemCounters> {
    let mut found = SystemCounters::default();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(key), Some(value)) = (fields.next(), fields.next().and_then(parse_u64)) else {
            continue;
        };
        match key {
            "ctxt" => found.context_switches = Some(value),
            "intr" => found.interrupts = Some(value),
            "softirq" => found.softirqs = Some(value),
            "processes" => found.forks = Some(value),
            "procs_running" => found.procs_running = Some(value),
            "procs_blocked" => found.procs_blocked = Some(value),
            _ => {}
        }
    }
    (found != SystemCounters::default()).then_some(found)
}

/// `name value` per line. The names the breadth reads: `pswpin`, `pswpout` (pages), `pgpgin`,
/// `pgpgout` (KiB), `pgfault`, `pgmajfault`, `oom_kill`. `None` when it has none of them.
pub(super) fn parse_vmstat(text: &str, page_size_kib: u64) -> Option<VmCounters> {
    let mut found = VmCounters {
        page_size_kib,
        ..VmCounters::default()
    };
    let mut any = false;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        // the key first: the file has 150 lines and seven of them are ours, so the other 140 are
        // not parsed
        let Some(key) = fields.next() else {
            continue;
        };
        let slot = match key {
            "pswpin" => &mut found.swap_in_pages,
            "pswpout" => &mut found.swap_out_pages,
            "pgpgin" => &mut found.pgpgin_kib,
            "pgpgout" => &mut found.pgpgout_kib,
            "pgfault" => &mut found.page_faults,
            "pgmajfault" => &mut found.major_faults,
            "oom_kill" => &mut found.oom_kills,
            _ => continue,
        };
        let Some(value) = fields.next().and_then(parse_u64) else {
            continue;
        };
        *slot = Some(value);
        any = true;
    }
    any.then_some(found)
}

/// `/proc/meminfo`: `Key:   value kB` (the page counts of the huge pages have no unit). Values
/// are bytes. `None` when it holds none of the keys.
pub(super) fn parse_meminfo(text: &str) -> Option<MemoryDetail> {
    let mut m = MemoryDetail::default();
    let mut any = false;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(value) = parts.next().and_then(parse_u64) else {
            continue;
        };
        let bytes = if parts.next() == Some("kB") {
            kib_to_bytes(value)
        } else {
            value
        };
        let slot = match key.trim() {
            "MemTotal" => &mut m.mem_total,
            "MemFree" => &mut m.mem_free,
            "MemAvailable" => &mut m.mem_available,
            "Buffers" => &mut m.buffers,
            "Cached" => &mut m.cached,
            "SwapTotal" => &mut m.swap_total,
            "SwapFree" => &mut m.swap_free,
            "Dirty" => &mut m.dirty,
            "Writeback" => &mut m.writeback,
            "AnonPages" => &mut m.anon_pages,
            "Mapped" => &mut m.mapped,
            "Shmem" => &mut m.shmem,
            "Slab" => &mut m.slab,
            "SReclaimable" => &mut m.sreclaimable,
            "SUnreclaim" => &mut m.sunreclaimable,
            "Committed_AS" => &mut m.committed_as,
            // counts of pages, not bytes
            "HugePages_Total" => {
                m.hugepages_total = Some(value);
                any = true;
                continue;
            }
            "HugePages_Free" => {
                m.hugepages_free = Some(value);
                any = true;
                continue;
            }
            "Hugepagesize" => &mut m.hugepage_size,
            _ => continue,
        };
        *slot = Some(bytes);
        any = true;
    }
    any.then_some(m)
}

/// `/proc/sys/kernel/random/entropy_avail`: one number.
pub(super) fn parse_single_u64(text: &str) -> Option<u64> {
    parse_u64(text.split_whitespace().next()?)
}

/// `/proc/sys/fs/file-nr`: `allocated unused max`.
pub(super) fn parse_file_nr(text: &str) -> Option<FileHandles> {
    let mut fields = text.split_whitespace();
    let allocated = parse_u64(fields.next()?)?;
    let _unused = fields.next()?;
    let max = parse_u64(fields.next()?)?;
    Some(FileHandles { allocated, max })
}
