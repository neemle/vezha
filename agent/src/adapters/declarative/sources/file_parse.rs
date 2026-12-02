//! The `file_parse` source (VEZHA-208 S2): regular expressions over a `/proc` or `/sys` file.
//!
//! The file is read whole (at most 1 MiB) at every run; each metric of the definition is a pattern
//! with a `(?P<value>..)` group and named groups for its labels; every match is one series (a pattern
//! that matches line after line, as `(?m)^eth0:\s+(?P<value>\d+)`, makes one series per line). Series
//! with the same labels are combined with the metric's `aggregate`; `rate` reads the value as a
//! cumulative counter (the bytes of an interface) and gives its per-second change.
//!
//! WHICH FILE. A definition may name a file (`path`), and a definition is data that may come from
//! elsewhere, so the path is held to a rule: it must be under `/proc/` or `/sys/`, with no `.` or `..`
//! or empty parts, and not one of the files that hold other programs' secrets or memory: anything of
//! a single process (`/proc/<pid>/..`, `/proc/self/..`, `/proc/thread-self/..`: environments, command
//! lines, memory), the kernel's memory and symbol files (`kcore`, `kmsg`, `kallsyms`, `kpage*`, `mem`,
//! `keys`, `key-users`, `sysrq-trigger`), and the debug, security, firmware and BPF parts of `/sys`.
//! The path the file really has (after symbolic links) must still be under `/proc/` or `/sys/`. A
//! file the OPERATOR names in `file = ".."` of the local configuration is the operator's choice and
//! may be any regular file. Label values are cut to 256 bytes, sanitised, and the number of series is
//! bounded by the budget, so even a permitted file cannot be carried off whole.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Mutex;
use std::time::Instant;

use super::regex_metric::{RegexMetric, FILE_SLOW_AFTER, FILE_STRIKES};
use super::{Source, SourceError};
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::emit::{aggregate, apply_kind, Emitter, Groups, RateTracker};
use crate::adapters::declarative::net::open_regular_file;

pub const MAX_FILE_BYTES: usize = 1024 * 1024;
/// The most matches of one pattern read from a file.
pub const MAX_MATCHES: usize = 10_000;

const DENIED_PROC_FIRST: [&str; 13] = [
    "self",
    "thread-self",
    "kcore",
    "kmsg",
    "kallsyms",
    "kpagecount",
    "kpageflags",
    "kpagecgroup",
    "keys",
    "key-users",
    "mem",
    "sysrq-trigger",
    "sched_debug",
];
const DENIED_SYS_PREFIXES: [&str; 10] = [
    "/sys/kernel/debug",
    "/sys/kernel/security",
    "/sys/kernel/tracing",
    "/sys/firmware",
    "/sys/fs/bpf",
    "/sys/fs/selinux",
    // QA round F-5: the identity of the machine (the serial number and the UUID of the board, the
    // chassis and the product are root-only files of sysfs; `/sys/class/dmi` is a link to the second
    // path) and the kernel's own addresses (`vmcoreinfo` holds the KASLR offset, `notes` the build id)
    "/sys/class/dmi",
    "/sys/devices/virtual/dmi",
    "/sys/kernel/vmcoreinfo",
    "/sys/kernel/notes",
];

/// The rule for a path that a definition names.
pub fn check_definition_path(path: &str) -> Result<(), String> {
    let rest = path
        .strip_prefix("/proc/")
        .or_else(|| path.strip_prefix("/sys/"))
        .ok_or("a definition may name only a file under /proc/ or /sys/")?;
    if rest.is_empty()
        || rest
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err("the path has an empty, . or .. part".into());
    }
    if path.chars().any(char::is_control) || path.len() > 256 {
        return Err("the path has a control character or is too long".into());
    }
    if let Some(proc_rest) = path.strip_prefix("/proc/") {
        let first = proc_rest.split('/').next().unwrap_or("");
        if first.chars().all(|c| c.is_ascii_digit()) || DENIED_PROC_FIRST.contains(&first) {
            return Err("that /proc file is per-process or holds memory or secrets".into());
        }
    } else if DENIED_SYS_PREFIXES
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{p}/")))
    {
        return Err("that /sys part is not readable by a definition".into());
    }
    Ok(())
}

/// The files a definition from OUTSIDE (a signed pack, S3) may name: an ALLOWLIST (S2 QA F-5: a denylist of
/// kernel files had already been found short once). It is the rule above AND a path under one of these
/// prefixes, which are the places a monitoring definition reads. `/proc/net` is there with its
/// per-protocol tables; `/proc/<pid>` and the debug and firmware parts are not, nor is anything else.
const PACK_ALLOWED: [&str; 19] = [
    "/proc/stat",
    "/proc/meminfo",
    "/proc/loadavg",
    "/proc/uptime",
    "/proc/vmstat",
    "/proc/diskstats",
    "/proc/pressure/",
    "/proc/net/",
    "/proc/sys/vm/",
    "/proc/sys/fs/",
    "/proc/sys/net/",
    "/proc/interrupts",
    "/proc/softirqs",
    "/proc/swaps",
    "/sys/class/net/",
    "/sys/class/hwmon/",
    "/sys/class/thermal/",
    "/sys/class/power_supply/",
    "/sys/devices/system/",
];

/// The rule for a path named by a definition of a pack: [`check_definition_path`] and the allowlist.
pub fn check_pack_path(path: &str) -> Result<(), String> {
    check_definition_path(path)?;
    if PACK_ALLOWED
        .iter()
        .any(|p| path == p.trim_end_matches('/') || (p.ends_with('/') && path.starts_with(p)))
        || path.starts_with("/sys/block/")
    {
        return Ok(());
    }
    Err("a definition from a pack may name only the files of the allowlist (host counters under /proc and /sys)".into())
}

/// The path a definition's file really has (after symbolic links) must still be under `/proc/` or
/// `/sys/`: a link there that leads elsewhere does not turn the file into any other.
pub fn real_path_allowed(real: &str) -> bool {
    if real.starts_with("/sys/") {
        // a link inside /sys (`/sys/class/dmi/id` is one) that leads to a part the rule refuses
        // by name is refused where it lands (QA round F-5)
        return !DENIED_SYS_PREFIXES
            .iter()
            .any(|p| real == *p || real.starts_with(&format!("{p}/")));
    }
    real.starts_with("/proc/")
}

pub struct FileSource {
    path: String,
    /// The path came from the definition: the real path is checked at every run.
    from_definition: bool,
    metrics: Vec<RegexMetric>,
    rate: Mutex<RateTracker>,
}

impl FileSource {
    pub fn new(plan: &Plan) -> Result<Self, String> {
        Self::with_breaker(plan, FILE_SLOW_AFTER, FILE_STRIKES)
    }

    /// `new` with the breaker of the patterns set (see `regex_metric.rs`: a pattern whose pass over
    /// the file takes `slow_after` `strikes` times is switched off).
    pub fn with_breaker(
        plan: &Plan,
        slow_after: std::time::Duration,
        strikes: u32,
    ) -> Result<Self, String> {
        let (path, from_definition) = match (&plan.binding.file, &plan.definition.source) {
            (Some(file), _) => {
                if !std::path::Path::new(file).is_absolute() {
                    return Err("file must be an absolute path".into());
                }
                (file.clone(), false)
            }
            (None, crate::adapters::declarative::definition::SourceDef::FileParse { path: Some(p) }) => {
                check_definition_path(p)?;
                (p.clone(), true)
            }
            _ => return Err("a file_parse collector needs a path in its definition or file = \"..\" in its table".into()),
        };
        let mut metrics = Vec::new();
        for (name, m) in &plan.definition.metrics {
            metrics.push(RegexMetric::new(name, m, slow_after, strikes)?);
        }
        Ok(Self {
            path,
            from_definition,
            metrics,
            rate: Mutex::new(RateTracker::new(plan.series_budget * 2)),
        })
    }

    pub fn map(&self, content: &str, em: &mut Emitter, now: Instant) {
        let mut tracker = self.rate.lock().unwrap_or_else(|e| e.into_inner());
        for metric in &self.metrics {
            if metric.switched_off() {
                continue;
            }
            let mut groups: Groups = BTreeMap::new();
            let started = Instant::now();
            let matches: Vec<_> = metric.re.captures_iter(content).take(MAX_MATCHES).collect();
            if metric.account(started) {
                tracing::error!(
                    metric = %metric.name,
                    "a file pattern took too long on a file too often: it is switched off for this collector"
                );
            }
            for caps in matches {
                let Some(value) = metric.value_of(&caps) else {
                    em.invalid += 1;
                    continue;
                };
                groups
                    .entry(metric.labels_of(&caps))
                    .or_default()
                    .push(value);
            }
            for (labels, values) in groups {
                let value = aggregate(metric.aggregate, &values);
                if let Some(v) =
                    apply_kind(metric.kind, &mut tracker, &metric.name, &labels, value, now)
                {
                    em.emit(&metric.name, &labels, v);
                }
            }
        }
        tracker.finish_run();
    }
}

impl Source for FileSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        if self.from_definition {
            let real = std::fs::canonicalize(&self.path).map_err(|_| SourceError("file"))?;
            if !real_path_allowed(&real.to_string_lossy()) {
                return Err(SourceError("file"));
            }
        }
        // a regular file only, opened without blocking (a FIFO named by the operator must not hold the worker)
        let file = open_regular_file(&self.path).ok_or(SourceError("file"))?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| SourceError("file"))?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(SourceError("too_large"));
        }
        self.map(&String::from_utf8_lossy(&bytes), em, started);
        Ok(())
    }

    fn stop(&self) {
        self.rate.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}
