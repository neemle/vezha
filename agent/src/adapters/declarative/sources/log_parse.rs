//! The `log_parse` source (VEZHA-208 S2): regular expressions over the tail of a file the operator
//! configured.
//!
//! Each metric of the definition is a pattern (`expr`). Every line that matches adds to the metric:
//! a `counter` is the running total since the collector started (one per match, or the number in the
//! `(?P<value>..)` group when the pattern has one), a `rate` is that change per second over the
//! interval, a `gauge` is the last `value` read. Named groups listed in `labels` split the metric into
//! series; the number of series is bounded by the collector's series budget (a series over it is
//! dropped and counted).
//!
//! READING THE FILE is bounded and follows rotation:
//!
//! * the first run starts at the END of the file (history is not replayed) unless the binding says
//!   `from_start = true`;
//! * a run reads at most 8 MiB; what is left is read by the next run;
//! * a line is read up to 16 KiB; a longer line is skipped whole and counted;
//! * rotation by rename (the path now names another file, a different inode on Unix): the old file is
//!   read to its end first, then the new one from its start; truncation in place (`copytruncate`, a
//!   file that got shorter than the position): reading starts again from the beginning;
//! * a file that is not a regular file (a FIFO, a device, a directory) is refused (a FIFO would block
//!   the worker); a missing file is the class `file` for the run, not an error for the agent;
//! * text that is not UTF-8 is read with replacement characters.
//!
//! The patterns run under the limits of `pattern.rs`: no catastrophic backtracking exists in the
//! engine, and a pattern whose compiled form is large is refused when the definition is read.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::sync::Mutex;
use std::time::Instant;

use super::regex_metric::{RegexMetric, LOG_SLOW_AFTER, LOG_STRIKES};
use super::{Source, SourceError};
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::definition::MetricKind;
use crate::adapters::declarative::emit::Emitter;
use crate::adapters::declarative::pattern::MAX_LINE_BYTES;

pub const MAX_BYTES_PER_RUN: usize = 8 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

type LabelSet = Vec<(String, String)>;

#[derive(Default)]
struct Totals {
    /// Cumulative (counters) or last value (gauges), per label set.
    value: HashMap<LabelSet, f64>,
    /// The change since the previous run (for rates).
    interval: HashMap<LabelSet, f64>,
}

#[derive(Default)]
struct Tail {
    file: Option<File>,
    #[cfg(unix)]
    inode: u64,
    /// A first run has been made (the file was tried, whatever came of it).
    attempted: bool,
    carry: Vec<u8>,
    skipping: bool,
    /// Lines skipped for length since the start.
    long_lines: u64,
    /// Lines whose series did not fit the series cap since the previous run.
    dropped: u64,
    last_run: Option<Instant>,
    totals: Vec<Totals>,
}

pub struct LogSource {
    path: String,
    from_start: bool,
    metrics: Vec<RegexMetric>,
    series_cap: usize,
    tail: Mutex<Tail>,
}

impl LogSource {
    pub fn new(plan: &Plan) -> Result<Self, String> {
        Self::with_breaker(plan, LOG_SLOW_AFTER, LOG_STRIKES)
    }

    /// `new` with the breaker of the patterns set (see `regex_metric.rs`: a pattern that takes
    /// `slow_after` on a line `strikes` times is switched off).
    pub fn with_breaker(
        plan: &Plan,
        slow_after: std::time::Duration,
        strikes: u32,
    ) -> Result<Self, String> {
        let path = plan
            .binding
            .file
            .clone()
            .ok_or("a log_parse collector needs file = \"<absolute path of the log>\"")?;
        if !std::path::Path::new(&path).is_absolute() {
            return Err("file must be an absolute path".into());
        }
        let mut metrics = Vec::new();
        for (name, m) in &plan.definition.metrics {
            metrics.push(RegexMetric::new(name, m, slow_after, strikes)?);
        }
        let mut tail = Tail::default();
        tail.totals.resize_with(metrics.len(), Totals::default);
        Ok(Self {
            path,
            from_start: plan.binding.from_start,
            metrics,
            series_cap: plan.series_budget,
            tail: Mutex::new(tail),
        })
    }

    /// Match one line against every pattern.
    fn line(&self, tail: &mut Tail, line: &[u8]) {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end_matches('\r');
        for (i, metric) in self.metrics.iter().enumerate() {
            if metric.switched_off() {
                continue;
            }
            let started = Instant::now();
            let found = metric.re.captures(line);
            if metric.account(started) {
                tracing::error!(
                    metric = %metric.name,
                    "a log pattern took too long on a line too often: it is switched off for this collector"
                );
            }
            let Some(caps) = found else {
                continue;
            };
            let labels = metric.labels_of(&caps);
            let totals = &mut tail.totals[i];
            if !totals.value.contains_key(&labels) && totals.value.len() >= self.series_cap {
                // a series over the budget: dropped, and counted (the `dropped_series` point of the
                // run shows it: a label a remote party can vary fills the cap, QA round F-4)
                tail.dropped += 1;
                continue;
            }
            match metric.kind {
                MetricKind::Gauge => {
                    if let Some(v) = metric.value_of(&caps) {
                        totals.value.insert(labels, v);
                    }
                }
                _ => {
                    let add = if metric.has_value {
                        match metric.value_of(&caps) {
                            Some(v) => v,
                            None => continue,
                        }
                    } else {
                        1.0
                    };
                    *totals.value.entry(labels.clone()).or_insert(0.0) += add;
                    *totals.interval.entry(labels).or_insert(0.0) += add;
                }
            }
        }
    }

    /// Cut `bytes` into lines (carrying a partial line to the next call) and match each.
    fn feed(&self, tail: &mut Tail, bytes: &[u8]) {
        let mut rest = bytes;
        while let Some(nl) = rest.iter().position(|b| *b == b'\n') {
            let (head, after) = rest.split_at(nl);
            rest = &after[1..];
            if tail.skipping {
                tail.skipping = false;
                tail.carry.clear();
                continue;
            }
            if tail.carry.is_empty() {
                if head.len() > MAX_LINE_BYTES {
                    tail.long_lines += 1;
                } else {
                    self.line(tail, head);
                }
            } else if tail.carry.len() + head.len() > MAX_LINE_BYTES {
                tail.long_lines += 1;
                tail.carry.clear();
            } else {
                let mut full = std::mem::take(&mut tail.carry);
                full.extend_from_slice(head);
                self.line(tail, &full);
            }
        }
        if !tail.skipping {
            if tail.carry.len() + rest.len() > MAX_LINE_BYTES {
                tail.carry.clear();
                tail.skipping = true;
                tail.long_lines += 1;
            } else {
                tail.carry.extend_from_slice(rest);
            }
        }
    }

    /// Read what the file has now, at most `budget` bytes; the number of bytes read.
    fn drain_file(&self, tail: &mut Tail, mut file: File, budget: usize) -> (File, usize) {
        let mut read_total = 0;
        let mut buf = vec![0u8; CHUNK];
        while read_total < budget {
            let want = CHUNK.min(budget - read_total);
            match file.read(&mut buf[..want]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    read_total += n;
                    self.feed(tail, &buf[..n]);
                }
            }
        }
        (file, read_total)
    }
}

#[cfg(unix)]
fn open_regular(path: &str) -> Result<(File, u64), SourceError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // O_NONBLOCK: opening a FIFO that has no writer would block the worker; the type is checked
    // on the open file, so that a swap between a check and the open changes nothing
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| SourceError("file"))?;
    let meta = file.metadata().map_err(|_| SourceError("file"))?;
    if !meta.is_file() {
        return Err(SourceError("file"));
    }
    Ok((file, meta.ino()))
}

#[cfg(not(unix))]
fn open_regular(path: &str) -> Result<(File, u64), SourceError> {
    let file = File::open(path).map_err(|_| SourceError("file"))?;
    let meta = file.metadata().map_err(|_| SourceError("file"))?;
    if !meta.is_file() {
        return Err(SourceError("file"));
    }
    Ok((file, 0))
}

#[cfg(unix)]
fn path_inode(path: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.ino())
}

impl Source for LogSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        let tail = &mut *tail;
        let mut budget = MAX_BYTES_PER_RUN;
        // the first attempt of the collector's life honours `from_start`; a file that appears later
        // (it was missing at the start) is new, and is read from its beginning
        let first_attempt = !std::mem::replace(&mut tail.attempted, true);
        if tail.file.is_none() {
            let (mut file, _inode) = open_regular(&self.path)?;
            #[cfg(unix)]
            {
                tail.inode = _inode;
            }
            if first_attempt && !self.from_start {
                use std::io::Seek;
                file.seek(std::io::SeekFrom::End(0))
                    .map_err(|_| SourceError("file"))?;
            }
            tail.file = Some(file);
            tail.last_run = Some(started);
        } else {
            #[cfg(unix)]
            {
                if path_inode(&self.path).is_some_and(|now| now != tail.inode) {
                    // rotated by rename: finish the old file, then start the new one from its beginning
                    if let Some(old) = tail.file.take() {
                        let (_old, read) = self.drain_file(tail, old, budget);
                        budget = budget.saturating_sub(read);
                    }
                    tail.carry.clear();
                    tail.skipping = false;
                    let (file, inode) = open_regular(&self.path)?;
                    tail.inode = inode;
                    tail.file = Some(file);
                }
            }
            // truncated in place: start again from the beginning
            if let Some(file) = tail.file.as_mut() {
                use std::io::Seek;
                let len = file.metadata().map(|m| m.len()).unwrap_or(0);
                let pos = file.stream_position().unwrap_or(0);
                if len < pos {
                    let _ = file.seek(std::io::SeekFrom::Start(0));
                    tail.carry.clear();
                    tail.skipping = false;
                }
            }
        }
        if let Some(file) = tail.file.take() {
            let (file, _) = self.drain_file(tail, file, budget);
            tail.file = Some(file);
        }
        let elapsed = tail
            .last_run
            .map(|t| started.saturating_duration_since(t).as_secs_f64())
            .unwrap_or(0.0);
        tail.last_run = Some(started);
        for (i, metric) in self.metrics.iter().enumerate() {
            let totals = &mut tail.totals[i];
            for (labels, total) in &totals.value {
                let value = match metric.kind {
                    MetricKind::Rate => {
                        if elapsed <= 0.0 {
                            continue;
                        }
                        totals.interval.get(labels).copied().unwrap_or(0.0) / elapsed
                    }
                    _ => *total,
                };
                em.emit(&metric.name, labels, value);
            }
            totals.interval.clear();
        }
        em.dropped += std::mem::take(&mut tail.dropped) as usize;
        Ok(())
    }

    fn stop(&self) {
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        let n = tail.totals.len();
        *tail = Tail::default();
        tail.totals.resize_with(n, Totals::default);
    }
}

#[cfg(test)]
impl LogSource {
    /// Lines skipped because they were over 16 KiB, since the start.
    pub fn long_lines(&self) -> u64 {
        self.tail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .long_lines
    }
}
