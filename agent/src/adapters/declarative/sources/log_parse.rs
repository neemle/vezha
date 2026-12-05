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
//! * rotation by rename (the path now names another file: a different inode on Unix, a different volume
//!   serial number and file index on Windows, see `file_identity.rs`): the old file is read to its end
//!   first, then the new one from its start; a file deleted under the tail on Windows is let go the same
//!   way. The end of the old file is read ACROSS runs when it does not fit the budget of one (S4c-2: it
//!   used to be dropped without a count): the old file waits in a queue of at most [`MAX_RETIRED`] files and
//!   is read before the new one, in order. What is really given up is counted: a file over the queue, and
//!   on Windows a file that is deleted, still waits for the handle and keeps the log from being opened (the
//!   handle is let go so that the writer can create the name), as `dropped_series` of the run (one per file) with the unread bytes in
//!   the log of the agent. Memory stays bounded: five handles and five partial lines of at most 16 KiB;
//! * truncation in place (`copytruncate`, a file that got shorter than the position, OR that was truncated
//!   and grew past the position again before the next look: the bytes before the position are compared with
//!   what was read, see `file_shape.rs`): reading starts again from the beginning; a file that is gone for a
//!   while (renamed away, not yet created again) is read on through the handle until the path names a file
//!   again;
//! * a file that is not a regular file (a FIFO, a device, a directory) is refused (a FIFO would block
//!   the worker); a missing file is the class `file` for the run, not an error for the agent;
//! * text that is not UTF-8 is read with replacement characters.
//!
//! The patterns run under the limits of `pattern.rs`: no catastrophic backtracking exists in the
//! engine, and a pattern whose compiled form is large is refused when the definition is read.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek};
use std::sync::Mutex;
use std::time::Instant;

use super::file_identity::{self, Identify, Identity, Native, Verdict};
use super::file_shape::Shape;
use super::regex_metric::{RegexMetric, LOG_SLOW_AFTER, LOG_STRIKES};
use super::{Source, SourceError};
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::definition::MetricKind;
use crate::adapters::declarative::emit::Emitter;
use crate::adapters::declarative::pattern::MAX_LINE_BYTES;

pub const MAX_BYTES_PER_RUN: usize = 8 * 1024 * 1024;
/// How many rotated-away files may wait to be read to their end (S4c-2). Over it the oldest is given up
/// and counted.
pub const MAX_RETIRED: usize = 4;
const CHUNK: usize = 64 * 1024;

type LabelSet = Vec<(String, String)>;

#[derive(Default)]
struct Totals {
    /// Cumulative (counters) or last value (gauges), per label set.
    value: HashMap<LabelSet, f64>,
    /// The change since the previous run (for rates).
    interval: HashMap<LabelSet, f64>,
}

/// The line state of the file being read: a partial line carried to the next read, and a line too long
/// that is skipped to its end. Each file in the queue has its own.
#[derive(Default)]
struct Cut {
    carry: Vec<u8>,
    skipping: bool,
}

/// A file that was rotated away with a part not read yet (S4c-2).
struct Retired {
    file: File,
    cut: Cut,
}

/// How a read of a file ended.
struct Drained {
    read: usize,
    /// The end of the file was reached (or the read failed): nothing more to read now.
    eof: bool,
}

#[derive(Default)]
struct Tail {
    file: Option<File>,
    /// Who the file held open is (the inode on Unix; see `file_identity.rs`).
    held: Identity,
    /// What was read of it, to see a truncation that regrew (see `file_shape.rs`).
    shape: Shape,
    /// A first run has been made (the file was tried, whatever came of it).
    attempted: bool,
    cut: Cut,
    /// Rotated-away files whose end is not read yet, oldest first.
    retired: VecDeque<Retired>,
    /// Lines skipped for length since the start.
    long_lines: u64,
    /// Lines whose series did not fit the series cap since the previous run.
    dropped: u64,
    /// Rotated-away files given up since the previous run (one each, in `dropped_series`).
    given_up_run: u64,
    /// Files given up and the bytes of them that were never read, since the start.
    given_up_files: u64,
    given_up_bytes: u64,
    last_run: Option<Instant>,
    totals: Vec<Totals>,
}

pub struct LogSource {
    path: String,
    from_start: bool,
    metrics: Vec<RegexMetric>,
    series_cap: usize,
    /// The bytes a run reads (`MAX_BYTES_PER_RUN`; a test makes it small).
    run_budget: usize,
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
            run_budget: MAX_BYTES_PER_RUN,
            tail: Mutex::new(tail),
        })
    }

    /// The budget of a run, replaced (a test reads in small runs to make a backlog without megabytes).
    #[cfg(test)]
    pub fn with_run_budget(mut self, bytes: usize) -> Self {
        self.run_budget = bytes;
        self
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
    fn feed(&self, tail: &mut Tail, cut: &mut Cut, bytes: &[u8]) {
        let mut rest = bytes;
        while let Some(nl) = rest.iter().position(|b| *b == b'\n') {
            let (head, after) = rest.split_at(nl);
            rest = &after[1..];
            if cut.skipping {
                cut.skipping = false;
                cut.carry.clear();
                continue;
            }
            if cut.carry.is_empty() {
                if head.len() > MAX_LINE_BYTES {
                    tail.long_lines += 1;
                } else {
                    self.line(tail, head);
                }
            } else if cut.carry.len() + head.len() > MAX_LINE_BYTES {
                tail.long_lines += 1;
                cut.carry.clear();
            } else {
                let mut full = std::mem::take(&mut cut.carry);
                full.extend_from_slice(head);
                self.line(tail, &full);
            }
        }
        if !cut.skipping {
            if cut.carry.len() + rest.len() > MAX_LINE_BYTES {
                cut.carry.clear();
                cut.skipping = true;
                tail.long_lines += 1;
            } else {
                cut.carry.extend_from_slice(rest);
            }
        }
    }

    /// Read what the file has now, at most `budget` bytes. `shape` is the record of the file being
    /// followed (a file waiting in the queue has none).
    fn drain_file(
        &self,
        tail: &mut Tail,
        file: &mut File,
        cut: &mut Cut,
        mut shape: Option<&mut Shape>,
        budget: usize,
    ) -> Drained {
        let mut read_total = 0;
        let mut eof = false;
        let mut buf = vec![0u8; CHUNK];
        while read_total < budget {
            let want = CHUNK.min(budget - read_total);
            match file.read(&mut buf[..want]) {
                Ok(0) | Err(_) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    read_total += n;
                    if let Some(shape) = shape.as_deref_mut() {
                        shape.read(&buf[..n]);
                    }
                    self.feed(tail, cut, &buf[..n]);
                }
            }
        }
        Drained {
            read: read_total,
            eof,
        }
    }

    /// The rotated-away files, oldest first, each read to its end before the next; at most `budget` bytes
    /// in all. A file that is finished is let go and its partial last line is dropped (it does not stick to
    /// the first line of the next). Returns what is left of the budget.
    fn drain_retired(&self, tail: &mut Tail, mut budget: usize, name_blocked: bool) -> usize {
        while let Some(mut old) = tail.retired.pop_front() {
            let out = self.drain_file(tail, &mut old.file, &mut old.cut, None, budget);
            budget -= out.read;
            if out.eof {
                continue;
            }
            // the budget is used up. A file that is deleted and only waits for its handle (Windows: the
            // writer cannot create the name until it closes) is not held across runs while the log
            // cannot be opened (`name_blocked`): given up. A file that is gone with POSIX semantics (the
            // name is free, the new file is open) is read on
            if name_blocked && Native.delete_pending(&old.file) {
                self.give_up(tail, old);
            } else {
                tail.retired.push_front(old);
            }
            break;
        }
        budget
    }

    /// Let a file go with a part unread, and count it (the only way a byte of an old file is lost).
    fn give_up(&self, tail: &mut Tail, mut old: Retired) {
        let len = old.file.metadata().map(|m| m.len()).unwrap_or(0);
        let pos = old.file.stream_position().unwrap_or(len);
        let unread = len.saturating_sub(pos);
        tail.given_up_files += 1;
        tail.given_up_bytes += unread;
        tail.given_up_run += 1;
        tracing::warn!(
            unread_bytes = unread,
            "a rotated log file was given up with its end unread: the tail is too far behind (the queue of rotated files is full) or the file is deleted"
        );
    }
}

/// Open the log for the tail: a regular file only; any failure is the class `file`.
fn open_regular(path: &str) -> Result<(File, Identity), SourceError> {
    file_identity::open_regular(path).map_err(|_| SourceError("file"))
}

impl Source for LogSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        let tail = &mut *tail;
        let budget = self.run_budget;
        // the first attempt of the collector's life honours `from_start`; a file that appears later
        // (it was missing at the start) is new, and is read from its beginning
        let first_attempt = !std::mem::replace(&mut tail.attempted, true);
        // a failure to open the file waits until the end of the run: the files that are queued are read
        // first whatever happens to the live one
        let mut failure = None;
        if tail.file.is_none() {
            match open_regular(&self.path) {
                Ok((mut file, held)) => {
                    tail.held = held;
                    tail.shape = Shape::default();
                    if first_attempt && !self.from_start {
                        match file.seek(std::io::SeekFrom::End(0)) {
                            Ok(end) => tail.shape.at(&file, end),
                            Err(_) => failure = Some(SourceError("file")),
                        }
                    }
                    if failure.is_none() {
                        tail.file = Some(file);
                        tail.last_run = Some(started);
                    }
                }
                Err(e) => failure = Some(e),
            }
        } else {
            // truncated in place, and possibly grown past the position again: start from the beginning.
            // This is asked of the file that is HELD, before the path is looked at: a file that was
            // truncated, regrown and then rotated away before this look must be read from its start too
            // (the model of the tests found the lines lost between the two)
            if let Some(file) = tail.file.as_mut() {
                let pos = file.stream_position().unwrap_or(0);
                if tail.shape.rewritten(file, pos) {
                    let _ = file.seek(std::io::SeekFrom::Start(0));
                    tail.cut = Cut::default();
                    tail.shape = Shape::default();
                }
            }
            let verdict = match tail.file.as_ref() {
                Some(file) => file_identity::check(&Native, file, &mut tail.held, &self.path),
                None => Verdict::Keep,
            };
            if verdict == Verdict::Replaced {
                // rotated by rename (or deleted under the handle): the old file goes to the queue, to be
                // read to its end before anything of the new one (a deleted file on Windows is only gone
                // when its last handle closes, so a queued file that is deleted is not kept across runs),
                // and the new one is started from its beginning
                if let Some(old) = tail.file.take() {
                    let cut = std::mem::take(&mut tail.cut);
                    tail.retired.push_back(Retired { file: old, cut });
                }
                tail.shape = Shape::default();
                match open_regular(&self.path) {
                    Ok((file, held)) => {
                        tail.held = held;
                        tail.file = Some(file);
                    }
                    Err(e) => failure = Some(e),
                }
            }
        }
        let blocked = tail.file.is_none();
        let budget = self.drain_retired(tail, budget, blocked);
        while tail.retired.len() > MAX_RETIRED {
            if let Some(oldest) = tail.retired.pop_front() {
                self.give_up(tail, oldest);
            }
        }
        if let Some(e) = failure {
            return Err(e);
        }
        if let Some(mut file) = tail.file.take() {
            let mut cut = std::mem::take(&mut tail.cut);
            let mut shape = std::mem::take(&mut tail.shape);
            self.drain_file(tail, &mut file, &mut cut, Some(&mut shape), budget);
            shape.note_head(&file);
            tail.cut = cut;
            tail.shape = shape;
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
        em.dropped += std::mem::take(&mut tail.given_up_run) as usize;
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

    /// The rotated-away files given up with a part unread, and the unread bytes, since the start.
    pub fn given_up(&self) -> (u64, u64) {
        let tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        (tail.given_up_files, tail.given_up_bytes)
    }

    /// How many rotated-away files wait to be read to their end.
    pub fn retired(&self) -> usize {
        self.tail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retired
            .len()
    }
}
