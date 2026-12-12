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
//!   the log of the agent. Memory stays bounded: five handles and five partial lines of at most 16 KiB.
//!   A rotated file whose end was reached is not let go at once (S4c-3): a writer that keeps its descriptor
//!   until it is told to reopen goes on writing into it, so it is looked at in every run until
//!   [`RETIRED_GRACE`] after its first end of file (the clock of the run), and then once more. All the log
//!   collectors of one load (of the agent's registry) together hold at most [`MAX_OPEN_HANDLES`] files open (a [`HandleBudget`]); a
//!   collector that needs a handle over it fails the run with the class [`HANDLE_CEILING`] and the log of the
//!   agent says so;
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
use std::io::{self, Read, Seek};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::file_identity::{self, Identify, Identity, Native, Verdict};
use super::file_shape::Shape;
use super::regex_metric::{RegexMetric, LOG_SLOW_AFTER, LOG_STRIKES};
use super::{Source, SourceError};
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::definition::MetricKind;
use crate::adapters::declarative::emit::Emitter;
use crate::adapters::declarative::loader::MAX_COLLECTORS;
use crate::adapters::declarative::pattern::MAX_LINE_BYTES;

pub const MAX_BYTES_PER_RUN: usize = 8 * 1024 * 1024;
/// How many rotated-away files may wait to be read to their end (S4c-2). Over it the oldest is given up
/// and counted.
pub const MAX_RETIRED: usize = 4;
/// How long a rotated-away file is still looked at after its end was first reached (S4c-3, QA F-1 of S4c-2).
/// A writer that holds its descriptor until it is told to reopen goes on writing into the renamed file; those
/// lines are read until the grace is over. The time is the clock of the run (`started`), so a test holds it.
/// The file is looked at in EVERY run until a run whose instant is at least this long after the first end of
/// file, and that run is the last look: the grace is a floor of one more look whatever the poll interval.
pub const RETIRED_GRACE: Duration = Duration::from_secs(5);
/// The ceiling on the file handles ALL log collectors of one load (the registry of one stream) hold together
/// (S4c-3, QA F-4 of S4c-2):
/// the live files and the rotated-away ones in their queues and in their grace. One collector holds at most
/// `1 + MAX_RETIRED` = 5. A collector that needs a handle over the ceiling cannot open its log: the run fails
/// with the class `handle_ceiling` and the agent log says so once (and once more when it is over).
///
/// The ceiling is the largest number of collectors plus [`HANDLE_HEADROOM`] (S4c-4, QA F-2 of S4c-3): when
/// every live file holds a handle, a rotation needs the new file's handle while the old one waits out its
/// grace, so a ceiling equal to the number of collectors refuses every collector that rotates (the QA saw all
/// 256 refused once). The headroom lets that many collectors hold two files at once; one more collector that
/// rotates at the same time is refused once and recovers at its next run.
pub const MAX_OPEN_HANDLES: usize = MAX_COLLECTORS + HANDLE_HEADROOM;
/// The handles over one per collector that the ceiling leaves for rotations in their grace (S4c-4).
pub const HANDLE_HEADROOM: usize = 32;
/// The class of a run that could not open its log because the ceiling is reached.
pub const HANDLE_CEILING: &str = "handle_ceiling";
const CHUNK: usize = 64 * 1024;

/// The books of the open handles of the log tailers: how many are open, how many asks were refused at the
/// ceiling, and whether the last ask was refused (the log says it on the change, not at every run). One
/// budget is shared by the log collectors of one load (`loader.rs` hands the same one to every plan): the
/// adapters of this engine hold no process-wide state, so it is passed in and not a static.
#[derive(Debug)]
pub struct HandleBudget {
    ceiling: usize,
    open: AtomicUsize,
    refused: AtomicU64,
    degraded: AtomicBool,
}

impl HandleBudget {
    pub fn new(ceiling: usize) -> Arc<Self> {
        Arc::new(Self {
            ceiling,
            open: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            degraded: AtomicBool::new(false),
        })
    }

    /// Reserve one handle, or none when the ceiling is reached. Never over it, whatever the threads do.
    fn take(self: &Arc<Self>) -> Option<Permit> {
        let mut now = self.open.load(Ordering::Acquire);
        loop {
            if now >= self.ceiling {
                return None;
            }
            match self
                .open
                .compare_exchange_weak(now, now + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    // "again" is said when a handle was granted with room left, not at the edge of the
                    // ceiling, where one handle in and one out would flip it at every run
                    if now + 1 < self.ceiling && self.degraded.swap(false, Ordering::AcqRel) {
                        tracing::info!(
                            open = now + 1,
                            ceiling = self.ceiling,
                            "log tail: handles are available again, the collectors that were refused open their logs"
                        );
                    }
                    return Some(Permit(self.clone()));
                }
                Err(seen) => now = seen,
            }
        }
    }

    /// An ask was refused: counted, and said in the log on the first one of a stretch.
    fn refuse(&self) {
        self.refused.fetch_add(1, Ordering::AcqRel);
        if !self.degraded.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                open = self.open(),
                ceiling = self.ceiling(),
                refused = self.refused(),
                "log tail DEGRADED: the ceiling on file handles held by log collectors is reached; a collector that needs a handle (a log not opened yet, or the new file after a rotation) cannot open its log and reports handle_ceiling until another one lets a handle go"
            );
        }
    }

    /// Handles open now.
    pub fn open(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }

    /// Asks refused since the start.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Acquire)
    }

    /// The ceiling.
    pub fn ceiling(&self) -> usize {
        self.ceiling
    }
}

/// One handle of the budget, given back when it is dropped.
struct Permit(Arc<HandleBudget>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::AcqRel);
    }
}

/// An open log file that is counted in the budget for as long as it lives.
struct Counted {
    file: File,
    _permit: Permit,
}

impl Deref for Counted {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

impl DerefMut for Counted {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

/// Why the log could not be opened: the class of the run, and whether the NAME is in the way. A name that
/// names nothing (`NotFound`: renamed away, deleted with POSIX semantics, not created yet) is free; any other
/// failure (access denied or a sharing violation of a delete that waits for its handle, a directory, a
/// ceiling) is not (S4c-3, QA F-2 of S4c-2).
struct OpenFailure {
    class: SourceError,
    name_blocked: bool,
    /// The file was really tried (a refusal at the ceiling did not try it).
    tried: bool,
}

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
    file: Counted,
    cut: Cut,
    /// When a run first found the end of the file with nothing more to read: the grace runs from here.
    /// `None` while there is a backlog.
    eof_at: Option<Instant>,
}

/// How a read of a file ended.
struct Drained {
    read: usize,
    /// The end of the file was reached (or the read failed): nothing more to read now.
    eof: bool,
}

#[derive(Default)]
struct Tail {
    file: Option<Counted>,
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
    /// The books of the open handles (the plan's: shared by the collectors of one load).
    handles: Arc<HandleBudget>,
    /// Whether the file under a handle is deleted and waits for it (Windows; a test fakes the answer).
    pending: Box<dyn Fn(&File) -> bool + Send + Sync>,
    /// Whether the file under a handle was deleted the classic way and still has its own name (Windows:
    /// delete on close; a test fakes the answer, S4c-4).
    named: Box<dyn Fn(&File) -> bool + Send + Sync>,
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
            handles: plan.handles.clone(),
            pending: Box::new(|file| Native.delete_pending(file)),
            named: Box::new(|file| Native.own_name_held(file)),
            tail: Mutex::new(tail),
        })
    }

    /// The budget of a run, replaced (a test reads in small runs to make a backlog without megabytes).
    #[cfg(test)]
    pub fn with_run_budget(mut self, bytes: usize) -> Self {
        self.run_budget = bytes;
        self
    }

    /// The books of the handles, replaced (a test holds a ceiling of its own).
    #[cfg(test)]
    pub fn with_handles(mut self, handles: Arc<HandleBudget>) -> Self {
        self.handles = handles;
        self
    }

    /// The answer to "is this file deleted and waiting for its handle", replaced (a test makes a Linux file
    /// look like the Windows one).
    #[cfg(test)]
    pub fn with_delete_pending(
        mut self,
        pending: impl Fn(&File) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.pending = Box::new(pending);
        self
    }

    /// The answer to "was this file deleted the classic way and does it still have its own name", replaced
    /// (S4c-4: a test makes a Linux file look like the Windows one that the rotator deleted).
    #[cfg(test)]
    pub fn with_own_name_held(
        mut self,
        named: impl Fn(&File) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.named = Box::new(named);
        self
    }

    /// Open the log for the tail with a handle of the budget. A failure says whether the name is in the way.
    fn open(&self, tail: &mut Tail) -> Result<(Counted, Identity), OpenFailure> {
        let permit = match self.handles.take() {
            Some(permit) => permit,
            None => {
                // the files of this collector that were read to their end only wait out the grace: they
                // go first, so that a collector with a rotation behind it does not starve itself
                tail.retired.retain(|r| r.eof_at.is_none());
                match self.handles.take() {
                    Some(permit) => permit,
                    None => {
                        self.handles.refuse();
                        return Err(OpenFailure {
                            class: SourceError(HANDLE_CEILING),
                            name_blocked: true,
                            tried: false,
                        });
                    }
                }
            }
        };
        match file_identity::open_regular(&self.path) {
            Ok((file, id)) => Ok((
                Counted {
                    file,
                    _permit: permit,
                },
                id,
            )),
            Err(e) => Err(OpenFailure {
                class: SourceError("file"),
                name_blocked: e.kind() != io::ErrorKind::NotFound,
                tried: true,
            }),
        }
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
        file: &mut Counted,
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
    /// in all. A file whose end was reached is NOT let go at once (S4c-3): a writer that has not reopened its
    /// log yet goes on writing into it, so it is looked at in every run until [`RETIRED_GRACE`] has passed
    /// since its first end of file (`now` is the instant of the run), and the run that finds the grace over
    /// is its last look. Then it is let go and its partial last line is dropped (it does not stick to the
    /// first line of the next). A file that was deleted the classic way (Windows: delete on close, it keeps
    /// its own name while the handle is open) is let go at its end with no grace, whatever the state of the
    /// live name (S4c-4: the rotator that deleted the rotated file cannot create that name again while the
    /// handle is open); a file that is delete pending in another way (POSIX delete, replaced by a rename
    /// over it) is let go at its end with no grace only while the live name cannot be opened
    /// (`name_blocked`, S4c-3). A BACKLOG that is deleted is given up only while the live name cannot be
    /// opened. Returns what is left of the budget.
    fn drain_retired(
        &self,
        tail: &mut Tail,
        mut budget: usize,
        name_blocked: bool,
        now: Instant,
    ) -> usize {
        let mut kept = VecDeque::with_capacity(tail.retired.len());
        let mut stalled = false;
        while let Some(mut old) = tail.retired.pop_front() {
            if stalled {
                kept.push_back(old);
                continue;
            }
            let out = self.drain_file(tail, &mut old.file, &mut old.cut, None, budget);
            budget -= out.read;
            if out.eof {
                let first = *old.eof_at.get_or_insert(now);
                let over = now.saturating_duration_since(first) >= RETIRED_GRACE;
                // a finished file that was deleted the CLASSIC way (delete on close: the file keeps its own name
                // while we hold it) is let go at once, WHATEVER the live name says (S4c-4, QA F-1 of S4c-3): the
                // rotator that deleted `app.log.1` cannot create that name again while the handle is open.
                // Any other deleted file (POSIX delete, replaced by a rename over it: its name is gone and
                // nobody is kept from anything) waits out its grace like any rotated file, because the writer
                // that still holds it goes on writing into it; it is let go at once only while the live name
                // is blocked (the rule of S4c-3)
                let released =
                    (self.named)(&old.file) || (name_blocked && (self.pending)(&old.file));
                if !over && !released {
                    kept.push_back(old);
                }
                continue;
            }
            // the budget is used up. A file that is deleted and only waits for its handle is not held
            // across runs while the log cannot be opened (`name_blocked`): given up. A file that is gone
            // with POSIX semantics (the name is free, the new file is open or the path names nothing) is
            // read on
            old.eof_at = None;
            if name_blocked && (self.pending)(&old.file) {
                self.give_up(tail, old);
            } else {
                kept.push_back(old);
            }
            stalled = true;
        }
        tail.retired = kept;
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

/// The system's answers, with the "delete pending" of the collector (the system's own, unless a test
/// fakes it): the check of a rotation and the give-up rule must ask the same question.
struct Probe<'a> {
    pending: &'a (dyn Fn(&File) -> bool + Send + Sync),
}

impl Identify for Probe<'_> {
    fn of_handle(&self, file: &File) -> io::Result<Identity> {
        Native.of_handle(file)
    }

    fn of_path(&self, path: &str) -> io::Result<Identity> {
        Native.of_path(path)
    }

    fn delete_pending(&self, file: &File) -> bool {
        (self.pending)(file)
    }
}

impl Source for LogSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        let tail = &mut *tail;
        let budget = self.run_budget;
        // the first attempt of the collector's life honours `from_start`; a file that appears later
        // (it was missing at the start) is new, and is read from its beginning. An ask that the handle
        // ceiling refused is not an attempt: the file was not looked at
        let first_attempt = !tail.attempted;
        // a failure to open the file waits until the end of the run: the files that are queued are read
        // first whatever happens to the live one
        let mut failure = None;
        // the log could not be opened and its NAME is in the way (not merely free): a file that is deleted
        // and waits for its handle must not be held, the writer cannot create the name meanwhile
        let mut name_blocked = false;
        if tail.file.is_none() {
            match self.open(tail) {
                Ok((mut file, held)) => {
                    tail.attempted = true;
                    tail.held = held;
                    tail.shape = Shape::default();
                    if first_attempt && !self.from_start {
                        match file.seek(std::io::SeekFrom::End(0)) {
                            Ok(end) => tail.shape.at(&file, end),
                            Err(_) => {
                                failure = Some(SourceError("file"));
                                name_blocked = true;
                            }
                        }
                    }
                    if failure.is_none() {
                        tail.file = Some(file);
                        tail.last_run = Some(started);
                    }
                }
                Err(e) => {
                    tail.attempted |= e.tried;
                    failure = Some(e.class);
                    name_blocked = e.name_blocked;
                }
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
                Some(file) => {
                    let probe = Probe {
                        pending: &*self.pending,
                    };
                    file_identity::check(&probe, file, &mut tail.held, &self.path)
                }
                None => Verdict::Keep,
            };
            if verdict == Verdict::Replaced {
                // rotated by rename (or deleted under the handle): the old file goes to the queue, to be
                // read to its end before anything of the new one (a deleted file on Windows is only gone
                // when its last handle closes, so a queued file that is deleted is not kept across runs),
                // and the new one is started from its beginning
                if let Some(old) = tail.file.take() {
                    let cut = std::mem::take(&mut tail.cut);
                    tail.retired.push_back(Retired {
                        file: old,
                        cut,
                        eof_at: None,
                    });
                }
                tail.shape = Shape::default();
                match self.open(tail) {
                    Ok((file, held)) => {
                        tail.held = held;
                        tail.file = Some(file);
                    }
                    Err(e) => {
                        failure = Some(e.class);
                        name_blocked = e.name_blocked;
                    }
                }
            }
        }
        let budget = self.drain_retired(tail, budget, name_blocked, started);
        while tail.retired.len() > MAX_RETIRED {
            if let Some(oldest) = tail.retired.pop_front() {
                if oldest.eof_at.is_some() {
                    // read to its end already: only the rest of its grace is cut short
                    drop(oldest);
                } else {
                    self.give_up(tail, oldest);
                }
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

    /// How many rotated-away files wait to be read to their end (a backlog).
    pub fn retired(&self) -> usize {
        self.tail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retired
            .iter()
            .filter(|r| r.eof_at.is_none())
            .count()
    }

    /// How many rotated-away files were read to their end and wait out the grace (S4c-3).
    pub fn lingering(&self) -> usize {
        self.tail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retired
            .iter()
            .filter(|r| r.eof_at.is_some())
            .count()
    }

    /// Whether the collector holds its live file.
    pub fn holds_live_file(&self) -> bool {
        self.tail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .file
            .is_some()
    }
}
