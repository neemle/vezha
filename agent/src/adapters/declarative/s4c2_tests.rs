//! VEZHA-208 S4c-2: the three limits that the QA of S4c and the E2E run found in the log tail and the
//! statsd listener, fixed and held by tests.
//!
//! * The log tail reads the end of a rotated-away file ACROSS runs (it used to drop what did not fit the
//!   budget of the run, without a count), in order, with a bounded queue and a count of what is really given
//!   up (`retired_*`, `given_up_*`).
//! * A file that was truncated in place and grew past the held position before the next look is read from its
//!   start (`file_shape.rs`): the unit tests of the shape, the cases of `copytruncate` with a regrow, and a
//!   seeded model of 3000 random steps against an independent count (every line written is counted exactly
//!   once, whatever the order of appends, polls, copy-and-truncate with a regrow, rotations by rename and
//!   delete and recreate; the budget of a run is small, so a backlog is always there).
//! * A statsd datagram over 8 KiB is cut at a line: the line the cut leaves incomplete and the lines after it
//!   are dropped and counted, not parsed as far as they go; an oversize datagram (the Windows
//!   WSAEMSGSIZE) goes through the packet budget like every datagram.
//!
//! No test here measures a wall-clock time: the budget is driven by a clock the test holds, and the files are
//! read in runs the test starts.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::file_shape::{read_at, Shape, HEAD_BYTES, WINDOW_BYTES};
use super::sources::log_parse::{LogSource, MAX_RETIRED};
use super::sources::statsd::*;
use super::sources::Source;
use super::testkit::*;

const DEF: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 50\n[source]\nkind = \"log_parse\"\n[metrics.lines]\nkind = \"counter\"\nexpr = 'ERROR id=\\d+'\n[metrics.ids]\nkind = \"counter\"\nexpr = 'ERROR id=(?P<value>\\d+)'\n[metrics.last]\nexpr = 'ERROR id=(?P<value>\\d+)'\n";

/// A tail on `<dir>/app.log` (made empty). The log is `ERROR id=<n> xxx..` lines: `lines` counts them,
/// `ids` adds the numbers (a loss and a duplicate cannot cancel each other), `last` is the number of the
/// last line read (it shows the ORDER the lines were read in, as the numbers rise in the order they are
/// written).
struct Rig {
    dir: tempfile::TempDir,
    src: LogSource,
    t0: Instant,
    secs: Cell<u64>,
    trace: RefCell<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Seen {
    lines: f64,
    ids: f64,
    last: f64,
    dropped: usize,
}

impl Rig {
    fn new(budget: Option<usize>) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.log");
        std::fs::write(&path, "").unwrap();
        let binding = format!("file = '{}'", path.to_string_lossy());
        let mut src = LogSource::new(&plan(DEF, &binding)).unwrap();
        if let Some(bytes) = budget {
            src = src.with_run_budget(bytes);
        }
        Rig {
            dir,
            src,
            t0: Instant::now(),
            secs: Cell::new(0),
            trace: RefCell::new(Vec::new()),
        }
    }

    fn rel(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn path(&self) -> PathBuf {
        self.rel("app.log")
    }

    fn try_poll(&self) -> Result<Seen, &'static str> {
        self.secs.set(self.secs.get() + 1);
        let mut em = Emitter::new("lg", "inst", 50);
        self.src
            .run(&mut em, self.t0 + Duration::from_secs(self.secs.get()))
            .map_err(|e| e.0)?;
        let dropped = em.dropped;
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        let get = |name: &str| value_of(&rows, &format!("app.lg.{name}"), "").unwrap_or(0.0);
        Ok(Seen {
            lines: get("lines"),
            ids: get("ids"),
            last: get("last"),
            dropped,
        })
    }

    fn poll(&self) -> Seen {
        let s = self
            .try_poll()
            .unwrap_or_else(|e| panic!("run failed: {e}"));
        self.note(format!("poll {s:?} retired={}", self.src.retired()));
        s
    }

    /// What the model did (a failure prints the last of it).
    fn note(&self, what: String) {
        self.trace.borrow_mut().push(what);
    }

    fn history(&self) -> String {
        let trace = self.trace.borrow();
        let mut out: Vec<(String, usize)> = Vec::new();
        for entry in trace.iter() {
            match out.last_mut() {
                Some((last, n)) if last == entry => *n += 1,
                _ => out.push((entry.clone(), 1)),
            }
        }
        let from = out.len().saturating_sub(60);
        out[from..]
            .iter()
            .map(|(e, n)| format!("{e} x{n}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Poll until the tail has everything the model says is written (and no file waits in the queue).
    fn catch_up(&self, lines: f64, ids: f64) {
        for _ in 0..600 {
            let s = self.poll();
            if s.lines == lines && s.ids == ids && self.src.retired() == 0 {
                return;
            }
            assert!(
                s.lines <= lines && s.ids <= ids,
                "the tail counted more than was written: {s:?} against {lines} lines, {ids} ids\n{}",
                self.history()
            );
        }
        panic!(
            "the tail never caught up with {lines} lines, {ids} ids: {:?}\n{}",
            self.poll(),
            self.history()
        );
    }
}

fn append(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// `ERROR id=<n> ` and `pad` filler bytes and a line break.
fn line(id: u64, pad: usize) -> String {
    format!("ERROR id={id} {}\n", "x".repeat(pad))
}

/// A first line that matches nothing and is the same in every file of a log (a header, a banner), longer than
/// the head the tail keeps: the head cannot tell two contents apart, so the window must.
const BANNER: &str = "# a banner that every file of this log begins with, the same after every rotation, so no head tells them apart\n";

/// A line of exactly `FIXED` bytes: the unread bytes of a file say how many lines they are.
const FIXED: usize = 50;
fn fixed(id: u64) -> String {
    let head = format!("ERROR id={id:05} ");
    format!("{head}{}\n", "y".repeat(FIXED - head.len() - 1))
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

// ── the end of a rotated-away file is read across runs ──────────────────────────────────────────

#[test]
fn the_end_of_an_old_file_over_the_budget_is_read_by_the_runs_that_follow_and_before_the_new_file()
{
    // 30 lines of 50 bytes = 1500 bytes, a run reads 400: the end of the old file takes four runs
    let t = Rig::new(Some(400));
    t.poll();
    for id in 1..=30 {
        append(&t.path(), &fixed(id));
    }
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), (31..=33).map(fixed).collect::<String>()).unwrap();
    let mut last = 0.0;
    let mut got = Vec::new();
    for _ in 0..12 {
        let s = t.poll();
        assert!(
            s.last >= last,
            "the lines are read in the order they were written: {s:?}"
        );
        assert!(s.lines <= 33.0 && s.dropped == 0, "{s:?}");
        last = s.last;
        got.push(s.lines);
    }
    let end = *got.last().unwrap();
    assert_eq!(
        end, 33.0,
        "all of the old file and the whole of the new one: {got:?}"
    );
    assert!(
        got.iter().take(4).all(|n| *n < 33.0),
        "it took more than one run: {got:?}"
    );
    assert_eq!(t.src.given_up(), (0, 0));
    assert_eq!(t.src.retired(), 0);
}

#[test]
fn qa_f1_of_s4c_with_the_real_budget_of_a_run() {
    // the repro of the QA: 9 MiB behind at the rotation, a run reads 8 MiB (the QA test of the same
    // name is `qa_f1_...` of `qa_s4c_tests`, now a plain test too)
    let t = Rig::new(None);
    t.poll();
    let filler = format!("{}\n", "x".repeat(999)).repeat(9 * 1024);
    append(&t.path(), &(filler + &line(1, 3)));
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), line(2, 3)).unwrap();
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.push(t.poll());
    }
    assert_eq!(
        seen[0].lines, 0.0,
        "the first run is all filler of the old file"
    );
    assert_eq!(
        seen[3].lines, 2.0,
        "the end of the old file and the new one: {seen:?}"
    );
    assert_eq!(t.src.given_up(), (0, 0));
}

#[test]
fn two_rotations_before_the_first_end_is_read_queue_both_in_order() {
    let t = Rig::new(Some(300));
    t.poll();
    let mut next = 1;
    let mut write_file = |t: &Rig, n: u64| {
        let text: String = (next..next + n).map(fixed).collect();
        next += n;
        append(&t.path(), &text);
    };
    write_file(&t, 20); // ids 1..=20
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), "").unwrap();
    t.poll(); // the first rotation is seen: file 1 is queued, the new file is held
    assert_eq!(t.src.retired(), 1);
    write_file(&t, 20); // ids 21..=40 in the live file
    std::fs::rename(t.path(), t.rel("app.log.2")).unwrap();
    std::fs::write(t.path(), "").unwrap();
    t.poll();
    assert_eq!(t.src.retired(), 2, "both ends wait, oldest first");
    write_file(&t, 5); // ids 41..=45
    let mut last = 0.0;
    let mut end = Seen {
        lines: 0.0,
        ids: 0.0,
        last: 0.0,
        dropped: 0,
    };
    for _ in 0..40 {
        end = t.poll();
        assert!(end.last >= last, "order: {end:?}");
        last = end.last;
    }
    assert_eq!(end.lines, 45.0);
    assert_eq!(end.ids, (45 * 46 / 2) as f64);
    assert_eq!(end.last, 45.0);
    assert_eq!(t.src.given_up(), (0, 0));
}

#[test]
fn a_queue_over_the_limit_gives_up_the_oldest_and_counts_exactly_what_it_gave_up() {
    // a run reads 60 bytes, a file is 1000 bytes (20 lines of 50): the tail falls behind at every rotation
    let t = Rig::new(Some(60));
    t.poll();
    let mut next = 1;
    let rotations = MAX_RETIRED + 1;
    let mut written = 0u64;
    let mut dropped_points = 0;
    for r in 0..rotations {
        let text: String = (next..next + 20).map(fixed).collect();
        next += 20;
        written += 20;
        append(&t.path(), &text);
        std::fs::rename(t.path(), t.rel(&format!("app.log.{r}"))).unwrap();
        std::fs::write(t.path(), "").unwrap();
        dropped_points += t.poll().dropped;
    }
    assert_eq!(t.src.retired(), MAX_RETIRED, "the queue is full, not over");
    let (files, bytes) = t.src.given_up();
    assert_eq!(files, 1, "one file over the queue");
    assert_eq!(
        dropped_points, 1,
        "and it is in dropped_series, one for the file"
    );
    // everything else is read
    let mut end = t.poll();
    for _ in 0..300 {
        end = t.poll();
    }
    // the file given up lost the lines from its position to its end; a partial line at the position is
    // lost with them: the lines lost are the unread bytes divided by the line, rounded up
    let lost = bytes.div_ceil(FIXED as u64);
    assert_eq!(
        end.lines as u64 + lost,
        written,
        "every line is counted or is in the bytes that were given up: counted {}, given up {bytes} bytes",
        end.lines
    );
    assert!(lost > 0 && lost <= 20);
}

#[test]
fn a_file_deleted_with_an_end_over_the_budget_is_read_to_its_end_when_the_name_is_free() {
    // std removes with POSIX semantics where the system allows (the name is free at once): on Windows the
    // handle says "delete pending" all the same and the end must not be given up for that
    let t = Rig::new(Some(200));
    t.poll();
    for id in 1..=20 {
        append(&t.path(), &fixed(id));
    }
    std::fs::remove_file(t.path()).unwrap();
    std::fs::write(t.path(), fixed(21)).unwrap();
    let mut end = t.poll();
    for _ in 0..30 {
        end = t.poll();
    }
    assert_eq!(end.lines, 21.0);
    assert_eq!(end.ids, (21 * 22 / 2) as f64);
    assert_eq!(t.src.given_up(), (0, 0));
}

#[test]
fn a_replacement_that_cannot_be_opened_does_not_stop_the_queue_from_being_read() {
    // the name is taken by a directory after the rename: the run fails with the class `file` (on Windows the
    // directory is no evidence and the old file is simply read on), and the end of the old file is read all
    // the same; when the writer makes the log again it is read from its start
    let t = Rig::new(Some(200));
    t.poll();
    for id in 1..=20 {
        append(&t.path(), &fixed(id));
    }
    assert_eq!(t.poll().lines, 4.0, "200 bytes of it");
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::create_dir(t.path()).unwrap();
    for _ in 0..8 {
        let _ = t.try_poll();
    }
    std::fs::remove_dir(t.path()).unwrap();
    std::fs::write(t.path(), fixed(21)).unwrap();
    let mut end = t.poll();
    for _ in 0..10 {
        end = t.poll();
    }
    assert_eq!(end.lines, 21.0);
    assert_eq!(end.ids, (21 * 22 / 2) as f64);
    assert_eq!(t.src.given_up(), (0, 0));
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    /// The classic delete: the name stays "delete pending" until the last handle closes.
    fn classic_delete(path: &Path) {
        let h = std::fs::OpenOptions::new()
            .access_mode(0x0001_0000) // DELETE
            .share_mode(7)
            .custom_flags(0x0400_0000) // FILE_FLAG_DELETE_ON_CLOSE
            .open(path)
            .unwrap();
        drop(h);
    }

    #[test]
    fn a_classically_deleted_file_with_an_end_over_the_budget_is_given_up_counted_and_its_name_is_freed(
    ) {
        let t = Rig::new(Some(200));
        t.poll();
        for id in 1..=20 {
            append(&t.path(), &fixed(id));
        }
        t.poll(); // 200 bytes read
        classic_delete(&t.path());
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(t.path())
                .is_err(),
            "the name is held by the delete that waits for the tail's handle"
        );
        // the log cannot be opened (delete pending): the end of the old file is given up, the handle closes
        assert_eq!(t.try_poll(), Err("file"));
        let (files, bytes) = t.src.given_up();
        assert_eq!(files, 1);
        assert!(bytes > 0 && bytes < 1000, "{bytes}");
        std::fs::write(t.path(), fixed(21)).expect("the writer can create the name again");
        let end = t.poll();
        assert!(end.last >= 21.0, "{end:?}");
        assert_eq!(t.src.retired(), 0);
    }
}

// ── a truncation that regrows ───────────────────────────────────────────────────────────────────

fn copy_and_truncate(t: &Rig, copy: &str) {
    std::fs::copy(t.path(), t.rel(copy)).unwrap();
    File::create(t.path()).unwrap(); // the same file, emptied in place
}

#[test]
fn copytruncate_that_regrows_past_the_old_position_is_read_from_its_start() {
    // the E2E finding: the file is longer than the held position again at the next look
    let t = Rig::new(None);
    t.poll();
    for id in 1..=10 {
        append(&t.path(), &line(id, 20));
    }
    assert_eq!(t.poll().lines, 10.0);
    copy_and_truncate(&t, "app.log.1");
    for id in 11..=40 {
        append(&t.path(), &line(id, 20)); // 30 lines against the 10 the position stands for
    }
    let s = t.poll();
    assert_eq!(
        s.lines, 40.0,
        "the 30 lines of the new content, from its first: {s:?}"
    );
    assert_eq!(s.ids, (40 * 41 / 2) as f64);
    // and nothing is read twice afterwards
    assert_eq!(t.poll().lines, 40.0);
    append(&t.path(), &line(41, 20));
    assert_eq!(t.poll().lines, 41.0);
}

#[test]
fn a_file_truncated_regrown_and_then_rotated_away_before_the_look_is_read_from_its_start() {
    // found by the model: the check of the held file must come before the look at the path, or the file
    // that goes to the queue is read from the old position and its first lines are lost
    let t = Rig::new(None);
    t.poll();
    for id in 1..=10 {
        append(&t.path(), &line(id, 20));
    }
    assert_eq!(t.poll().lines, 10.0);
    copy_and_truncate(&t, "app.log.1");
    for id in 11..=40 {
        append(&t.path(), &line(id, 20));
    }
    std::fs::rename(t.path(), t.rel("app.log.2")).unwrap();
    std::fs::write(t.path(), line(41, 20)).unwrap();
    let mut end = t.poll();
    for _ in 0..3 {
        end = t.poll();
    }
    assert_eq!(end.lines, 41.0);
    assert_eq!(end.ids, (41 * 42 / 2) as f64);
}

#[test]
fn a_regrow_to_exactly_the_old_size_with_other_text_is_seen() {
    let t = Rig::new(None);
    t.poll();
    for id in 11..=15 {
        append(&t.path(), &line(id, 30));
    }
    assert_eq!(t.poll().lines, 5.0);
    let size = std::fs::metadata(t.path()).unwrap().len();
    copy_and_truncate(&t, "app.log.1");
    for id in 21..=25 {
        append(&t.path(), &line(id, 30)); // 5 lines of the same length: same size
    }
    assert_eq!(std::fs::metadata(t.path()).unwrap().len(), size);
    assert_eq!(t.poll().lines, 10.0);
}

#[test]
fn a_regrow_that_keeps_the_last_bytes_but_not_the_beginning_is_seen_by_the_head() {
    // the bytes before the position are the same filler, the first line is another: only the head says so
    let t = Rig::new(None);
    t.poll();
    let filler = format!("{}\n", "z".repeat(400)).repeat(3);
    append(&t.path(), &(line(1, 5) + &filler));
    assert_eq!(t.poll().lines, 1.0);
    copy_and_truncate(&t, "app.log.1");
    append(&t.path(), &(line(2, 5) + &filler + &line(3, 5)));
    assert_eq!(
        t.poll().lines,
        3.0,
        "the new content from its start: lines 2 and 3"
    );
}

#[test]
fn the_tail_started_at_the_end_of_a_file_that_was_there_sees_a_regrow_too() {
    // the first run starts at the end: the window is taken from the file, not from what was read
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    // the same first line in both: the head cannot tell the contents apart, only the window can
    let old: String = BANNER.to_string() + &(1..=10).map(|id| line(id, 40)).collect::<String>();
    std::fs::write(&path, &old).unwrap();
    let binding = format!("file = '{}'", path.to_string_lossy());
    let t = Rig {
        src: LogSource::new(&plan(DEF, &binding)).unwrap(),
        dir,
        t0: Instant::now(),
        secs: Cell::new(0),
        trace: RefCell::new(Vec::new()),
    };
    assert_eq!(t.poll().lines, 0.0, "history is not replayed");
    File::create(t.path()).unwrap();
    let new: String = BANNER.to_string() + &(11..=40).map(|id| line(id, 40)).collect::<String>();
    append(&t.path(), &new);
    assert_eq!(t.poll().lines, 30.0);
}

#[test]
fn a_regrow_that_keeps_the_first_bytes_but_not_the_last_is_seen_by_the_window() {
    // the head is the same banner in both contents: only the bytes before the position say it is a rewrite
    let t = Rig::new(None);
    append(&t.path(), BANNER);
    t.poll();
    for id in 1..=10 {
        append(&t.path(), &line(id, 30));
    }
    assert_eq!(t.poll().lines, 10.0);
    copy_and_truncate(&t, "app.log.1");
    append(&t.path(), BANNER);
    for id in 11..=40 {
        append(&t.path(), &line(id, 30));
    }
    assert_eq!(t.poll().lines, 40.0);
}

#[test]
fn a_partial_line_before_the_truncation_does_not_stick_to_the_first_line_of_the_new_content() {
    let t = Rig::new(None);
    t.poll();
    append(&t.path(), "ERROR id=1 half a line, no break yet");
    assert_eq!(t.poll().lines, 0.0, "the line is not complete");
    File::create(t.path()).unwrap();
    append(&t.path(), &(line(2, 30) + &line(3, 30)));
    let s = t.poll();
    assert_eq!(
        (s.lines, s.ids),
        (2.0, 5.0),
        "the two new lines, and nothing of the half one: {s:?}"
    );
}

#[test]
fn a_truncation_is_read_from_the_start_and_not_from_the_end() {
    let t = Rig::new(None);
    t.poll();
    for id in 1..=5 {
        append(&t.path(), &line(id, 30));
    }
    assert_eq!(t.poll().lines, 5.0);
    File::create(t.path()).unwrap();
    for id in 6..=20 {
        append(&t.path(), &line(id, 30));
    }
    assert_eq!(t.poll().lines, 20.0);
}

#[test]
fn a_log_that_only_grows_is_never_taken_for_a_rewrite() {
    // appends of every size between the runs, 300 runs: no line twice
    let t = Rig::new(Some(1000));
    t.poll();
    let mut rng = Rng(0x5EED_0001);
    let (mut lines, mut ids) = (0.0, 0.0);
    let mut next = 1u64;
    for _ in 0..300 {
        for _ in 0..rng.below(4) {
            append(&t.path(), &line(next, rng.below(400) as usize));
            lines += 1.0;
            ids += next as f64;
            next += 1;
        }
        let s = t.poll();
        assert!(
            s.lines <= lines && s.ids <= ids,
            "a line twice: {s:?} against {lines}"
        );
    }
    t.catch_up(lines, ids);
}

#[test]
fn the_limit_a_rewrite_that_leaves_every_checked_byte_the_same_is_not_seen() {
    // pinned, so that it is written down: a log of one line repeated, truncated and regrown past the
    // position, has the same bytes at the position and at the start. The tail goes on from the position
    // and the lines before it in the new content are not read. (There is no evidence in the file to
    // tell the two apart; real logs carry a time or a number.)
    let t = Rig::new(None);
    t.poll();
    for _ in 0..4 {
        append(&t.path(), "ERROR id=7 same\n");
    }
    assert_eq!(t.poll().lines, 4.0);
    copy_and_truncate(&t, "app.log.1");
    for _ in 0..10 {
        append(&t.path(), "ERROR id=7 same\n");
    }
    assert_eq!(
        t.poll().lines,
        10.0,
        "6 more lines of the 10: the first 4 are the limit"
    );
}

// the shape on its own

fn file_with(dir: &Path, name: &str, bytes: &[u8]) -> File {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    File::open(&p).unwrap()
}

#[test]
fn the_window_is_the_last_bytes_read_and_no_more() {
    let mut s = Shape::default();
    s.read(&[1u8; 100]);
    s.read(&[2u8; 100]);
    assert_eq!(s.window().len(), 200);
    s.read(&[3u8; 100]);
    assert_eq!(s.window().len(), WINDOW_BYTES);
    // 300 bytes were read: the first 44 are gone
    assert_eq!(
        &s.window()[..56],
        &[1u8; 56][..],
        "the oldest bytes go first"
    );
    assert_eq!(&s.window()[56..156], &[2u8; 100][..]);
    assert_eq!(&s.window()[156..], &[3u8; 100][..]);
}

#[test]
fn a_window_taken_at_a_position_is_the_bytes_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..600u32).map(|i| (i % 251) as u8).collect();
    let f = file_with(dir.path(), "a", &data);
    let mut s = Shape::default();
    s.at(&f, 600);
    assert_eq!(s.window(), &data[600 - WINDOW_BYTES..]);
    s.at(&f, 100);
    assert_eq!(s.window(), &data[..100], "a short file: all of it");
    s.at(&f, 0);
    assert!(s.window().is_empty());
}

#[test]
fn the_head_is_noted_while_the_file_is_short_and_is_only_extended() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("h");
    std::fs::write(&p, b"abc").unwrap();
    let f = File::open(&p).unwrap();
    let mut s = Shape::default();
    s.note_head(&f);
    assert_eq!(s.head(), b"abc");
    std::fs::write(&p, "abcdef".repeat(30)).unwrap();
    s.note_head(&f);
    assert_eq!(s.head().len(), HEAD_BYTES, "at most this many");
    assert!(s.head().starts_with(b"abcdef"));
    let held = s.head().to_vec();
    std::fs::write(&p, "XYZ".repeat(60)).unwrap();
    s.note_head(&f);
    assert_eq!(s.head(), &held[..], "full: not asked again");
    // a head that is not an extension of the held one is not taken (it is a rewrite, `rewritten` says so)
    let q = dir.path().join("h2");
    std::fs::write(&q, b"abc").unwrap();
    let g = File::open(&q).unwrap();
    let mut s2 = Shape::default();
    s2.note_head(&g);
    std::fs::write(&q, b"xyzuvw").unwrap();
    s2.note_head(&g);
    assert_eq!(s2.head(), b"abc");
}

#[test]
fn what_is_a_rewrite_and_what_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("w");
    let data: Vec<u8> = (0..500u32).map(|i| b'a' + (i % 23) as u8).collect();
    std::fs::write(&p, &data).unwrap();
    let f = File::open(&p).unwrap();
    let mut s = Shape::default();
    s.at(&f, 500);
    s.note_head(&f);
    assert!(!s.rewritten(&f, 500), "the file as it was read");
    // appended: not a rewrite
    let mut grown = data.clone();
    grown.extend_from_slice(b"more text\n");
    std::fs::write(&p, &grown).unwrap();
    assert!(!s.rewritten(&f, 500));
    // shorter than the position
    std::fs::write(&p, &data[..400]).unwrap();
    assert!(s.rewritten(&f, 500));
    // the last bytes changed (longer than the position)
    let mut other = data.clone();
    other[480] ^= 1;
    other.extend_from_slice(&[b'q'; 100]);
    std::fs::write(&p, &other).unwrap();
    assert!(s.rewritten(&f, 500), "the window differs");
    // only the head changed
    let mut other = data.clone();
    other[3] ^= 1;
    std::fs::write(&p, &other).unwrap();
    assert!(s.rewritten(&f, 500), "the head differs");
    // a shape with nothing in it says nothing
    assert!(!Shape::default().rewritten(&f, 500));
}

#[test]
fn a_positional_read_leaves_the_position_of_the_handle_where_it_was() {
    use std::io::{Read, Seek, SeekFrom};
    let dir = tempfile::tempdir().unwrap();
    let mut f = file_with(dir.path(), "r", b"0123456789");
    f.seek(SeekFrom::Start(4)).unwrap();
    let mut buf = [0u8; 3];
    assert_eq!(read_at(&f, 1, &mut buf).unwrap(), 3);
    assert_eq!(&buf, b"123");
    assert_eq!(f.stream_position().unwrap(), 4);
    let mut rest = Vec::new();
    f.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"456789");
    let mut big = [0u8; 20];
    assert_eq!(
        read_at(&f, 7, &mut big).unwrap(),
        3,
        "short at the end of the file"
    );
}

// ── the model ───────────────────────────────────────────────────────────────────────────────────

/// Random appends, polls, copy-and-truncate with a regrow of any length, rotations by rename (the new file
/// made at once or later), deletes and recreations, from a seed. The reference is a count kept by the model
/// from what it wrote and nothing of the tail: every line written is counted exactly once (their numbers
/// add up too), and nothing is given up. The tail reads a few hundred bytes a run, so a backlog and a queue of
/// rotated files are there all the time. The model keeps to what no tailer can do: before a copy-and-truncate
/// or a delete it waits until the tail has read what is in the file (what a copytruncate destroys unread is the
/// rotator's loss, not the tail's), and a file created and replaced again between two looks is looked at first.
fn model(seed: u64, steps: usize) {
    let budget = 200 + (seed % 7) as usize * 130;
    let t = Rig::new(Some(budget));
    append(&t.path(), BANNER);
    t.poll();
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (mut lines, mut ids) = (0.0f64, 0.0f64);
    let next = Cell::new(1u64);
    let mut exists = true;
    let mut unseen = false;
    let mut name = 1u32;
    let text = |rng: &mut Rng, k: u64, lines: &mut f64, ids: &mut f64| -> String {
        let mut out = String::new();
        for _ in 0..k {
            let id = next.get();
            out.push_str(&line(id, rng.below(300) as usize));
            *lines += 1.0;
            *ids += id as f64;
            next.set(id + 1);
        }
        out
    };
    for step in 0..steps {
        match rng.below(9) {
            0 | 1 if exists => {
                let k = 1 + rng.below(6);
                let first = next.get();
                let s = text(&mut rng, k, &mut lines, &mut ids);
                t.note(format!(
                    "append ids {first}..{} ({} bytes)",
                    next.get() - 1,
                    s.len()
                ));
                append(&t.path(), &s);
            }
            2 | 3 => {
                t.poll();
                unseen = false;
            }
            4 | 5 if exists => {
                // copy and truncate, and a regrow of 0 to 30 lines before the next look
                t.catch_up(lines, ids);
                unseen = false;
                std::fs::copy(t.path(), t.rel(&format!("app.log.{name}"))).unwrap();
                name += 1;
                File::create(t.path()).unwrap();
                let k = rng.below(31);
                let first = next.get();
                let s = text(&mut rng, k, &mut lines, &mut ids);
                t.note(format!(
                    "copytruncate, regrow ids {first}..{} ({} bytes)",
                    next.get() - 1,
                    s.len()
                ));
                append(&t.path(), &(BANNER.to_string() + &s));
            }
            6 if exists => {
                // rotation by rename; the new file at once, or at a later step
                if unseen {
                    t.poll();
                }
                if t.src.retired() + 1 >= MAX_RETIRED {
                    t.catch_up(lines, ids);
                }
                std::fs::rename(t.path(), t.rel(&format!("app.log.{name}"))).unwrap();
                name += 1;
                exists = false;
                unseen = false;
                t.note("rename".into());
                if rng.below(2) == 0 {
                    let k = rng.below(5);
                    let first = next.get();
                    let s = text(&mut rng, k, &mut lines, &mut ids);
                    t.note(format!(
                        "new file ids {first}..{} ({} bytes)",
                        next.get() - 1,
                        s.len()
                    ));
                    std::fs::write(t.path(), BANNER.to_string() + &s).unwrap();
                    exists = true;
                    unseen = true;
                }
            }
            7 if exists => {
                // delete and recreate (the name is free at once)
                t.catch_up(lines, ids);
                std::fs::remove_file(t.path()).unwrap();
                let k = rng.below(5);
                let first = next.get();
                let s = text(&mut rng, k, &mut lines, &mut ids);
                t.note(format!(
                    "delete, recreate ids {first}..{} ({} bytes)",
                    next.get() - 1,
                    s.len()
                ));
                std::fs::write(t.path(), BANNER.to_string() + &s).unwrap();
                unseen = true;
            }
            _ if !exists => {
                let k = rng.below(5);
                let first = next.get();
                let s = text(&mut rng, k, &mut lines, &mut ids);
                t.note(format!(
                    "create ids {first}..{} ({} bytes)",
                    next.get() - 1,
                    s.len()
                ));
                std::fs::write(t.path(), BANNER.to_string() + &s).unwrap();
                exists = true;
                unseen = true;
            }
            _ => {}
        }
        let _ = step;
    }
    if !exists {
        std::fs::write(t.path(), "").unwrap();
    }
    t.catch_up(lines, ids);
    assert_eq!(t.src.given_up(), (0, 0), "seed {seed}: nothing is given up");
}

#[test]
fn a_model_of_1200_random_steps_counts_every_line_written_exactly_once() {
    // 10 seeds of 120 steps; a failing seed is replayed by `model(seed, 120)`
    for seed in 1..=10u64 {
        model(seed, 120);
    }
}

#[test]
fn a_model_with_copytruncate_and_regrow_only_loses_no_line_in_1000_rounds() {
    // the E2E case alone: append, poll, copy and truncate, regrow, over and over
    let t = Rig::new(None);
    t.poll();
    let mut rng = Rng(0xC0DE_0001);
    let (mut lines, mut ids) = (0.0f64, 0.0f64);
    let mut next = 1u64;
    fn write(t: &Rig, rng: &mut Rng, next: &mut u64, n: u64, lines: &mut f64, ids: &mut f64) {
        for _ in 0..n {
            append(&t.path(), &line(*next, rng.below(120) as usize));
            *lines += 1.0;
            *ids += *next as f64;
            *next += 1;
        }
    }
    for round in 0..1000 {
        let n = 1 + rng.below(8);
        write(&t, &mut rng, &mut next, n, &mut lines, &mut ids);
        let s = t.poll();
        assert_eq!(
            (s.lines, s.ids),
            (lines, ids),
            "round {round}: before the truncation"
        );
        copy_and_truncate(&t, "app.log.1");
        // the file grows past where the tail is before it looks, or does not
        let n = rng.below(40);
        write(&t, &mut rng, &mut next, n, &mut lines, &mut ids);
    }
    let s = t.poll();
    assert_eq!((s.lines, s.ids), (lines, ids), "after 1000 rounds");
}

// ── statsd ──────────────────────────────────────────────────────────────────────────────────────

/// The reference for the cut, written differently from `within_limit`: a line is kept when its content ends
/// inside the cut, and every other line that is not blank is lost.
fn reference_cut(full: &[u8]) -> (Vec<u8>, u64) {
    if full.len() <= MAX_DATAGRAM {
        return (full.to_vec(), 0);
    }
    let mut kept = Vec::new();
    let mut lost = 0;
    let mut start = 0;
    while start <= full.len() {
        let end = full[start..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(full.len(), |p| start + p);
        let content = &full[start..end];
        if end <= MAX_DATAGRAM {
            // the line, and the line break after it if that is inside too
            kept.extend_from_slice(content);
            if end < MAX_DATAGRAM {
                kept.push(b'\n');
            }
        } else if !String::from_utf8_lossy(content).trim().is_empty() {
            lost += 1;
        }
        if end >= full.len() {
            break;
        }
        start = end + 1;
    }
    (kept, lost)
}

#[test]
fn a_datagram_within_the_limit_is_parsed_whole_and_loses_nothing() {
    assert_eq!(within_limit(b""), (&b""[..], 0));
    assert_eq!(within_limit(b"a:1|c\nb:2|c"), (&b"a:1|c\nb:2|c"[..], 0));
    let exact = vec![b'x'; MAX_DATAGRAM];
    assert_eq!(within_limit(&exact).0.len(), MAX_DATAGRAM);
    assert_eq!(within_limit(&exact).1, 0);
}

#[test]
fn a_cut_line_and_every_line_after_it_are_dropped_and_counted() {
    // the line `app.hits:1|c|@0.25` cut after `@0.2`
    let mut d = vec![b'x'; MAX_DATAGRAM - 18];
    d.push(b'\n');
    d.extend_from_slice(b"app.hits:1|c|@0.25\napp.hits:1|c\n");
    let (kept, lost) = within_limit(&d);
    assert_eq!(
        kept.len(),
        MAX_DATAGRAM - 17,
        "up to and with the break before the cut line"
    );
    assert_eq!(lost, 2, "the cut line and the one after it");
    // the break is exactly at the cut: the line before it is whole, and what follows is lost
    let mut d = vec![b'x'; MAX_DATAGRAM - 1];
    d.push(b'\n');
    d.extend_from_slice(b"app.hits:5|c\n");
    let (kept, lost) = within_limit(&d);
    assert_eq!((kept.len(), lost), (MAX_DATAGRAM, 1));
    // the cut falls inside a line whose end is the next byte: it is whole
    let mut d = vec![b'x'; MAX_DATAGRAM];
    d.push(b'\n');
    d.extend_from_slice(b"app.hits:5|c\n");
    let (kept, lost) = within_limit(&d);
    assert_eq!(
        (kept.len(), lost),
        (MAX_DATAGRAM, 1),
        "a single line that fills the limit is whole"
    );
    // no break in the cut at all: nothing is kept
    let d = vec![b'x'; MAX_DATAGRAM + 5];
    assert_eq!(within_limit(&d), (&b""[..], 1));
    // blank lines after the cut are not counted
    let mut d = vec![b'x'; MAX_DATAGRAM - 1];
    d.extend_from_slice(b"\n\n\r\n  \n");
    assert_eq!(within_limit(&d).1, 0);
}

#[test]
fn the_cut_agrees_with_a_second_reading_of_the_rule_on_random_datagrams() {
    let mut rng = Rng(0x57A7_5D01);
    for case in 0..2000 {
        let mut d = Vec::new();
        let target =
            MAX_DATAGRAM - 40 + rng.below(120) as usize + if case % 3 == 0 { 3000 } else { 0 };
        while d.len() < target {
            match rng.below(6) {
                0 => d.extend_from_slice(b"app.hits:1|c|@0.25\n"),
                1 => d.push(b'\n'),
                2 => d.extend_from_slice(b"   \r\n"),
                3 => d.extend_from_slice("héllo wörld".as_bytes()),
                _ => d.extend(std::iter::repeat_n(b'x', 1 + rng.below(80) as usize)),
            }
        }
        let (kept, lost) = within_limit(&d);
        let (want_kept, want_lost) = reference_cut(&d);
        assert_eq!(
            (kept.to_vec(), lost),
            (want_kept, want_lost),
            "case {case}, {} bytes",
            d.len()
        );
        assert!(kept.len() <= MAX_DATAGRAM || d.len() <= MAX_DATAGRAM);
    }
}

struct Served {
    views: Vec<View>,
    datagrams: u64,
    dropped: u64,
    budget_dropped: u64,
    rests: Vec<Duration>,
}

/// The receive loop over a script, with a clock the test holds: the budget's window moves only when the
/// loop rests (by as long as it was told to rest).
fn serve_clocked(script: Vec<io::Result<Vec<u8>>>, per_sec: u32) -> Served {
    let stop = AtomicBool::new(false);
    let shared = Mutex::new(Aggregator::new(100));
    let datagrams = AtomicU64::new(0);
    let budget_dropped = AtomicU64::new(0);
    let wanted = vec![
        parse_expr("app.queue").unwrap(),
        parse_expr("app.hits").unwrap(),
    ];
    let base = Instant::now();
    let offset = Cell::new(Duration::ZERO);
    let rests = RefCell::new(Vec::new());
    let mut script: VecDeque<_> = script.into();
    serve_paced(
        |buf| match script.pop_front() {
            Some(Ok(bytes)) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            Some(Err(e)) => Err(e),
            None => {
                stop.store(true, Ordering::Release);
                Err(io::ErrorKind::TimedOut.into())
            }
        },
        &stop,
        &shared,
        &datagrams,
        &budget_dropped,
        &wanted,
        per_sec,
        || base + offset.get(),
        |left, _| {
            rests.borrow_mut().push(left);
            offset.set(offset.get() + left);
        },
    );
    let mut agg = shared.lock().unwrap();
    let dropped = agg.dropped_events;
    Served {
        views: agg.drain(),
        datagrams: datagrams.load(Ordering::SeqCst),
        dropped,
        budget_dropped: budget_dropped.load(Ordering::SeqCst),
        rests: rests.into_inner(),
    }
}

fn msgsize() -> io::Error {
    io::Error::from_raw_os_error(WSAEMSGSIZE)
}

#[test]
fn qa_f2_of_s4c_a_line_cut_by_the_limit_is_dropped_and_counted_not_counted_with_a_wrong_rate() {
    let mut d = vec![b'x'; MAX_DATAGRAM - 18];
    d.push(b'\n');
    d.extend_from_slice(b"app.hits:1|c|@0.25\n"); // cut after `|@0.2`: it would have counted 5, not 4
    let s = serve_clocked(vec![Ok(d)], 100);
    assert!(
        s.views.iter().all(|v| v.name != "app.hits"),
        "nothing of the cut line"
    );
    assert_eq!(s.dropped, 1, "it is counted");
}

#[test]
fn the_lines_before_the_cut_are_read_and_the_ones_at_and_after_it_are_counted() {
    let mut d = b"app.hits:3|c\n".to_vec();
    d.resize(MAX_DATAGRAM - 20, b'#'); // a bad line up to the cut line
    d.extend_from_slice(b"\napp.hits:4|c\napp.hits:1|c|@0.25\napp.queue:9|g\n");
    assert!(d.len() > MAX_DATAGRAM);
    let s = serve_clocked(vec![Ok(d)], 100);
    let hits = s.views.iter().find(|v| v.name == "app.hits").unwrap();
    assert_eq!(hits.counter_total, 3.0 + 4.0, "the 4 ends inside the cut");
    assert_eq!(s.dropped, 2, "the cut `|@0.25` line and the gauge after it");
    assert!(s.views.iter().all(|v| v.name != "app.queue"));
}

#[test]
fn the_real_socket_cuts_a_big_datagram_at_a_line() {
    let src = StatsdSource::new(&plan(STATSD_DEF, "listen = \"127.0.0.1:0\"")).unwrap();
    src.start();
    let addr = src.local_addr().unwrap();
    let mut d = b"app.queue:5|g\n".to_vec();
    d.resize(MAX_DATAGRAM - 18, b'x');
    d.push(b'\n');
    d.extend_from_slice(b"app.queue:7|g|@0.25\n"); // the cut is inside this line
    d.resize(20_000, b'z');
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&d, addr).unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while src.datagrams.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < end, "the datagram never arrived");
        std::thread::sleep(Duration::from_millis(10));
    }
    // the datagram is counted before it is parsed: a run after the parse sees its points
    let mut em = Emitter::new("statsdapp", "inst", 50);
    let mut got = None;
    for i in 0..500 {
        em = Emitter::new("statsdapp", "inst", 50);
        src.run(&mut em, Instant::now() + Duration::from_secs(i))
            .unwrap();
        if em.dropped > 0 {
            got = Some(em.dropped);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        got,
        Some(2),
        "the cut line, and the line of `z` after it that has no end"
    );
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(
        value_of(&rows, "app.statsdapp.queue", ""),
        Some(5.0),
        "the line before the cut is read, the cut one is not"
    );
    src.stop();
}

#[test]
fn an_oversize_datagram_takes_a_slot_of_the_packet_budget_like_any_datagram() {
    // 3 a second. Ten oversizes and a datagram, on a clock that moves only when the loop rests
    let mut script: Vec<io::Result<Vec<u8>>> = (0..10).map(|_| Err(msgsize())).collect();
    script.push(Ok(b"app.queue:1|g\n".to_vec()));
    let s = serve_clocked(script, 3);
    // window 1: oversizes 1-3 are parsed slots (counted drops of the listener), 4-6 are read and dropped,
    // the 7th has nothing left and the loop rests; window 2: 8-10 are slots again, the datagram is the 4th
    assert_eq!(s.dropped, 6, "two windows of three slots");
    assert_eq!(
        s.budget_dropped,
        3 + 1 + 1,
        "three read and dropped, the one that made it rest, the datagram"
    );
    assert_eq!(s.rests.len(), 1);
    assert!(s.rests[0] > Duration::ZERO && s.rests[0] <= Duration::from_secs(1));
    assert_eq!(
        s.dropped + s.budget_dropped,
        11,
        "every one of them is somewhere"
    );
    assert!(s.views.is_empty(), "the datagram was over the budget");
    assert_eq!(
        s.datagrams, 1,
        "oversizes are not datagrams the listener took (as before)"
    );
}

#[test]
fn a_flood_of_oversize_datagrams_costs_the_lock_only_up_to_the_budget() {
    // 10,000 oversizes a window of 50: the aggregator is touched 50 times a window, not 10,000
    let script: Vec<io::Result<Vec<u8>>> = (0..10_000).map(|_| Err(msgsize())).collect();
    let s = serve_clocked(script, 50);
    // a window is 50 slots, 50 reads that are dropped and one that makes the loop rest: 101 events
    assert_eq!(
        s.rests.len(),
        10_000 / 101,
        "the loop rests when the allowance is used"
    );
    // 99 whole windows (50 slots each) and one oversize left over, which takes the first slot of the next
    assert_eq!(s.dropped, 99 * 50 + 1);
    assert_eq!(
        s.dropped + s.budget_dropped,
        10_000,
        "every one is somewhere"
    );
    assert!(
        s.dropped < 5_000,
        "the aggregator was not locked 10,000 times: {}",
        s.dropped
    );
}

#[test]
fn oversizes_and_datagrams_share_one_allowance() {
    // 2 a second: a datagram, an oversize, then two datagrams: the allowance of the window is gone
    let s = serve_clocked(
        vec![
            Ok(b"app.queue:1|g\n".to_vec()),
            Err(msgsize()),
            Ok(b"app.queue:2|g\n".to_vec()),
            Ok(b"app.queue:3|g\n".to_vec()),
        ],
        2,
    );
    let gauge = s
        .views
        .iter()
        .find(|v| v.name == "app.queue")
        .map(|v| v.gauge);
    assert_eq!(
        gauge,
        Some(1.0),
        "the datagrams after the oversize were over the allowance"
    );
    assert_eq!(s.dropped, 1, "the oversize took the second slot");
    assert_eq!(s.budget_dropped, 2);
}
