//! VEZHA-208 S4c-2 QA: tests of the QA's own, written against the dev's code and not from it. What the dev's
//! `s4c2_tests.rs` holds is not repeated; this file attacks what it does not: CRLF and huge lines across a
//! truncation, a log reached through a symlink, a file rotated twice between two looks, an unreadable
//! replacement, the handles and the books of the queue over a thousand rotations, a restart, a log of repeated
//! lines that only grows, the number of rewrites that the shape cannot see (with and without a time in the
//! line), and hostile statsd datagrams and clocks.
//!
//! No test here depends on how long the host took; the few that wait (the real socket) wait on a condition.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::file_shape::Shape;
use super::sources::log_parse::{LogSource, MAX_RETIRED};
use super::sources::statsd::*;
use super::sources::Source;
use super::testkit::*;

const DEF: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 50\n[source]\nkind = \"log_parse\"\n[metrics.lines]\nkind = \"counter\"\nexpr = 'ERROR id=\\d+'\n[metrics.ids]\nkind = \"counter\"\nexpr = 'ERROR id=(?P<value>\\d+)'\n";

struct Rig {
    dir: tempfile::TempDir,
    src: LogSource,
    t0: Instant,
    secs: Cell<u64>,
    dropped_total: Cell<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Seen {
    lines: f64,
    ids: f64,
}

impl Rig {
    /// A tail on `<dir>/<rel>` (the file made empty unless `rel` is made by the test).
    fn on(rel: &str, budget: Option<usize>, make: bool) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(rel);
        if make {
            std::fs::write(&path, "").unwrap();
        }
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
            dropped_total: Cell::new(0),
        }
    }

    fn new(budget: Option<usize>) -> Rig {
        Rig::on("app.log", budget, true)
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
        self.dropped_total
            .set(self.dropped_total.get() + em.dropped);
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        let get = |name: &str| value_of(&rows, &format!("app.lg.{name}"), "").unwrap_or(0.0);
        Ok(Seen {
            lines: get("lines"),
            ids: get("ids"),
        })
    }

    fn poll(&self) -> Seen {
        self.try_poll()
            .unwrap_or_else(|e| panic!("run failed: {e}"))
    }

    /// Poll until the counts reach the wanted ones and the queue is empty.
    fn settle(&self, lines: f64, ids: f64) -> Seen {
        let mut last = self.poll();
        for _ in 0..2000 {
            if last.lines == lines && last.ids == ids && self.src.retired() == 0 {
                return last;
            }
            assert!(
                last.lines <= lines && last.ids <= ids,
                "more than was written: {last:?} against {lines} lines, {ids} ids"
            );
            last = self.poll();
        }
        panic!("never reached {lines} lines {ids} ids: {last:?}");
    }
}

fn append(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

fn line(id: u64, pad: usize) -> String {
    format!("ERROR id={id} {}\n", "x".repeat(pad))
}

fn fixed(id: u64) -> String {
    let head = format!("ERROR id={id:05} ");
    format!("{head}{}\n", "y".repeat(50 - head.len() - 1))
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

fn copy_and_truncate(t: &Rig, copy: &str) {
    std::fs::copy(t.path(), t.rel(copy)).unwrap();
    File::create(t.path()).unwrap();
}

// ── CRLF, huge lines ────────────────────────────────────────────────────────────────────────────

#[test]
fn qa_crlf_lines_are_counted_once_across_a_copytruncate_that_regrows() {
    let t = Rig::new(None);
    t.poll();
    let crlf = |id: u64| format!("ERROR id={id} windows style\r\n");
    for id in 1..=5 {
        append(&t.path(), &crlf(id));
    }
    assert_eq!(t.poll().lines, 5.0);
    copy_and_truncate(&t, "app.log.1");
    for id in 6..=20 {
        append(&t.path(), &crlf(id));
    }
    let s = t.poll();
    assert_eq!(
        s.lines, 20.0,
        "the 15 lines of the regrown file, none twice"
    );
    assert_eq!(s.ids, (1..=20).sum::<u64>() as f64);
}

#[test]
fn qa_a_huge_line_before_a_truncation_does_not_eat_the_first_line_after_it() {
    let t = Rig::new(None);
    t.poll();
    // 20 KiB of one line: over the 16 KiB limit, skipped to its end, counted as long
    append(&t.path(), &line(1, 20_000));
    append(&t.path(), &line(2, 5));
    assert_eq!(t.poll().lines, 1.0, "the line 2 only");
    assert_eq!(t.src.long_lines(), 1);
    copy_and_truncate(&t, "app.log.1");
    // and a regrow past the position, with a second huge line in it
    append(&t.path(), &line(3, 30_000));
    append(&t.path(), &line(4, 5));
    append(&t.path(), &line(5, 40));
    let s = t.poll();
    assert_eq!(s.lines, 3.0, "2, 4 and 5");
    assert_eq!(s.ids, 11.0);
    assert_eq!(t.src.long_lines(), 2);
}

#[test]
fn qa_a_huge_line_still_being_skipped_at_the_truncation_does_not_swallow_the_new_file() {
    // the tail is in the middle of a line over 16 KiB (no line break yet), and the file is truncated
    let t = Rig::new(None);
    t.poll();
    append(&t.path(), &format!("ERROR id=1 {}", "x".repeat(20_000)));
    assert_eq!(t.poll().lines, 0.0, "no end yet");
    copy_and_truncate(&t, "app.log.1");
    append(&t.path(), &line(2, 3));
    append(&t.path(), &line(3, 3));
    let s = t.poll();
    assert_eq!(
        s.lines, 2.0,
        "the new content is read from its start, the half line is forgotten"
    );
}

#[test]
fn qa_a_utf16_log_is_not_supported_but_costs_nothing_across_rotations_and_truncations() {
    // documented as unsupported (S4c): the bytes are read as text with replacement characters and no line
    // matches. What is held here: no panic, no growth of the carried line beyond its limit, no count, and
    // the shape and the queue do not mind NUL bytes
    let t = Rig::new(Some(300));
    t.poll();
    let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() };
    for round in 0..40u64 {
        let mut text = vec![0xFF, 0xFE];
        for i in 0..20 {
            text.extend(utf16(&format!("ERROR id={} utf16\r\n", round * 100 + i)));
        }
        std::fs::OpenOptions::new()
            .append(true)
            .open(t.path())
            .unwrap()
            .write_all(&text)
            .unwrap();
        t.poll();
        match round % 3 {
            0 => std::fs::rename(t.path(), t.rel("app.log.1")).unwrap(),
            1 => copy_and_truncate(&t, "app.log.2"),
            _ => {}
        }
        if round % 3 == 0 {
            std::fs::write(t.path(), "").unwrap();
        }
    }
    let s = t.settle_to_quiet();
    assert_eq!(
        s.lines, 0.0,
        "nothing of a UTF-16 log matches an ASCII pattern"
    );
    assert_eq!(t.src.retired(), 0, "the queue drains");
}

// ── a log reached through a symlink ─────────────────────────────────────────────────────────────

#[cfg(unix)]
#[test]
fn qa_a_symlinked_log_whose_target_is_rotated_by_rename_loses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("a.log"), "").unwrap();
    std::os::unix::fs::symlink(real.join("a.log"), dir.path().join("app.log")).unwrap();
    let binding = format!("file = '{}'", dir.path().join("app.log").to_string_lossy());
    let src = LogSource::new(&plan(DEF, &binding)).unwrap();
    let t0 = Instant::now();
    let poll = |i: u64| {
        let mut em = Emitter::new("lg", "inst", 50);
        src.run(&mut em, t0 + Duration::from_secs(i)).unwrap();
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        value_of(&rows, "app.lg.lines", "").unwrap_or(0.0)
    };
    poll(1);
    for id in 1..=3 {
        append(&real.join("a.log"), &line(id, 4));
    }
    assert_eq!(poll(2), 3.0);
    // an unread end, a rename of the TARGET, a new target under the same name
    append(&real.join("a.log"), &line(4, 4));
    std::fs::rename(real.join("a.log"), real.join("a.log.1")).unwrap();
    std::fs::write(real.join("a.log"), line(5, 4) + &line(6, 4)).unwrap();
    assert_eq!(poll(3), 6.0, "the end of the old target, then the new one");
    // the symlink is repointed to another file (an app that writes a file a day and keeps `app.log` on it)
    append(&real.join("a.log"), &line(7, 4));
    std::fs::write(real.join("b.log"), line(8, 4) + &line(9, 4)).unwrap();
    std::fs::remove_file(dir.path().join("app.log")).unwrap();
    std::os::unix::fs::symlink(real.join("b.log"), dir.path().join("app.log")).unwrap();
    assert_eq!(poll(4), 9.0, "7 from the old target, 8 and 9 from the new");
    assert_eq!(poll(5), 9.0);
}

// ── a file rotated twice between two looks ──────────────────────────────────────────────────────

#[test]
fn qa_a_file_created_and_rotated_away_between_two_looks_costs_only_that_file() {
    let t = Rig::new(None);
    t.poll();
    for id in 1..=4 {
        append(&t.path(), &fixed(id));
    }
    assert_eq!(t.poll().lines, 4.0);
    // the tail holds A (4 lines read) with 2 lines unread; A is renamed, B is created with 3 lines and
    // renamed away too, C is created: B was never opened by the tail
    append(&t.path(), &fixed(5));
    append(&t.path(), &fixed(6));
    std::fs::rename(t.path(), t.rel("app.log.2")).unwrap();
    std::fs::write(t.path(), (7..=9).map(fixed).collect::<String>()).unwrap();
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), (10..=12).map(fixed).collect::<String>()).unwrap();
    let s = t.poll();
    assert_eq!(
        s.lines,
        4.0 + 2.0 + 3.0,
        "A's unread end and C; B (7..=9) is the loss of a rotator that is faster than the poll"
    );
    assert_eq!(
        s.ids,
        (1..=6).sum::<u64>() as f64 + (10..=12).sum::<u64>() as f64
    );
    assert_eq!(t.src.given_up(), (0, 0));
}

// ── a replacement the agent cannot read ─────────────────────────────────────────────────────────

#[cfg(unix)]
#[test]
fn qa_a_rotator_that_creates_the_new_log_unreadable_does_not_lose_the_old_end_or_the_new_file() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    if std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(0)
        == 0
    {
        eprintln!(
            "skipped: running as root, permissions do not apply (run the binary as uid 1000)"
        );
        return;
    }
    let t = Rig::new(Some(150));
    t.poll();
    for id in 1..=3 {
        append(&t.path(), &fixed(id));
    }
    assert_eq!(t.poll().lines, 3.0);
    for id in 4..=12 {
        append(&t.path(), &fixed(id));
    }
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), (13..=15).map(fixed).collect::<String>()).unwrap();
    std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
    // the old end is read across the runs that fail to open the new file
    let mut last = 3.0;
    for _ in 0..10 {
        match t.try_poll() {
            Ok(_) => panic!("the unreadable file must not open"),
            Err(class) => assert_eq!(class, "file"),
        }
        last += 0.0;
    }
    let _ = last;
    assert_eq!(
        t.src.retired(),
        0,
        "the old end was read to its eof while the new file was refused"
    );
    std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
    let s = t.settle(15.0, (1..=15).sum::<u64>() as f64);
    assert_eq!(s.lines, 15.0, "every line once");
    assert_eq!(t.src.given_up(), (0, 0));
}

// ── Windows: a delete with a backlog, and the name not yet created again ────────────────────────

#[cfg(windows)]
#[test]
fn qa_win_a_deleted_log_with_a_backlog_over_the_budget_is_read_on_while_the_name_is_still_free() {
    // The dev's give-up rule: a file that is delete-pending and the log cannot be opened is given up (a
    // classic delete keeps the NAME until the handle closes: the writer could not create the log). With the
    // POSIX delete of `std::fs::remove_file` the name is free at once: an app that recreates the log a little
    // later leaves a look in between where the path names nothing. Is the backlog read on then?
    let t = Rig::new(Some(100));
    t.poll();
    for id in 1..=20 {
        append(&t.path(), &fixed(id));
    }
    assert_eq!(t.poll().lines, 2.0);
    std::fs::remove_file(t.path()).unwrap();
    let during = t.try_poll();
    let given_up = t.src.given_up();
    println!(
        "during the gap: {during:?}, queued {}, given up {given_up:?}",
        t.src.retired()
    );
    std::fs::write(t.path(), fixed(21)).unwrap();
    let s = t.settle_to_quiet();
    println!("end: {s:?}, given up {:?}", t.src.given_up());
    assert_eq!(
        given_up,
        (0, 0),
        "nothing is given up while the name is merely free"
    );
    assert_eq!(
        s.lines, 21.0,
        "all 20 lines of the deleted file and the new one"
    );
}

// ── the books of the queue over a thousand rotations ────────────────────────────────────────────

#[cfg(target_os = "linux")]
fn handles_under(dir: &Path) -> usize {
    let prefix = dir.to_string_lossy().to_string();
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter(|target| target.to_string_lossy().starts_with(&prefix))
        .count()
}

#[test]
fn qa_over_a_thousand_rotations_every_byte_is_read_or_given_up_and_counted_and_handles_stay_bounded(
) {
    // a run reads 8 lines (400 bytes); every rotated file holds 40 lines; one poll per rotation: the queue is
    // always full and gives up its oldest files. The books: lines counted + unread bytes / 50 = written
    let t = Rig::new(Some(400));
    t.poll();
    let mut written = 0u64;
    let mut next = 1u64;
    for round in 0..1000u64 {
        for _ in 0..40 {
            append(&t.path(), &fixed(next));
            next += 1;
            written += 1;
        }
        std::fs::rename(t.path(), t.rel("old.log")).unwrap();
        std::fs::write(t.path(), "").unwrap();
        // delete the rotated copy as a rotator with `rotate 0` would: only the handle of the tail keeps it
        std::fs::remove_file(t.rel("old.log")).unwrap();
        t.poll();
        assert!(
            t.src.retired() <= MAX_RETIRED,
            "round {round}: {} queued",
            t.src.retired()
        );
        #[cfg(target_os = "linux")]
        assert!(
            handles_under(t.dir.path()) <= MAX_RETIRED + 1,
            "round {round}: {} handles open",
            handles_under(t.dir.path())
        );
    }
    let s = t.settle_to_quiet();
    let (files, bytes) = t.src.given_up();
    assert!(files > 0, "the queue must have overflowed in this model");
    assert_eq!(
        t.dropped_total.get() as u64,
        files,
        "one dropped_series point per file given up"
    );
    assert_eq!(bytes % 50, 0, "whole lines of 50 bytes");
    assert_eq!(
        s.lines as u64 + bytes / 50,
        written,
        "lines counted {} + lines unread {} = lines written {}",
        s.lines,
        bytes / 50,
        written
    );
    #[cfg(target_os = "linux")]
    assert!(
        handles_under(t.dir.path()) <= 1,
        "the queue is empty: only the live file is held"
    );
}

impl Rig {
    fn settle_to_quiet(&self) -> Seen {
        let mut last = self.poll();
        for _ in 0..5000 {
            let now = self.poll();
            // quiet is also: no file waits out its grace any more (S4c-3: a finished old file is held for
            // RETIRED_GRACE of the run clock, one second a poll here), so that "only the live file is held"
            // is asked of a tail that has let go of everything it is going to
            if now == last && self.src.retired() == 0 && self.src.lingering() == 0 {
                return now;
            }
            last = now;
        }
        panic!("the tail never became quiet");
    }
}

// ── a restart ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn qa_a_restart_forgets_the_queue_and_the_unread_end_of_the_live_file_alike() {
    // judged, not fixed: the queue is not kept across a restart, and the live file is not either (the first
    // run of a new tail starts at the END of the file). Written down so that a change of either is seen
    let t = Rig::new(Some(100));
    t.poll();
    for id in 1..=20 {
        append(&t.path(), &fixed(id));
    }
    t.poll(); // reads 2 lines
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), (21..=30).map(fixed).collect::<String>()).unwrap();
    t.poll();
    assert!(t.src.retired() >= 1, "a backlog is queued");
    // the agent restarts: a new tail on the same path
    let binding = format!("file = '{}'", t.path().to_string_lossy());
    let again = LogSource::new(&plan(DEF, &binding)).unwrap();
    let mut em = Emitter::new("lg", "inst", 50);
    again.run(&mut em, Instant::now()).unwrap();
    append(&t.path(), &fixed(31));
    let mut em = Emitter::new("lg", "inst", 50);
    again
        .run(&mut em, Instant::now() + Duration::from_secs(1))
        .unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(
        value_of(&rows, "app.lg.lines", ""),
        Some(1.0),
        "only what is written after the restart: 18 + 10 lines of the old tail's backlog are not read"
    );
}

// ── a log of repeated lines that only grows is never a rewrite ──────────────────────────────────

#[test]
fn qa_a_log_of_identical_lines_that_only_grows_is_never_read_twice() {
    for seed in 1..=20u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let budget = if seed % 3 == 0 {
            Some(64 + (seed as usize) * 7)
        } else {
            None
        };
        let t = Rig::new(budget);
        t.poll();
        let same = "ERROR id=7 the same line every time, with no time and no number in it\n";
        let mut written = 0.0;
        for _ in 0..300 {
            for _ in 0..rng.below(12) {
                append(&t.path(), same);
                written += 1.0;
            }
            if rng.below(3) != 0 {
                let s = t.poll();
                assert!(
                    s.lines <= written,
                    "seed {seed}: read twice: {s:?} of {written}"
                );
            }
        }
        t.settle(written, written * 7.0);
    }
}

// ── what the shape cannot see: the rewrites that leave both windows the same ────────────────────

/// An old file of `old_lines` lines and a rewritten one of `new_lines` lines (the same file after a truncate),
/// from `line_of(i)` with `i` the number of the line in ITS file. The shape of the old file is what the tail
/// holds; is the rewrite seen?
fn rewrite_is_seen(dir: &Path, old_lines: &[String], new_lines: &[String]) -> bool {
    let p = dir.join("shape.log");
    let old: String = old_lines.concat();
    std::fs::write(&p, &old).unwrap();
    let f = File::open(&p).unwrap();
    let mut shape = Shape::default();
    shape.read(old.as_bytes());
    shape.note_head(&f);
    drop(f);
    std::fs::write(&p, new_lines.concat()).unwrap();
    let f = File::open(&p).unwrap();
    shape.rewritten(&f, old.len() as u64)
}

#[test]
fn qa_how_often_a_copytruncate_with_a_regrow_is_not_seen_for_logs_with_and_without_a_time() {
    // The new file must be at least as long as the old position for the size rule to be blind: it is made
    // 1.2 times as long (a log that went on growing). Logs: (A) a fixed message with a timestamp at one
    // second, (B) the same with milliseconds, (C) a counter, (D) no time and no number (the limit the dev
    // pinned). The rotation period is how long the old file took to fill.
    let dir = tempfile::tempdir().unwrap();
    // The rotation is instant: the new file's first line is written at the moment the old file's last was.
    // The start of the old file is at a phase of its second (0, 250, 500, 750, 999 ms): the table says in how
    // many of the five phases the rewrite is seen.
    let stamp_s = |ms: u64| {
        let s = ms / 1000;
        format!(
            "2026-12-05T10:{:02}:{:02}Z GET /health 200 12\n",
            (s / 60) % 60,
            s % 60
        )
    };
    let stamp_ms = |ms: u64| {
        let s = ms / 1000;
        format!(
            "2026-12-05T10:{:02}:{:02}.{:03}Z GET /health 200 12\n",
            (s / 60) % 60,
            s % 60,
            ms % 1000
        )
    };
    let mut table = Vec::new();
    for &rate in &[1u64, 10, 100, 1000] {
        for &period_ms in &[200u64, 1000, 2000, 10_000, 60_000] {
            let n_old = ((rate * period_ms / 1000).max(8)) as usize;
            let n_new = n_old + n_old / 5 + 4;
            let at = |t0: u64, i: usize| t0 + i as u64 * 1000 / rate;
            let (mut seen_s, mut seen_ms, mut seen_c, mut seen_d) = (0, 0, 0, 0);
            for phase in [0u64, 250, 500, 750, 999] {
                let t_old = 100_000 + phase;
                // the new file starts when the old one filled (n_old lines at the rate)
                let t_new = at(t_old, n_old);
                let old = |f: &dyn Fn(usize) -> String| (0..n_old).map(f).collect::<Vec<_>>();
                let new = |f: &dyn Fn(usize) -> String| (0..n_new).map(f).collect::<Vec<_>>();
                seen_s += rewrite_is_seen(
                    dir.path(),
                    &old(&|i| stamp_s(at(t_old, i))),
                    &new(&|i| stamp_s(at(t_new, i))),
                ) as u32;
                seen_ms += rewrite_is_seen(
                    dir.path(),
                    &old(&|i| stamp_ms(at(t_old, i))),
                    &new(&|i| stamp_ms(at(t_new, i))),
                ) as u32;
                seen_c += rewrite_is_seen(
                    dir.path(),
                    &old(&|i| format!("ERROR id={} x\n", 1000 + i)),
                    &new(&|i| format!("ERROR id={} x\n", 5000 + i)),
                ) as u32;
                seen_d += rewrite_is_seen(
                    dir.path(),
                    &old(&|_| "heartbeat ok\n".to_string()),
                    &new(&|_| "heartbeat ok\n".to_string()),
                ) as u32;
            }
            table.push(format!(
                "rate {rate:>4}/s, file filled in {period_ms:>5} ms ({n_old:>5} lines): seen in x of 5 phases: time to the second {seen_s}, time to the ms {seen_ms}, counter {seen_c}, no time and no number {seen_d}"
            ));
            assert_eq!(
                seen_ms, 5,
                "a millisecond time always tells: rate {rate} period {period_ms}"
            );
            assert_eq!(seen_c, 5, "a counter always tells");
            assert_eq!(seen_d, 0, "the pinned limit: no time, no number");
            if period_ms >= 2000 {
                assert_eq!(
                    seen_s, 5,
                    "a time to the second tells once the file took 2 s to fill: rate {rate}"
                );
            }
        }
    }
    eprintln!("{}", table.join("\n"));
}

// ── a writer that fills a pre-extended file, and one that keeps its offset after a truncation ───

#[cfg(unix)]
#[test]
#[ignore = "a probe: prints what the tail does with a writer that pre-extends the file with zeros"]
fn qa_probe_a_pre_extended_file_filled_later() {
    use std::os::unix::fs::FileExt;
    let t = Rig::new(None);
    t.poll();
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(t.path())
        .unwrap();
    f.set_len(4096).unwrap();
    println!(
        "after the pre-extension: {:?} long_lines={}",
        t.poll(),
        t.src.long_lines()
    );
    let mut off = 0u64;
    let mut written = 0.0;
    for round in 0..8 {
        for _ in 0..5 {
            let l = line(round * 10 + 1, 10);
            f.write_all_at(l.as_bytes(), off).unwrap();
            off += l.len() as u64;
            written += 1.0;
        }
        println!("written {written}: tail says {:?}", t.poll());
    }
}

#[cfg(unix)]
#[test]
#[ignore = "a probe: a writer that keeps its offset after a copytruncate leaves a hole of zeros"]
fn qa_probe_a_writer_without_append_after_a_copytruncate() {
    use std::os::unix::fs::FileExt;
    let t = Rig::new(None);
    t.poll();
    let w = std::fs::OpenOptions::new()
        .write(true)
        .open(t.path())
        .unwrap();
    let mut off = 0u64;
    let mut written = 0.0;
    for round in 0..4 {
        for i in 0..6 {
            let l = line(round * 10 + i, 20);
            w.write_all_at(l.as_bytes(), off).unwrap();
            off += l.len() as u64;
            written += 1.0;
        }
        println!("written {written}: tail says {:?}", t.poll());
        // the rotator copies and truncates; the writer goes on at its offset (a hole of zeros)
        std::fs::copy(t.path(), t.rel(&format!("app.log.{round}"))).unwrap();
        w.set_len(0).unwrap();
    }
    for i in 0..6 {
        let l = line(900 + i, 20);
        w.write_all_at(l.as_bytes(), off).unwrap();
        off += l.len() as u64;
        written += 1.0;
    }
    println!("written {written}: tail says {:?}", t.poll());
}

// ── statsd: hostile datagrams and clocks ────────────────────────────────────────────────────────

fn cut_reference(full: &[u8]) -> (usize, u64) {
    // the length kept, and the lines not kept that are not blank
    if full.len() <= MAX_DATAGRAM {
        return (full.len(), 0);
    }
    let mut kept = 0usize;
    let mut i = 0usize;
    while i < full.len() {
        let end = full[i..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(full.len(), |p| i + p);
        // the line is [i, end); its break (if any) is at `end`
        let complete = end < full.len() && end <= MAX_DATAGRAM;
        if complete {
            kept = end + 1;
            i = end + 1;
        } else {
            break;
        }
    }
    let lost = full[kept..]
        .split(|b| *b == b'\n')
        .filter(|l| !String::from_utf8_lossy(l).trim().is_empty())
        .count() as u64;
    (kept, lost)
}

struct Served {
    views: Vec<View>,
    datagrams: u64,
    dropped: u64,
    bad: u64,
    budget_dropped: u64,
    rests: usize,
}

fn serve_with(
    script: Vec<io::Result<Vec<u8>>>,
    per_sec: u32,
    mut clock: impl FnMut(usize) -> Duration,
) -> Served {
    let stop = AtomicBool::new(false);
    let shared = Mutex::new(Aggregator::new(100));
    let datagrams = AtomicU64::new(0);
    let budget_dropped = AtomicU64::new(0);
    let wanted = vec![
        parse_expr("app.hits").unwrap(),
        parse_expr("app.queue").unwrap(),
    ];
    let base = Instant::now();
    let reads = Cell::new(0usize);
    let rests = Cell::new(0usize);
    let clock = RefCell::new(&mut clock);
    let mut script: VecDeque<_> = script.into();
    serve_paced(
        |buf| match script.pop_front() {
            Some(Ok(bytes)) => {
                reads.set(reads.get() + 1);
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            Some(Err(e)) => {
                reads.set(reads.get() + 1);
                Err(e)
            }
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
        || base + (clock.borrow_mut())(reads.get()),
        |_, _| rests.set(rests.get() + 1),
    );
    let mut agg = shared.lock().unwrap();
    let (dropped, bad) = (agg.dropped_events, agg.bad_lines);
    Served {
        views: agg.drain(),
        datagrams: datagrams.load(Ordering::SeqCst),
        dropped,
        bad,
        budget_dropped: budget_dropped.load(Ordering::SeqCst),
        rests: rests.get(),
    }
}

fn hits(s: &Served) -> f64 {
    s.views
        .iter()
        .find(|v| v.name == "app.hits")
        .map_or(0.0, |v| v.counter_total)
}

fn one_second_apart(_: usize) -> Duration {
    Duration::ZERO
}

#[test]
fn qa_a_random_script_of_receive_results_is_dropped_exactly() {
    // the exact count that the dev's `qa_a_random_script_of_receive_results_is_counted_exactly` gave up for
    // `>=` (701.1: that test now only says "at least the oversizes"): datagrams of every size, oversizes,
    // resets and timeouts from a seed, the allowance so large that the budget drops nothing; the drops are
    // the oversizes plus the lines each datagram loses to the cut, by a reference written for this test
    for seed in 1..=8u64 {
        let mut rng = Rng(seed.wrapping_mul(0xC0FF_EE12_3456_789B) | 1);
        let mut script: Vec<io::Result<Vec<u8>>> = Vec::new();
        let (mut ok, mut over, mut lost) = (0u64, 0u64, 0u64);
        for _ in 0..400 {
            match rng.below(6) {
                0..=2 => {
                    let size = match rng.below(4) {
                        0 => rng.below(64),
                        1 => 8180 + rng.below(30),
                        2 => rng.below(20_000),
                        _ => 60_000 + rng.below(5_507),
                    } as usize;
                    // lines of statsd text with some breaks and some noise
                    let mut body = Vec::with_capacity(size);
                    while body.len() < size {
                        match rng.below(5) {
                            0 => body.extend_from_slice(b"\n"),
                            1 => body.extend_from_slice(b"app.hits:1|c\n"),
                            2 => body.extend_from_slice(b"app.queue:3|g|@0.25\r\n"),
                            3 => body.extend_from_slice(&[rng.below(256) as u8; 7]),
                            _ => body.extend_from_slice(b"   \n"),
                        }
                    }
                    body.truncate(size);
                    lost += cut_reference(&body).1;
                    script.push(Ok(body));
                    ok += 1;
                }
                3 => {
                    script.push(Err(io::Error::from_raw_os_error(WSAEMSGSIZE)));
                    over += 1;
                }
                4 => script.push(Err(io::Error::from_raw_os_error(WSAECONNRESET))),
                _ => script.push(Err(io::ErrorKind::WouldBlock.into())),
            }
        }
        let s = serve_with(script, u32::MAX, one_second_apart);
        assert_eq!(s.datagrams, ok, "seed {seed}");
        assert_eq!(s.budget_dropped, 0, "seed {seed}");
        assert_eq!(
            s.dropped,
            over + lost,
            "seed {seed}: {over} oversizes, {lost} lines lost to the cut"
        );
    }
}

#[test]
fn qa_a_datagram_without_a_line_break_over_the_limit_is_one_dropped_line() {
    let s = serve_with(vec![Ok(vec![b'a'; 65_000])], 100, one_second_apart);
    assert_eq!((s.dropped, s.bad, hits(&s)), (1, 0, 0.0));
    let s = serve_with(
        vec![Ok(b"app.hits:1|c".repeat(2000))],
        100,
        one_second_apart,
    );
    assert_eq!(
        (s.dropped, hits(&s)),
        (1, 0.0),
        "a run of metrics with no break is one line"
    );
}

#[test]
fn qa_a_datagram_of_only_line_breaks_costs_nothing() {
    let s = serve_with(
        vec![
            Ok(vec![b'\n'; 65_000]),
            Ok(b"\n".to_vec()),
            Ok(b"\n\r ".repeat(20_000)),
        ],
        100,
        one_second_apart,
    );
    assert_eq!((s.dropped, s.bad), (0, 0));
    assert_eq!(s.datagrams, 3);
}

#[test]
fn qa_sixty_four_kib_of_one_metric_is_cut_at_a_line_and_the_rest_counted_line_by_line() {
    let one = b"app.hits:1|c\n";
    let full: Vec<u8> = one.iter().copied().cycle().take(65_000).collect();
    let (kept, lost) = cut_reference(&full);
    let s = serve_with(vec![Ok(full.clone())], 100, one_second_apart);
    assert_eq!(hits(&s), (kept / one.len()) as f64);
    assert_eq!(s.dropped, lost);
    assert_eq!(
        hits(&s) as u64 + s.dropped,
        65_000 / one.len() as u64,
        "every line is counted once: read, or dropped"
    );
}

#[test]
fn qa_binary_datagrams_agree_with_the_reference_and_do_not_panic() {
    let mut rng = Rng(0xB1_9A_7D);
    for case in 0..300 {
        let len = [1usize, 8191, 8192, 8193, 9000, 16_384, 65_000, 65_507][case % 8];
        let d: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let (_, lost) = cut_reference(&d);
        let s = serve_with(vec![Ok(d.clone())], 100, one_second_apart);
        // the dropped lines of the cut; lines of the kept part that are bad are `bad`, not dropped
        assert_eq!(s.dropped, lost, "case {case}, {} bytes", d.len());
    }
}

#[test]
fn qa_a_crlf_datagram_cut_between_the_return_and_the_newline_keeps_the_complete_line() {
    // a pad line of `#` that ends `\r\n` with its `\n` at index `nl`, between a metric and two more
    let build = |nl: usize| {
        let mut d = b"app.hits:1|c\r\n".to_vec();
        d.extend(std::iter::repeat_n(b'#', nl - 1 - d.len()));
        d.extend_from_slice(b"\r\n");
        assert_eq!(d[nl], b'\n');
        d.extend_from_slice(b"app.hits:5|c\r\napp.hits:7|c\r\n");
        d
    };
    // the `\n` is inside the cut (the last byte of it), or AT the cut: the pad line is whole either way
    for nl in [MAX_DATAGRAM - 1, MAX_DATAGRAM] {
        let s = serve_with(vec![Ok(build(nl))], 100, one_second_apart);
        assert_eq!(
            hits(&s),
            1.0,
            "nl {nl}: the first line; the pad is a bad line, not a metric"
        );
        assert_eq!(s.bad, 1, "nl {nl}");
        assert_eq!(s.dropped, 2, "nl {nl}: the two lines after the cut");
    }
    // the `\n` is one byte past the cut: the pad line is cut, it and the two after it are dropped
    let s = serve_with(vec![Ok(build(MAX_DATAGRAM + 1))], 100, one_second_apart);
    assert_eq!(hits(&s), 1.0);
    assert_eq!((s.bad, s.dropped), (0, 3));
}

#[test]
fn qa_a_flood_of_datagrams_over_the_limit_costs_the_aggregator_lock_only_up_to_the_budget() {
    // 5 000 datagrams of 64 KiB of one metric; per second allowance 50; a clock that moves 1 ms a read
    let one = b"app.hits:1|c\n";
    let full: Vec<u8> = one.iter().copied().cycle().take(64 * 1024).collect();
    let script = (0..5000).map(|_| Ok(full.clone())).collect();
    let s = serve_with(script, 50, |reads| Duration::from_millis(reads as u64));
    assert_eq!(s.datagrams, 5000);
    // the clock is at 1 ms a read: the windows open at the reads 0, 1000, ..., 5000 (read 1000 is a full
    // second after the window start): five full windows of 50 and the single read 5000 in the sixth
    let parsed = s.datagrams - s.budget_dropped;
    assert_eq!(parsed, 5 * 50 + 1, "parsed {parsed}");
    assert!(s.rests >= 4, "it rested: {}", s.rests);
    assert_eq!(hits(&s), parsed as f64 * (8192 / 13) as f64);
    assert_eq!(
        s.dropped,
        parsed * (65_536 / 13 + 1 - 8192 / 13) as u64,
        "the lines after the cut, counted"
    );
}

#[test]
fn qa_a_clock_that_never_moves_or_goes_back_does_not_hang_or_overflow_the_budget() {
    // never moves: the allowance is 10, then reads are dropped and the loop rests (the test's rest is a no-op)
    let script = (0..1000).map(|_| Ok(b"app.hits:1|c\n".to_vec())).collect();
    let s = serve_with(script, 10, |_| Duration::ZERO);
    assert_eq!(hits(&s), 10.0);
    assert_eq!(s.budget_dropped, 990);
    // goes back: an instant earlier than the window start counts as age zero
    let script = (0..100).map(|_| Ok(b"app.hits:1|c\n".to_vec())).collect();
    let s = serve_with(script, 10, |reads| Duration::from_secs(1000 - reads as u64));
    assert_eq!(hits(&s), 10.0, "one window, whichever way the clock goes");
    // a clock that jumps a day at every read opens a new window every time: nothing is dropped
    let script = (0..100).map(|_| Ok(b"app.hits:1|c\n".to_vec())).collect();
    let s = serve_with(script, 1, |reads| {
        Duration::from_secs(86_400 * reads as u64)
    });
    assert_eq!(hits(&s), 100.0);
    assert_eq!(s.budget_dropped, 0);
    // an allowance of zero is one a second (the budget never stops the listener for good); the largest
    // allowance never drops
    let script = (0..50).map(|_| Ok(b"app.hits:1|c\n".to_vec())).collect();
    let s = serve_with(script, 0, |_| Duration::ZERO);
    assert_eq!(hits(&s), 1.0);
    let script = (0..50).map(|_| Ok(b"app.hits:1|c\n".to_vec())).collect();
    let s = serve_with(script, u32::MAX, |_| Duration::ZERO);
    assert_eq!(hits(&s), 50.0);
}

#[test]
fn qa_oversize_errors_between_datagrams_are_counted_and_cost_a_slot_and_nothing_else() {
    // WSAEMSGSIZE, a datagram, WSAEMSGSIZE ... at an allowance of 4: 4 slots, the next 4 dropped, the rest rest
    let mut script: Vec<io::Result<Vec<u8>>> = Vec::new();
    for i in 0..20 {
        if i % 2 == 0 {
            script.push(Err(io::Error::from_raw_os_error(WSAEMSGSIZE)));
        } else {
            script.push(Ok(b"app.hits:1|c\n".to_vec()));
        }
    }
    let s = serve_with(script, 4, |_| Duration::ZERO);
    // slots: reads 1..=4 are parsed (2 oversizes + 2 datagrams); 8 more dropped unparsed; then rests
    assert_eq!(s.datagrams, 10, "the oversizes are not datagrams");
    assert_eq!(hits(&s), 2.0);
    assert_eq!(s.dropped, 2, "the two oversizes that got a slot");
    assert_eq!(s.budget_dropped, 16);
}

#[test]
fn qa_the_real_socket_survives_a_flood_of_big_datagrams_and_reads_the_next_good_one() {
    let src = StatsdSource::new(&plan(STATSD_DEF, "listen = \"127.0.0.1:0\"")).unwrap();
    src.start();
    let addr = src.local_addr().unwrap();
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let big: Vec<u8> = b"app.queue:1|g\n"
        .iter()
        .copied()
        .cycle()
        .take(60_000)
        .collect();
    for _ in 0..3000 {
        let _ = sender.send_to(&big, addr);
    }
    // the flood is over; once the second of the budget has passed, a good datagram is read
    std::thread::sleep(Duration::from_millis(1300));
    sender.send_to(b"app.queue:42|g\n", addr).unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    let mut got = None;
    for i in 0..1000 {
        let mut em = Emitter::new("statsdapp", "inst", 50);
        src.run(&mut em, Instant::now() + Duration::from_secs(i))
            .unwrap();
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        if value_of(&rows, "app.statsdapp.queue", "") == Some(42.0) {
            got = Some(i);
            break;
        }
        assert!(
            Instant::now() < end,
            "the listener did not recover from the flood"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(got.is_some());
    src.stop();
}
