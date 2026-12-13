//! QA of VEZHA-208 S4c (the log tail identity and the statsd receive on Windows): adversarial tests that the
//! author's `rotation_tests` and `statsd_recv_tests` do not hold: a model of random rotations against the
//! count of lines, the budget of a run across a rotation, handles that are not leaked by a rotation, a
//! directory in the place of the log, a reset storm broken by idle reads, a stop in a reset storm, a random
//! script of receive results, and the Windows-only structure sizes, case-insensitive and verbatim paths.
//!
//! Two tests were `#[ignore]`d while they reproduced a finding of the QA with the behaviour it should have
//! (`qa_f1_...`, `qa_f2_...`); S4c-2 fixed both findings and they are ordinary tests now. Two probes without
//! an assertion stay `#[ignore]`d.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::log_parse::LogSource;
use super::sources::statsd::*;
use super::sources::Source;
use super::testkit::*;

const DEF: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 50\n[source]\nkind = \"log_parse\"\n[metrics.errors]\nkind = \"counter\"\nexpr = 'ERROR'\n";

/// A tail on `<dir>/app.log` (made empty), the binding as a TOML literal string, so that a backslash path
/// and a verbatim prefix are taken as they are.
struct Tail {
    dir: tempfile::TempDir,
    src: LogSource,
    t0: Instant,
}

impl Tail {
    fn new() -> Tail {
        Tail::with_path(|p| p.to_string_lossy().into_owned())
    }

    fn with_path(spell: impl Fn(&Path) -> String) -> Tail {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.log");
        std::fs::write(&path, "").unwrap();
        let binding = format!("file = '{}'", spell(&path));
        let src = LogSource::new(&plan(DEF, &binding)).unwrap();
        Tail {
            dir,
            src,
            t0: Instant::now(),
        }
    }

    fn rel(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn path(&self) -> PathBuf {
        self.rel("app.log")
    }

    fn try_run(&self, secs: u64) -> Result<Option<f64>, &'static str> {
        let mut em = Emitter::new("lg", "inst", 50);
        self.src
            .run(&mut em, self.t0 + Duration::from_secs(secs))
            .map_err(|e| e.0)?;
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        Ok(value_of(&rows, "app.lg.errors", ""))
    }

    fn run(&self, secs: u64) -> Option<f64> {
        self.try_run(secs)
            .unwrap_or_else(|e| panic!("run failed: {e}"))
    }
}

fn append(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// A deterministic generator (xorshift64*), so that a failing seed can be replayed.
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

// ── the log tail ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn qa_a_file_created_earlier_than_the_held_one_is_another_file_too() {
    // the fingerprint: a creation time that differs either way (a copy restored from a backup keeps an
    // old one, a clock that was set back gives an earlier one)
    use super::sources::file_identity::{same_file, Identity};
    let head = b"the same first bytes".to_vec();
    let fp = |created| Identity {
        id: None,
        created: Some(created),
        head: head.clone(),
    };
    assert!(!same_file(&fp(9), &fp(5)));
    assert!(!same_file(&fp(5), &fp(9)));
    assert!(same_file(&fp(5), &fp(5)));
}

/// A model: random appends, rotations by rename (the new file made at once or later), deletes and
/// recreations, copies and truncations, and runs. The rule of the model is the one a tailer keeps: a file
/// that is created and replaced again between two runs is never held, so a second change of identity
/// waits for a run. Every complete line that was written is counted once, whatever the order.
fn model_run(seed: u64, steps: usize) {
    let t = Tail::new();
    t.try_run(0).unwrap();
    let mut rng = Rng(seed | 1);
    let mut written = 0u64;
    let mut secs = 1u64;
    let mut exists = true;
    // a file was created since the last run: it must be seen before it is replaced
    let mut unseen = false;
    let mut next_name = 1u32;
    let lines = |rng: &mut Rng| -> (String, u64) {
        let k = 1 + rng.below(4);
        ((0..k).map(|i| format!("ERROR n{i}\n")).collect(), k)
    };
    let run = |secs: &mut u64, unseen: &mut bool| {
        *secs += 1;
        // Windows may answer the class `file` for a run after a delete that waits for the handle; the
        // lines of the old file are already read then
        let _ = t.try_run(*secs);
        *unseen = false;
    };
    for step in 0..steps {
        match rng.below(7) {
            0 if exists => {
                let (text, k) = lines(&mut rng);
                append(&t.path(), &text);
                written += k;
            }
            1 => run(&mut secs, &mut unseen),
            2 if exists => {
                // rotation by rename; the new file is made at once or at a later step
                if unseen {
                    run(&mut secs, &mut unseen);
                }
                let old = t.rel(&format!("app.log.{next_name}"));
                next_name += 1;
                std::fs::rename(t.path(), &old).unwrap();
                exists = false;
            }
            3 if exists => {
                // delete and recreate
                if unseen {
                    run(&mut secs, &mut unseen);
                }
                std::fs::remove_file(t.path()).unwrap();
                let (text, k) = lines(&mut rng);
                std::fs::write(t.path(), &text).unwrap();
                written += k;
                unseen = true;
            }
            4 if exists => {
                // copy and truncate: what is unread is read first (a copytruncate loses it in real life), the
                // file is longer than what is written after the truncation
                append(&t.path(), &format!("{}\n", "x".repeat(250)));
                run(&mut secs, &mut unseen);
                std::fs::copy(t.path(), t.rel(&format!("app.log.{next_name}"))).unwrap();
                next_name += 1;
                std::fs::File::create(t.path()).unwrap();
                append(&t.path(), "ERROR t\n");
                written += 1;
                run(&mut secs, &mut unseen);
            }
            _ if !exists => {
                // the writer makes the log again
                let (text, k) = lines(&mut rng);
                std::fs::write(t.path(), &text).unwrap();
                written += k;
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
    // settle: the last runs read everything that is there
    let mut last = None;
    for _ in 0..4 {
        secs += 1;
        if let Ok(v) = t.try_run(secs) {
            last = v;
        }
    }
    assert_eq!(
        last.unwrap_or(0.0),
        written as f64,
        "seed {seed}: every line written is counted once"
    );
}

#[test]
fn qa_a_model_of_random_rotations_counts_every_line_once() {
    for seed in 1..=40u64 {
        model_run(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), 150);
    }
}

/// 1000 byte lines that match nothing.
fn filler(megabytes: usize) -> String {
    let line = format!("{}\n", "x".repeat(999));
    line.repeat(megabytes * 1024)
}

#[test]
fn qa_the_budget_of_a_run_is_shared_by_the_old_file_and_the_new_one() {
    // 5 MiB of the old file, then 5 MiB of the new: one run may read 8 MiB, so the ERROR at the end of the
    // new file is for the next run
    let t = Tail::new();
    t.try_run(0).unwrap();
    append(&t.path(), &(filler(5) + "ERROR end of old\n"));
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), filler(5) + "ERROR end of new\n").unwrap();
    assert_eq!(
        t.run(1),
        Some(1.0),
        "the old file, and only part of the new"
    );
    assert_eq!(t.run(2), Some(2.0));
}

// S4c-2: the QA's repro of finding F-1, an ordinary test now (it was `#[ignore]`d while the end of the old
// file over the budget of a run was dropped at a rotation)
#[test]
fn qa_f1_the_end_of_an_old_file_over_the_budget_is_not_lost_at_a_rotation() {
    let t = Tail::new();
    t.try_run(0).unwrap();
    append(&t.path(), &(filler(9) + "ERROR end of old\n"));
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), "ERROR new\n").unwrap();
    for secs in 1..=4 {
        t.try_run(secs).unwrap();
    }
    assert_eq!(
        t.run(5),
        Some(2.0),
        "the end of the old file and the new one"
    );
}

#[cfg(target_os = "linux")]
fn open_files_under(dir: &Path) -> usize {
    let prefix = dir.to_string_lossy().into_owned();
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter(|target| target.to_string_lossy().starts_with(&prefix))
        .count()
}

#[cfg(windows)]
fn process_handles() -> u32 {
    extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn GetProcessHandleCount(process: *mut std::ffi::c_void, count: *mut u32) -> i32;
    }
    let mut n = 0u32;
    // SAFETY: the pseudo handle of the process and a u32 that lives across the call
    let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) };
    assert_ne!(ok, 0);
    n
}

#[test]
fn qa_rotations_do_not_leak_handles() {
    let t = Tail::new();
    t.try_run(0).unwrap();
    #[cfg(windows)]
    let before = process_handles();
    for i in 1..=400u64 {
        append(&t.path(), "ERROR a\n");
        t.run(i * 2);
        std::fs::rename(t.path(), t.rel("rotated.log")).unwrap();
        std::fs::write(t.path(), "ERROR b\n").unwrap();
        t.run(i * 2 + 1);
        std::fs::remove_file(t.rel("rotated.log")).unwrap();
    }
    assert_eq!(t.run(1000), Some(800.0));
    // the tail holds the live file and nothing else; on Linux the open files of this directory are counted
    // (other tests of the process do not touch it)
    #[cfg(target_os = "linux")]
    assert!(
        open_files_under(t.dir.path()) <= 1,
        "{} files of the directory are open",
        open_files_under(t.dir.path())
    );
    // on Windows the handles of the whole process, which the tests that run beside this one move a
    // little: a leak of one per rotation would be 800
    #[cfg(windows)]
    assert!(
        process_handles() < before + 150,
        "{} -> {}",
        before,
        process_handles()
    );
}

#[test]
fn qa_a_directory_in_the_place_of_the_log_is_a_failed_run_and_the_tail_recovers() {
    let t = Tail::new();
    t.try_run(0).unwrap();
    append(&t.path(), "ERROR before\n");
    assert_eq!(t.run(1), Some(1.0));
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::create_dir(t.path()).unwrap();
    for secs in 2..5 {
        // never a panic; the class `file` (the path is not a regular file) or the held file read on
        let r = t.try_run(secs);
        assert!(r == Err("file") || r == Ok(Some(1.0)), "{r:?}");
    }
    std::fs::remove_dir(t.path()).unwrap();
    std::fs::write(t.path(), "ERROR after\nERROR after 2\n").unwrap();
    assert_eq!(t.run(6), Some(3.0));
}

#[test]
fn qa_a_file_renamed_over_the_log_replaces_it_and_the_unread_end_of_the_old_one_is_read() {
    // the atomic replace: a new file is written beside the log and renamed over it, the old one is gone
    // while the tail holds it
    let t = Tail::new();
    t.try_run(0).unwrap();
    append(&t.path(), "ERROR old 1\n");
    assert_eq!(t.run(1), Some(1.0));
    append(&t.path(), "ERROR old 2 unread\n");
    let fresh = t.rel("fresh.log");
    std::fs::write(&fresh, "ERROR new 1\nERROR new 2\nERROR new 3\n").unwrap();
    std::fs::rename(&fresh, t.path()).unwrap();
    assert_eq!(t.run(2), Some(5.0));
    append(&t.path(), "ERROR new 4\n");
    assert_eq!(t.run(3), Some(6.0));
}

#[test]
fn qa_crlf_lines_are_counted_once_and_a_cr_lf_split_between_runs_is_one_line() {
    let t = Tail::new();
    t.try_run(0).unwrap();
    append(&t.path(), "ERROR a\r\nERROR b\r\nERROR c\r");
    assert_eq!(t.run(1), Some(2.0));
    append(&t.path(), "\nERROR d\r\n");
    assert_eq!(t.run(2), Some(4.0));
}

#[test]
fn qa_a_log_that_is_rewritten_by_a_rotator_many_times_in_a_row_never_panics_and_counts() {
    // rename, recreate and a run, a hundred times, with a partial line at every rotation
    let t = Tail::new();
    t.try_run(0).unwrap();
    for i in 1..=100u64 {
        append(&t.path(), "ERROR whole\nERR");
        std::fs::rename(t.path(), t.rel("old.log")).unwrap();
        std::fs::write(t.path(), "OR is the start of the next\n").unwrap();
        t.run(i);
        std::fs::remove_file(t.rel("old.log")).unwrap();
    }
    // 100 whole lines; the "ERR" + "OR ..." halves never meet
    assert_eq!(t.run(200), Some(100.0));
}

// ── the log tail, Windows ───────────────────────────────────────────────────────────────────────

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn qa_the_structures_of_the_calls_have_the_sizes_the_system_defines() {
        // FILE_STANDARD_INFO is 24 bytes and BY_HANDLE_FILE_INFORMATION 52 in the Windows headers
        assert_eq!(
            std::mem::size_of::<winapi::um::fileapi::FILE_STANDARD_INFO>(),
            24
        );
        assert_eq!(
            std::mem::size_of::<winapi::um::fileapi::BY_HANDLE_FILE_INFORMATION>(),
            52
        );
    }

    #[test]
    fn qa_the_path_in_another_case_is_the_same_file() {
        let t = Tail::with_path(|p| p.to_string_lossy().to_uppercase());
        t.try_run(0).unwrap();
        append(&t.path(), "ERROR a\n");
        assert_eq!(t.run(1), Some(1.0));
        std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
        std::fs::write(t.path(), "ERROR b\n").unwrap();
        assert_eq!(t.run(2), Some(2.0));
        append(&t.path(), "ERROR c\n");
        assert_eq!(t.run(3), Some(3.0), "a path in capitals is not a rotation");
    }

    #[test]
    fn qa_a_verbatim_path_is_tailed_and_rotated() {
        let t = Tail::with_path(|p| format!(r"\\?\{}", p.display()));
        t.try_run(0).unwrap();
        append(&t.path(), "ERROR a\n");
        assert_eq!(t.run(1), Some(1.0));
        std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
        std::fs::write(t.path(), "ERROR b\nERROR c\n").unwrap();
        assert_eq!(t.run(2), Some(3.0));
    }

    #[test]
    fn qa_a_new_file_that_the_writer_holds_exclusively_is_no_evidence_and_is_read_when_it_is_released(
    ) {
        let t = Tail::new();
        t.try_run(0).unwrap();
        append(&t.path(), "ERROR old\n");
        std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
        // the writer creates the log and holds it with no sharing at all
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(t.path())
            .unwrap();
        writer.write_all(b"ERROR new 1\nERROR new 2\n").unwrap();
        writer.flush().unwrap();
        // the path cannot be looked at: the old file is read on through the handle
        assert_eq!(t.try_run(1), Ok(Some(1.0)));
        drop(writer);
        assert_eq!(t.try_run(2), Ok(Some(3.0)), "the new file from its start");
    }

    #[test]
    #[ignore = "probe, no assertion: what the system says of a file deleted under a handle (POSIX delete, then the classic one)"]
    fn qa_probe_what_delete_pending_says_after_each_kind_of_delete() {
        use super::super::sources::file_identity::{open_regular, Identify, Native};
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("probe.log");
        std::fs::write(&p, "x\n").unwrap();
        let path = p.to_string_lossy().into_owned();
        let (file, _) = open_regular(&path).unwrap();
        std::fs::remove_file(&p).unwrap();
        eprintln!(
            "after std::fs::remove_file: delete_pending = {}, the path now = {:?}",
            Native.delete_pending(&file),
            Native
                .of_path(&path)
                .map(|i| i.id)
                .map_err(|e| e.raw_os_error())
        );
    }

    #[test]
    #[ignore = "probe, no assertion: what the classic MoveFileEx (replace existing) does to a log the tail holds"]
    fn qa_probe_a_classic_replace_over_the_held_log() {
        use std::os::windows::ffi::OsStrExt;
        extern "system" {
            fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
        }
        let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain([0]).collect() };
        let t = Tail::new();
        t.try_run(0).unwrap();
        append(&t.path(), "ERROR old\n");
        assert_eq!(t.run(1), Some(1.0));
        let fresh = t.rel("fresh.log");
        std::fs::write(&fresh, "ERROR new\n").unwrap();
        let (from, to) = (wide(&fresh), wide(&t.path()));
        // SAFETY: two NUL terminated UTF-16 strings that live across the call
        let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 1) };
        eprintln!(
            "MoveFileExW(REPLACE_EXISTING) over the held log: ok = {ok}, os error = {:?}",
            std::io::Error::last_os_error().raw_os_error()
        );
        eprintln!("the next run: {:?}", t.try_run(2));
    }

    #[test]
    fn qa_the_head_of_a_short_or_empty_file_and_the_position_after_it() {
        use super::super::sources::file_identity::win::head_of;
        use std::io::{Read, Seek, SeekFrom};
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s.log");
        std::fs::write(&p, "").unwrap();
        let f = std::fs::File::open(&p).unwrap();
        assert!(head_of(&f).is_empty());
        std::fs::write(&p, "abc").unwrap();
        let mut f = std::fs::File::open(&p).unwrap();
        f.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(head_of(&f), b"abc");
        assert_eq!(f.stream_position().unwrap(), 3, "put back at the end");
        let mut rest = Vec::new();
        f.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    }
}

// ── the statsd receive loop ─────────────────────────────────────────────────────────────────────

fn msgsize() -> io::Error {
    io::Error::from_raw_os_error(WSAEMSGSIZE)
}

fn connreset() -> io::Error {
    io::Error::from_raw_os_error(WSAECONNRESET)
}

struct Served {
    views: Vec<View>,
    datagrams: u64,
    dropped: u64,
}

fn serve_script(script: Vec<io::Result<Vec<u8>>>) -> Served {
    let stop = AtomicBool::new(false);
    let shared = Mutex::new(Aggregator::new(100));
    let datagrams = AtomicU64::new(0);
    let wanted = vec![
        parse_expr("app.queue").unwrap(),
        parse_expr("app.hits").unwrap(),
    ];
    let mut script: VecDeque<_> = script.into();
    serve(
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
        &wanted,
    );
    let mut agg = shared.lock().unwrap();
    let dropped = agg.dropped_events;
    Served {
        views: agg.drain(),
        datagrams: datagrams.load(Ordering::SeqCst),
        dropped,
    }
}

#[test]
fn qa_resets_with_idle_reads_between_them_are_not_a_run_that_slows_down() {
    // 99 resets, a timeout, 99 resets, ...: the timeout says the socket is quiet, so the count of a run
    // of resets starts again; the limit is 100 in a row
    let mut script = Vec::new();
    for _ in 0..5 {
        for _ in 0..(MAX_RESETS_IN_A_ROW as usize - 1) {
            script.push(Err(connreset()));
        }
        script.push(Err(io::ErrorKind::WouldBlock.into()));
    }
    script.push(Ok(b"app.queue:1|g".to_vec()));
    let started = Instant::now();
    let s = serve_script(script);
    assert_eq!(s.datagrams, 1);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "no sleep expected: {:?}",
        started.elapsed()
    );
}

#[test]
fn qa_a_stop_in_the_middle_of_a_reset_storm_ends_the_loop_at_once() {
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let shared = std::sync::Arc::new(Mutex::new(Aggregator::new(10)));
    let datagrams = std::sync::Arc::new(AtomicU64::new(0));
    let (s2, sh2, d2) = (stop.clone(), shared.clone(), datagrams.clone());
    let handle = std::thread::spawn(move || {
        serve(|_| Err(connreset()), &s2, &sh2, &d2, &[]);
    });
    std::thread::sleep(Duration::from_millis(300));
    let at = Instant::now();
    stop.store(true, Ordering::Release);
    handle.join().unwrap();
    assert!(
        at.elapsed() < Duration::from_millis(500),
        "the throttle sleeps 50 ms at a time: {:?}",
        at.elapsed()
    );
}

#[test]
fn qa_a_random_script_of_receive_results_is_counted_exactly() {
    // datagrams of every size to the largest UDP payload, oversizes, resets, timeouts and other errors, in
    // a random order, from a fixed seed: nothing panics, every datagram and every oversize is counted
    let mut rng = Rng(0xC0FF_EE12_3456_789B);
    let mut script: Vec<io::Result<Vec<u8>>> = Vec::new();
    let (mut ok, mut over) = (0u64, 0u64);
    for _ in 0..600 {
        match rng.below(8) {
            0..=2 => {
                let size = match rng.below(4) {
                    0 => rng.below(64),
                    1 => 8190 + rng.below(6),
                    2 => rng.below(20_000),
                    _ => 65_000 + rng.below(508),
                } as usize;
                let mut body: Vec<u8> = (0..size).map(|_| rng.below(256) as u8).collect();
                if size > 20 && rng.below(2) == 0 {
                    body[..14].copy_from_slice(b"app.queue:1|g\n");
                }
                script.push(Ok(body));
                ok += 1;
            }
            3 => {
                script.push(Err(msgsize()));
                over += 1;
            }
            4 => script.push(Err(connreset())),
            5 => script.push(Err(io::ErrorKind::WouldBlock.into())),
            6 => script.push(Err(io::ErrorKind::TimedOut.into())),
            _ => script.push(Err(io::ErrorKind::WouldBlock.into())),
        }
    }
    // a few errors of another kind (each waits 50 ms)
    for at in [10usize, 200, 400] {
        script.insert(at, Err(io::Error::from_raw_os_error(WSAEMSGSIZE + 1)));
    }
    let s = serve_script(script);
    assert_eq!(s.datagrams, ok);
    // every oversize is one drop; since S4c-2 the lines that a cut leaves out of a datagram over 8 KiB are
    // counted as well (their number is held by `s4c2_tests`), so the drops are at least the oversizes
    assert!(
        s.dropped >= over,
        "{} drops for {over} oversizes",
        s.dropped
    );
}

#[test]
fn qa_a_datagram_of_exactly_the_policy_size_and_one_byte_over_it() {
    let mut exact = b"app.hits:3|c\n".to_vec();
    exact.resize(MAX_DATAGRAM - "\napp.hits:4|c".len(), b'#');
    exact.extend_from_slice(b"\napp.hits:4|c"); // ends at byte 8192
    assert_eq!(exact.len(), MAX_DATAGRAM);
    let s = serve_script(vec![Ok(exact.clone())]);
    let hits = s.views.iter().find(|v| v.name == "app.hits").unwrap();
    assert_eq!(
        hits.counter_total, 7.0,
        "the line that ends at the limit is read"
    );
    // S4c-2 (F-2): `app.hits:4|c0` with the `0` over the limit is a line that the cut leaves incomplete: it
    // is not read as far as it goes (it used to be counted as 4), it is dropped and counted
    exact.push(b'0');
    let s = serve_script(vec![Ok(exact)]);
    let hits = s.views.iter().find(|v| v.name == "app.hits").unwrap();
    assert_eq!(
        hits.counter_total, 3.0,
        "only the line that ends inside the limit"
    );
    assert_eq!(s.dropped, 1, "the cut line is counted");
}

// S4c-2: the QA's repro of finding F-2, an ordinary test now (a line the size limit cuts is dropped and counted)
#[test]
fn qa_f2_a_line_cut_by_the_size_limit_is_not_counted_with_a_wrong_sample_rate() {
    // `app.hits:1|c|@0.25` cut after `@0.2` is a counter of 1 at rate 0.2: 5, where the sender meant 4;
    // a cut line should be dropped, not guessed
    // place the cut exactly after `app.hits:1|c|@0.2`
    let mut datagram = vec![b'x'; MAX_DATAGRAM - 18];
    datagram.push(b'\n');
    datagram.extend_from_slice(b"app.hits:1|c|@0.25\n");
    assert!(datagram.len() > MAX_DATAGRAM);
    let s = serve_script(vec![Ok(datagram)]);
    let counted = s
        .views
        .iter()
        .find(|v| v.name == "app.hits")
        .map(|v| v.counter_total);
    assert_eq!(counted, None, "a line that was cut must not be counted");
}
