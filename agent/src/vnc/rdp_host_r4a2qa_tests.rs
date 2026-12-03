//! VEZHA-26 R4a-2 QA: the restore, its retry and the bounded call attacked beyond the slice's own
//! tests (F1, F2, F3, F5, F8).
//!
//! Like the slice's tests nothing here reaches the registry, the service manager, the firewall or
//! the agent's real data directory: a `Host` double stands for the registry and the marker file,
//! the file store works in a temporary directory, and the only programs started are the
//! `sh`/`sleep`/`head`/`cat` of the Unix tests of `run_within` (benign, never `reg` or `sc`).
//! Tests that REPRODUCE a defect of the slice are `#[ignore]`d and fail on purpose with
//! `--ignored`; their findings are in `## VEZHA-26 R4a-2 QA and TL review` of TESTING.md.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// ----- the double -----------------------------------------------------------------------------

/// A registry value, a marker and a call log; the writes of the setting fail by a rule.
struct Host {
    deny: Mutex<Option<u32>>,
    stored: Mutex<Option<Stored>>,
    sets: Mutex<Vec<u32>>,
    /// every n-th write of the setting fails (0 = never)
    fail_every: AtomicUsize,
    calls: AtomicUsize,
    /// the write of the setting panics when set
    panic_on_set: std::sync::atomic::AtomicBool,
}

impl Host {
    fn new(deny: Option<u32>, fail_every: usize) -> Arc<Host> {
        Arc::new(Host {
            deny: Mutex::new(deny),
            stored: Mutex::new(None),
            sets: Mutex::new(Vec::new()),
            fail_every: AtomicUsize::new(fail_every),
            calls: AtomicUsize::new(0),
            panic_on_set: std::sync::atomic::AtomicBool::new(false),
        })
    }
    fn deny(&self) -> Option<u32> {
        *self.deny.lock().unwrap()
    }
    fn sets(&self) -> Vec<u32> {
        self.sets.lock().unwrap().clone()
    }
}

impl HostOps for Host {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, "fDenyTSConnections") => self.deny(),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        if self.panic_on_set.load(Ordering::SeqCst) {
            panic!("the registry write blew up");
        }
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let every = self.fail_every.load(Ordering::SeqCst);
        if every != 0 && n.is_multiple_of(every) {
            return Err("access denied".to_owned());
        }
        self.sets.lock().unwrap().push(value);
        *self.deny.lock().unwrap() = Some(value);
        Ok(())
    }
    fn start_term_service(&self) {}
    fn wait_listening(&self, _port: u16) -> bool {
        true
    }
    fn rdp_auto_enable(&self) -> bool {
        true
    }
}

impl MarkerStore for Host {
    fn save(&self, marker: Marker) -> Result<(), String> {
        *self.stored.lock().unwrap() = Some(Stored::Marker(marker));
        Ok(())
    }
    fn load(&self) -> Result<Option<Stored>, String> {
        Ok(*self.stored.lock().unwrap())
    }
    fn clear(&self) -> Result<(), String> {
        *self.stored.lock().unwrap() = None;
        Ok(())
    }
    fn set_aside(&self) -> Result<(), String> {
        *self.stored.lock().unwrap() = None;
        Ok(())
    }
}

fn counts(state: &HostState) -> (usize, bool, bool) {
    let st = state.counts.lock().unwrap_or_else(|p| p.into_inner());
    (st.active, st.flipped, st.retrying)
}

/// A real retry thread (no pauses) that counts the retries it was given and those that finished,
/// and the attempts they made.
struct CountingRetry {
    inner: ThreadRetry,
    started: Arc<AtomicUsize>,
    finished: Arc<AtomicUsize>,
    attempts: Arc<AtomicUsize>,
}

impl RestoreRetry for CountingRetry {
    fn start(&self, mut attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
        self.started.fetch_add(1, Ordering::SeqCst);
        let (finished, attempts) = (self.finished.clone(), self.attempts.clone());
        self.inner.start(Box::new(move || {
            attempts.fetch_add(1, Ordering::SeqCst);
            let done = attempt();
            if done {
                finished.fetch_add(1, Ordering::SeqCst);
            }
            done
        }))
    }
}

/// Run `f` on a thread and fail the test if it has not finished in `secs` (a deadlock would
/// otherwise hang the suite).
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs))
        .expect("deadlock or hang: the call did not finish in time")
}

// ===== F2/F3: the lock order and the retry under a storm =========================================

#[test]
fn a_storm_of_guards_over_a_host_whose_writes_fail_a_third_of_the_time_ends_restored_with_one_retry_at_a_time(
) {
    // 6 threads x 120 acquire/hold/drop on ONE state with the REAL retry thread (pauses of zero)
    // and a host whose every third write fails (the enable and the restore alike: an enable that
    // fails is refused, the restore that fails is retried). No deadlock (the whole run is bounded),
    // and at rest: no live guard, no flip, no retry, the setting back at 1, the marker gone, every
    // retry that was started has finished and no attempt is made after the end.
    let host = Host::new(Some(1), 3);
    let (started, finished, attempts) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let retry = Arc::new(CountingRetry {
        inner: ThreadRetry::without_pauses(),
        started: started.clone(),
        finished: finished.clone(),
        attempts: attempts.clone(),
    });
    let state = Arc::new(HostState::with_store(host.clone()).with_retry(retry));
    {
        let (host, state) = (host.clone(), state.clone());
        within(120, move || {
            let workers: Vec<_> = (0..6)
                .map(|w| {
                    let (host, state) = (host.clone(), state.clone());
                    std::thread::spawn(move || {
                        for i in 0..120 {
                            if let Ok(g) = HostGuard::acquire_with(host.clone(), state.clone()) {
                                if (w + i) % 5 == 0 {
                                    std::thread::yield_now();
                                }
                                drop(g);
                            }
                        }
                    })
                })
                .collect();
            for w in workers {
                w.join().expect("a worker panicked");
            }
        });
    }
    // the retry thread settles by itself
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let (active, flipped, retrying) = counts(&state);
        if active == 0 && !flipped && !retrying && host.deny() == Some(1) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "never settled: {:?} setting {:?}",
            counts(&state),
            host.deny()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*host.stored.lock().unwrap(), None, "the marker is gone");
    let (s, f) = (
        started.load(Ordering::SeqCst),
        finished.load(Ordering::SeqCst),
    );
    assert_eq!(
        s, f,
        "a retry thread that never finished ({s} started, {f} done)"
    );
    let after = attempts.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        after,
        "an attempt after the end"
    );
}

/// A retry that runs nothing by itself; `fire` runs the oldest attempt once, like the pauses would.
#[derive(Default)]
struct HandRetry {
    jobs: Mutex<Vec<Box<dyn FnMut() -> bool + Send>>>,
    starts: AtomicUsize,
}

impl RestoreRetry for HandRetry {
    fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.jobs.lock().unwrap().push(attempt);
        true
    }
}

impl HandRetry {
    fn fire(&self) -> bool {
        let mut job = self.jobs.lock().unwrap().remove(0);
        let done = job();
        if !done {
            self.jobs.lock().unwrap().insert(0, job);
        }
        done
    }
}

#[test]
fn a_retry_that_finds_the_setting_already_back_frees_the_flag_for_the_next_failure() {
    // QA (mutant Q2 survived the slice's suite): the retry of failure 1 is still waiting when the
    // NEXT session ends and restores the setting by itself. The retry then wakes, finds nothing to
    // do and ends: it must also clear `retrying`, or the failure after that never gets a retry and
    // Remote Desktop stays open for as long as the process lives.
    let host = Host::new(Some(1), 0);
    let retry = Arc::new(HandRetry::default());
    let state = Arc::new(HostState::with_store(host.clone()).with_retry(retry.clone()));
    // failure 1: the restore of session A fails, a retry is started
    let a = HostGuard::acquire_with(host.clone(), state.clone()).expect("A");
    host.fail_every.store(1, Ordering::SeqCst);
    drop(a);
    host.fail_every.store(0, Ordering::SeqCst);
    assert_eq!(retry.starts.load(Ordering::SeqCst), 1);
    assert_eq!(counts(&state), (0, true, true));
    // session B comes and goes: its end restores the setting by itself
    let b = HostGuard::acquire_with(host.clone(), state.clone()).expect("B");
    drop(b);
    assert_eq!(host.deny(), Some(1));
    assert_eq!(
        counts(&state),
        (0, false, true),
        "the retry has not woken yet"
    );
    // the retry wakes: nothing to do, it is over and the flag is free
    assert!(retry.fire(), "the retry ends when the setting is back");
    assert_eq!(counts(&state), (0, false, false), "a stuck `retrying` flag");
    // failure 2 gets a retry of its own
    let c = HostGuard::acquire_with(host.clone(), state.clone()).expect("C");
    host.fail_every.store(1, Ordering::SeqCst);
    drop(c);
    assert_eq!(
        retry.starts.load(Ordering::SeqCst),
        2,
        "the second failure started no retry: Remote Desktop stays open"
    );
}

#[test]
fn a_retry_that_waits_through_a_live_session_is_still_there_for_a_failure_at_its_end() {
    // failure 1 starts the retry; session B starts (the retry wakes under it and leaves it alone);
    // B's end FAILS too: no second retry is started and the first one is the one that restores
    let host = Host::new(Some(1), 0);
    let retry = Arc::new(HandRetry::default());
    let state = Arc::new(HostState::with_store(host.clone()).with_retry(retry.clone()));
    let a = HostGuard::acquire_with(host.clone(), state.clone()).expect("A");
    host.fail_every.store(1, Ordering::SeqCst);
    drop(a);
    host.fail_every.store(0, Ordering::SeqCst);
    let b = HostGuard::acquire_with(host.clone(), state.clone()).expect("B");
    assert!(!retry.fire(), "a live session: the retry goes on waiting");
    host.fail_every.store(1, Ordering::SeqCst);
    drop(b);
    assert_eq!(retry.starts.load(Ordering::SeqCst), 1, "never two retries");
    assert_eq!(counts(&state), (0, true, true));
    // the host recovers: the one retry puts the setting back
    host.fail_every.store(0, Ordering::SeqCst);
    assert!(retry.fire());
    assert_eq!(host.deny(), Some(1));
    assert_eq!(counts(&state), (0, false, false));
    assert_eq!(*host.stored.lock().unwrap(), None, "the marker is gone");
}

#[test]
fn characterisation_a_panic_in_the_registry_write_poisons_the_state_and_fails_closed_without_a_retry(
) {
    // A write that PANICS under the state lock (only a bug in a HostOps can do it): the lock is
    // poisoned, the last guard's drop restores nothing and starts no retry, every later acquire is
    // refused ("state poisoned") and the marker stays for the next start. Fail closed for the
    // login, but the setting stays enabled until the process restarts: documented limit (QA note),
    // not reachable with the real `reg`.
    let host = Host::new(Some(1), 0);
    let state = Arc::new(
        HostState::with_store(host.clone()).with_retry(Arc::new(ThreadRetry::without_pauses())),
    );
    let guard = HostGuard::acquire_with(host.clone(), state.clone()).expect("guard");
    assert_eq!(host.deny(), Some(0));
    host.panic_on_set.store(true, Ordering::SeqCst);
    let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(guard)));
    assert!(dropped.is_err(), "the panic of the write reaches the drop");
    host.panic_on_set.store(false, Ordering::SeqCst);
    let err = HostGuard::acquire_with(host.clone(), state.clone()).err();
    assert_eq!(err.as_deref(), Some("state poisoned"));
    assert_eq!(
        host.deny(),
        Some(0),
        "enabled: nothing restores it any more"
    );
    assert!(host.stored.lock().unwrap().is_some(), "the marker stays");
}

#[test]
fn a_retry_that_runs_its_attempt_inline_inside_start_would_deadlock_and_the_thread_one_does_not() {
    // The contract of `RestoreRetry::start` (it is called UNDER the state lock and must not run
    // the attempt inline): the real thread hands the attempt to a thread of its own, so a restore
    // that fails inside a guard's drop returns at once.
    let host = Host::new(Some(1), 0);
    let state = Arc::new(
        HostState::with_store(host.clone()).with_retry(Arc::new(ThreadRetry {
            // a pause long enough that only a thread that really is separate lets the drop return
            sleep: |_| std::thread::sleep(Duration::from_millis(300)),
        })),
    );
    let guard = HostGuard::acquire_with(host.clone(), state.clone()).expect("guard");
    // make the restore fail once: swap the guard's ops for a failing one
    let failing = Host::new(Some(0), 1);
    let mut guard = guard;
    guard.ops = failing.clone();
    // it fails once, then works: the retry thread heals it and ends
    let healer = failing.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        healer.fail_every.store(0, Ordering::SeqCst);
    });
    let t = std::time::Instant::now();
    within(10, move || drop(guard));
    assert!(
        t.elapsed() < Duration::from_millis(250),
        "the drop waited for the retry ({:?})",
        t.elapsed()
    );
}

// ===== F1: no marker text enables the host =========================================================

#[test]
fn fuzz_no_text_a_marker_can_hold_makes_the_restore_write_anything_but_one() {
    // 40 000 texts built around the marker the agent writes, with a 0 put in every place a parser
    // might read it: whatever is stored, the host is written to at most with `1`, and a host that
    // has the setting at 0, 1 or no value ends up at 0 only if it started at 0 (a restore never
    // enables).
    let valid = r#"{"version":1,"deny_ts_connections":1}"#;
    let pieces = [
        r#""deny_ts_connections":0"#,
        r#""deny_ts_connections":00"#,
        r#""deny_ts_connections":-0"#,
        r#""deny_ts_connections":0.0"#,
        r#""deny_ts_connections":0e0"#,
        r#""deny_ts_connections":"0""#,
        r#""deny_ts_connections":[0]"#,
        r#""deny_ts_connections":{"deny_ts_connections":0}"#,
        r#""DENY_TS_CONNECTIONS":0"#,
        r#""deny_ts_connections":18446744073709551616"#,
        "\u{feff}",
        "\u{0}",
    ];
    let mut seed = 0x2545_F491_4F6C_DD1D_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..40_000 {
        let mut text = String::from(valid);
        for _ in 0..(next() % 4) {
            let at = (next() as usize) % (text.len() + 1);
            if !text.is_char_boundary(at) {
                continue;
            }
            let piece = pieces[(next() as usize) % pieces.len()];
            match next() % 3 {
                0 => text.insert_str(at, piece),
                1 => text = format!("{{{piece},{}", text.chars().skip(1).collect::<String>()),
                _ => text = format!("{text}{piece}"),
            }
        }
        let start = [Some(0), Some(1), None][round % 3];
        let host = Host::new(start, 0);
        *host.stored.lock().unwrap() = Some(Stored::Marker(Marker::parse(&text)));
        let outcome = restore_pending(&*host, &*host);
        assert!(
            host.sets().iter().all(|v| *v == 1),
            "text {text:?} made the restore write {:?}",
            host.sets()
        );
        assert!(
            !matches!(outcome, RestoreOutcome::Failed),
            "{text:?}: {outcome:?}"
        );
        assert_eq!(*host.stored.lock().unwrap(), None, "{text:?}: not consumed");
        if start != Some(0) {
            assert_ne!(
                host.deny(),
                Some(0),
                "{text:?}: a host that was not enabled was enabled"
            );
        }
    }
}

// ===== F5: the corrupt marker and the name it is set aside under ====================================

fn file_store(dir: &tempfile::TempDir) -> (FileMarkerStore, PathBuf) {
    let path = dir.path().join("data").join(MARKER_FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    (FileMarkerStore::new(path.clone()), path)
}

/// A host that must not be asked anything.
struct Untouchable;
impl HostOps for Untouchable {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        panic!("the host was read: {key} {name}")
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        panic!("the host was written: {value}")
    }
    fn start_term_service(&self) {
        panic!("the service was started")
    }
    fn wait_listening(&self, _port: u16) -> bool {
        panic!("the port was probed")
    }
    fn rdp_auto_enable(&self) -> bool {
        panic!("the policy was read")
    }
}

const BAD_BYTES: &[u8] = &[0xff, 0xfe, 0x00, b'{', 0x80, 0x81];

#[test]
fn a_directory_at_the_aside_name_leaves_the_marker_in_place_and_the_host_untouched_every_start() {
    // QA F5: the rename of a corrupt marker onto a DIRECTORY named `rdp-restore.json.corrupt`
    // fails (EISDIR / access denied): the outcome is `Failed`, the bytes stay where they were and
    // the host is not touched, at every start (nothing consumes it). A writer of the data
    // directory can already write the marker itself; this documents that the set-aside is not a
    // guarantee of a clean next start.
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    std::fs::write(&path, BAD_BYTES).unwrap();
    let aside = dir
        .path()
        .join("data")
        .join(format!("{MARKER_FILE}.corrupt"));
    std::fs::create_dir(&aside).unwrap();
    std::fs::write(aside.join("inner"), b"x").unwrap();
    for start in 0..3 {
        assert_eq!(
            restore_pending(&Untouchable, &store),
            RestoreOutcome::Failed,
            "start {start}"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            BAD_BYTES,
            "start {start}: kept"
        );
        assert!(aside.join("inner").exists(), "the directory is untouched");
    }
}

#[test]
fn a_read_only_file_at_the_aside_name_never_loses_the_marker_bytes() {
    // Unix replaces it (rename), Windows refuses to replace a read-only file: either the marker is
    // set aside (its bytes under the aside name) or it stays (`Failed`), and the host is never
    // touched. The bytes are never lost.
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    std::fs::write(&path, BAD_BYTES).unwrap();
    let aside = dir
        .path()
        .join("data")
        .join(format!("{MARKER_FILE}.corrupt"));
    std::fs::write(&aside, b"older").unwrap();
    let mut perms = std::fs::metadata(&aside).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&aside, perms).unwrap();
    let outcome = restore_pending(&Untouchable, &store);
    match outcome {
        RestoreOutcome::SetAside => {
            assert!(!path.exists());
            assert_eq!(std::fs::read(&aside).unwrap(), BAD_BYTES);
        }
        RestoreOutcome::Failed => {
            assert_eq!(std::fs::read(&path).unwrap(), BAD_BYTES);
        }
        other => panic!("unexpected {other:?}"),
    }
    // leave the folder removable
    if let Ok(meta) = std::fs::metadata(&aside) {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&aside, perms);
    }
}

#[test]
fn a_marker_that_names_zero_is_set_neither_aside_nor_written_through_the_file_store() {
    // the F1 and F5 paths together over the real file store: a UTF-8 marker naming 0 is consumed
    // (deleted, not set aside), the host is not touched
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    std::fs::write(&path, br#"{"version":1,"deny_ts_connections":0}"#).unwrap();
    assert_eq!(
        restore_pending(&Untouchable, &store),
        RestoreOutcome::Ignored
    );
    assert!(!path.exists());
    assert!(!dir
        .path()
        .join("data")
        .join(format!("{MARKER_FILE}.corrupt"))
        .exists());
}

// ===== F8: the bounded call ==========================================================================

#[cfg(unix)]
mod bounded {
    use super::*;
    use std::process::Command;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(script);
        cmd
    }
    const POLL: Duration = Duration::from_millis(5);

    #[test]
    fn a_killed_child_that_left_a_grandchild_on_the_pipe_does_not_hold_the_call() {
        // the child is killed at the limit; a grandchild keeps the pipe open for 5 s: the call
        // returns at once (the reader is left behind, not joined)
        let t = std::time::Instant::now();
        let r = run_within(
            sh("sleep 5 & exec sleep 30"),
            Duration::from_millis(300),
            POLL,
        );
        assert!(r.is_err());
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "the call waited for the grandchild ({:?})",
            t.elapsed()
        );
    }

    #[test]
    #[ignore = "QA F8b: a child that EXITS and leaves a grandchild on the pipe holds the call past its limit"]
    fn qa_f8b_repro_a_grandchild_holding_the_pipe_after_the_child_exits_outlives_the_limit() {
        // `try_wait` sees the exit and `reader.join()` then waits for the pipe's EOF, which the
        // grandchild holds: the 10 s bound of `COMMAND_TIMEOUT` is not a bound for such a call
        // (reg.exe and sc.exe start no children: not reachable with the real programs).
        let t = std::time::Instant::now();
        let r = run_within(sh("sleep 6 & exit 0"), Duration::from_millis(300), POLL);
        let took = t.elapsed();
        assert!(
            took < Duration::from_secs(3),
            "the call took {took:?} for a limit of 300 ms (result ok={})",
            r.is_ok()
        );
    }

    #[test]
    #[ignore = "QA F8c: the output of the child is buffered without a bound"]
    fn qa_f8c_repro_the_output_of_a_chatty_child_is_held_in_memory_without_a_bound() {
        // 256 MiB in a fraction of a second ends in one Vec: a child that writes for the whole
        // limit (10 s of `yes`) would hold gigabytes. reg.exe and sc.exe write a few hundred bytes.
        let (status, out) = run_within(
            sh("head -c 268435456 /dev/zero"),
            Duration::from_secs(30),
            POLL,
        )
        .expect("ran");
        assert!(status.success());
        assert!(
            out.len() <= 1 << 20,
            "{} bytes were collected for a call whose output is parsed for a number",
            out.len()
        );
    }

    #[test]
    fn a_child_that_reads_its_stdin_meets_end_of_file_not_a_hang() {
        // `Stdio::null()` for stdin. A plain test cannot tell it from an inherited stdin that
        // happens to be closed, so the test runs its own copy as a child of ITSELF whose stdin is
        // a pipe that STAYS OPEN: an inherited stdin would block `cat` until the limit.
        const INNER: &str = "QA_R4A2_STDIN_INNER";
        if std::env::var_os(INNER).is_some() {
            let t = std::time::Instant::now();
            let r = run_within(sh("cat >/dev/null"), Duration::from_secs(5), POLL);
            let took = t.elapsed();
            assert!(
                r.is_ok(),
                "cat did not see the end of its stdin ({took:?}): {r:?}"
            );
            assert!(took < Duration::from_secs(4), "{took:?}");
            return;
        }
        use std::process::Stdio;
        let exe = std::env::current_exe().expect("exe");
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "vnc::rdp_host::r4a2qa_tests::bounded::a_child_that_reads_its_stdin_meets_end_of_file_not_a_hang",
                "--test-threads=1",
            ])
            .env(INNER, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the inner test");
        let _held_open = child.stdin.take(); // kept alive until the end of this test
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("the inner test hung");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "the inner copy failed: {status:?}");
    }

    #[test]
    fn a_child_that_writes_a_lot_to_stderr_does_not_block_on_it() {
        // stderr is dropped (`Stdio::null()`), not piped and left unread: 300 000 bytes on it
        // would fill a pipe nobody reads and hold the child until the limit
        let t = std::time::Instant::now();
        let (status, out) = run_within(
            sh("head -c 300000 /dev/zero >&2; printf ok"),
            Duration::from_secs(20),
            POLL,
        )
        .expect("ran");
        assert!(status.success());
        assert_eq!(out, b"ok");
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    }

    #[test]
    fn many_calls_leave_no_child_and_no_reader_thread_behind() {
        // 300 quick calls and 20 killed ones: afterwards no `sleep` child of this process is left
        // (each is reaped) and the call count does not grow the thread count of the process
        let before = thread_count();
        for _ in 0..300 {
            let (st, out) = run_within(sh("printf x"), Duration::from_secs(10), POLL).unwrap();
            assert!(st.success() && out == b"x");
        }
        for _ in 0..20 {
            assert!(run_within(sh("exec sleep 30"), Duration::from_millis(50), POLL).is_err());
        }
        std::thread::sleep(Duration::from_millis(300));
        let after = thread_count();
        // other tests run beside this one: a leak of 320 threads would be visible, a handful is not
        assert!(after < before + 100, "threads {before} -> {after}");
        // a child of ANOTHER test that has just exited may be a zombie for a moment: look for ~3 s
        let mut zombies = zombie_children();
        for _ in 0..60 {
            if zombies == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            zombies = zombie_children();
        }
        assert_eq!(zombies, 0, "a child was not reaped");
    }

    fn thread_count() -> usize {
        std::fs::read_dir("/proc/self/task")
            .map(|d| d.count())
            .unwrap_or(0)
    }

    /// Children of this process that are zombies (a `Z` state in /proc).
    fn zombie_children() -> usize {
        let me = std::process::id().to_string();
        let mut n = 0;
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return 0;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) {
                // pid (comm) state ppid ...
                if let Some(rest) = stat.rsplit(')').next() {
                    let mut f = rest.split_whitespace();
                    let (state, ppid) = (f.next(), f.next());
                    if state == Some("Z") && ppid == Some(me.as_str()) {
                        n += 1;
                    }
                }
            }
        }
        n
    }
}

/// The same two attacks on the bounded call on Windows, with BENIGN programs only (`cmd` and a
/// loopback `ping` of about 6 s that ends by itself): nothing here touches the registry, a service,
/// the firewall or any host setting.
#[cfg(windows)]
mod bounded_win {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const POLL: Duration = Duration::from_millis(5);

    fn cmd_line(line: &str) -> Command {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").raw_arg(line);
        cmd
    }

    #[test]
    fn a_killed_child_that_left_a_grandchild_on_the_pipe_does_not_hold_the_call() {
        // `cmd` runs a foreground ping (killed with it) and has started a second one in the
        // background that keeps the inherited pipe open for ~6 s
        let t = std::time::Instant::now();
        let r = run_within(
            cmd_line("start /B ping -n 7 127.0.0.1 & ping -n 7 127.0.0.1"),
            Duration::from_millis(300),
            POLL,
        );
        assert!(r.is_err());
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "the call waited for the grandchild ({:?})",
            t.elapsed()
        );
    }

    #[test]
    #[ignore = "QA F8b: a child that EXITS and leaves a grandchild on the pipe holds the call past its limit"]
    fn qa_f8b_repro_a_grandchild_holding_the_pipe_after_the_child_exits_outlives_the_limit() {
        let t = std::time::Instant::now();
        let r = run_within(
            cmd_line("start /B ping -n 7 127.0.0.1"),
            Duration::from_millis(300),
            POLL,
        );
        let took = t.elapsed();
        assert!(
            took < Duration::from_secs(3),
            "the call took {took:?} for a limit of 300 ms (result ok={})",
            r.is_ok()
        );
    }
}

/// The ports rule of the agent (`check-agent-ports.sh` 3i) and the Windows path both depend on
/// the real system being the only place that starts a program in this module; the call this slice
/// bounded is a pin by text elsewhere. Here: the second half of the same fact, that `reg` and `sc`
/// are not started from anywhere else in the module than `WindowsHost` through `System::run`.
#[test]
fn programs_are_started_only_through_the_system_seam() {
    let Ok(text) = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/rdp_host.rs"),
    ) else {
        return;
    };
    let text = text.replace("\r\n", "\n");
    let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
    let spawns = code.matches("Command::new(").count();
    assert_eq!(
        spawns, 1,
        "a program is started in more than one place of rdp_host.rs"
    );
}
