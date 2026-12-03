//! VEZHA-26 R4a-2: the hardening of the restore (F1, F2, F3, F5, F8).
//!
//! Like the tests of the earlier slices, nothing here reaches the registry, the service manager,
//! the firewall or the agent's real data directory: a `World` stands for the registry and the marker
//! file, a `FileMarkerStore` works in a temporary directory, the retry of a failed restore is driven
//! by hand (`ManualRetry`: no clock, no sleep, no thread) and the one test that runs the real retry
//! thread gives it pauses of zero. The only processes started are the `sh`/`sleep`/`head` of the
//! Unix tests of `run_within` and, on Windows, `cmd /C echo`, `cmd /C exit` and a loopback `ping`
//! (never `reg` or `sc`).

use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Condvar;

// ----- the doubles ----------------------------------------------------------------------------

/// The registry and the marker file of a pretend host, one call log for both.
struct World {
    deny: Mutex<Option<u32>>,
    stored: Mutex<Option<Stored>>,
    log: Mutex<Vec<String>>,
    /// how many of the next `set_deny_ts_connections` calls fail
    set_failures: Mutex<usize>,
    set_aside_fails: bool,
    /// notified on every change, for the test that runs the real retry thread
    changed: (Mutex<()>, Condvar),
}

impl World {
    fn new(deny: Option<u32>) -> Arc<World> {
        Arc::new(World::plain(deny))
    }

    fn plain(deny: Option<u32>) -> World {
        World {
            deny: Mutex::new(deny),
            stored: Mutex::new(None),
            log: Mutex::new(Vec::new()),
            set_failures: Mutex::new(0),
            set_aside_fails: false,
            changed: (Mutex::new(()), Condvar::new()),
        }
    }

    fn with_stored(deny: Option<u32>, stored: Stored) -> World {
        let world = World::plain(deny);
        *world.stored.lock().unwrap() = Some(stored);
        world
    }

    fn deny(&self) -> Option<u32> {
        *self.deny.lock().unwrap()
    }

    fn stored(&self) -> Option<Stored> {
        *self.stored.lock().unwrap()
    }

    fn fail_next_sets(&self, n: usize) {
        *self.set_failures.lock().unwrap() = n;
    }

    /// The calls that change something, in order.
    fn writes(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn note(&self, line: &str) {
        self.log.lock().unwrap().push(line.to_owned());
        let _guard = self.changed.0.lock().unwrap();
        self.changed.1.notify_all();
    }

    /// Wait (on the condition variable, bounded) until `pred` holds.
    fn wait_until(&self, pred: impl Fn(&World) -> bool) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let mut guard = self.changed.0.lock().unwrap();
        while !pred(self) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            guard = self.changed.1.wait_timeout(guard, left).unwrap().0;
        }
        true
    }
}

impl HostOps for World {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, "fDenyTSConnections") => self.deny(),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        let failed = {
            let mut failures = self.set_failures.lock().unwrap();
            let failed = *failures > 0;
            if failed {
                *failures -= 1;
            }
            failed
        };
        if failed {
            self.note(&format!("set {value} (fails)"));
            return Err("access denied".to_owned());
        }
        *self.deny.lock().unwrap() = Some(value);
        self.note(&format!("set {value}"));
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

impl MarkerStore for World {
    fn save(&self, marker: Marker) -> Result<(), String> {
        *self.stored.lock().unwrap() = Some(Stored::Marker(marker));
        self.note("save");
        Ok(())
    }
    fn load(&self) -> Result<Option<Stored>, String> {
        Ok(self.stored())
    }
    fn clear(&self) -> Result<(), String> {
        *self.stored.lock().unwrap() = None;
        self.note("clear");
        Ok(())
    }
    fn set_aside(&self) -> Result<(), String> {
        if self.set_aside_fails {
            self.note("set_aside (fails)");
            return Err("locked".to_owned());
        }
        *self.stored.lock().unwrap() = None;
        self.note("set_aside");
        Ok(())
    }
}

/// A retry that runs nothing by itself: it keeps the attempts it is given and `fire` runs the
/// oldest one once, the way the pauses of the real one would.
#[derive(Default)]
struct ManualRetry {
    jobs: Mutex<Vec<Box<dyn FnMut() -> bool + Send>>>,
    starts: AtomicUsize,
    refuse: AtomicBool,
}

impl RestoreRetry for ManualRetry {
    fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
        if self.refuse.load(Ordering::SeqCst) {
            return false;
        }
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.jobs.lock().unwrap().push(attempt);
        true
    }
}

impl ManualRetry {
    fn starts(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }

    fn pending(&self) -> usize {
        self.jobs.lock().unwrap().len()
    }

    /// Run the oldest attempt once; true when it reported that it is done (and is dropped).
    fn fire(&self) -> bool {
        let mut job = self.jobs.lock().unwrap().remove(0);
        let done = job();
        if !done {
            self.jobs.lock().unwrap().insert(0, job);
        }
        done
    }
}

fn armed(world: &Arc<World>, retry: &Arc<ManualRetry>) -> Arc<HostState> {
    Arc::new(HostState::with_store(world.clone()).with_retry(retry.clone()))
}

fn acquire(world: &Arc<World>, state: &Arc<HostState>) -> HostGuard {
    HostGuard::acquire_with(world.clone(), state.clone()).expect("guard")
}

/// A host that must not be asked anything: the corrupt-marker paths touch nothing.
struct Untouchable;

impl HostOps for Untouchable {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        panic!("the host was read: {key} {name}");
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        panic!("the host was written: {value}");
    }
    fn start_term_service(&self) {
        panic!("the host was asked to start the service");
    }
    fn wait_listening(&self, _port: u16) -> bool {
        panic!("the host was probed");
    }
    fn rdp_auto_enable(&self) -> bool {
        panic!("the host was asked for its configuration");
    }
}

/// A log sink for the tests of what the restore says.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        self.clone()
    }
}

impl Sink {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// Everything logged on this thread from now on, at any level, as text.
fn capture_logs() -> (Sink, tracing::subscriber::DefaultGuard) {
    // see `rdp::wire_tests::capture_logs`: a process-wide subscriber that records nothing, so no
    // callsite is cached as disabled for the scoped subscriber below
    static GLOBAL: std::sync::Once = std::sync::Once::new();
    GLOBAL.call_once(|| {
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
    });
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (sink, tracing::subscriber::set_default(subscriber))
}

const DENIED: Marker = Marker {
    deny_ts_connections: 1,
};

fn names(value: u32) -> Marker {
    Marker {
        deny_ts_connections: value,
    }
}

// ===== F1: the restore only ever writes 1 ======================================================

#[test]
fn the_one_value_the_agent_restores_to_is_refused() {
    assert_eq!(RESTORE_TO, 1, "1 = Remote Desktop refused");
    assert_eq!(Marker::ORIGINALLY_DENIED.deny_ts_connections, RESTORE_TO);
    assert_eq!(Marker::ORIGINALLY_DENIED, DENIED);
    // the text the guard writes names that value, and the zero it must refuse is still readable
    assert_eq!(
        Marker::ORIGINALLY_DENIED.to_json(),
        r#"{"version":1,"deny_ts_connections":1}"#
    );
    assert_eq!(Marker::parse(r#"{"deny_ts_connections":0}"#), names(0));
}

#[test]
fn a_marker_naming_zero_is_consumed_and_the_host_is_not_touched() {
    // F1: whatever the host holds, a marker that names the value the agent never writes changes
    // nothing on it (a host at 0 stays at 0: not even a write of the safe 1) and is removed.
    for deny in [Some(0), Some(1), None] {
        let world = World::with_stored(deny, Stored::Marker(names(0)));
        assert_eq!(
            restore_pending(&world, &world),
            RestoreOutcome::Ignored,
            "host {deny:?}"
        );
        assert_eq!(world.deny(), deny, "host {deny:?}: the setting was written");
        assert_eq!(
            world.writes(),
            ["clear"],
            "host {deny:?}: consumed, nothing else"
        );
        assert_eq!(world.stored(), None);
    }
}

#[test]
fn whatever_number_a_marker_names_the_restore_writes_nothing_but_one() {
    for value in [0, 2, 3, 7, 255, u32::MAX] {
        for deny in [Some(0), Some(1), None] {
            let world = World::with_stored(deny, Stored::Marker(names(value)));
            assert_eq!(
                restore_pending(&world, &world),
                RestoreOutcome::Ignored,
                "marker {value}, host {deny:?}"
            );
            assert_eq!(world.deny(), deny);
            assert_eq!(world.writes(), ["clear"]);
        }
    }
    // the refused marker is the one that restores, and it writes 1
    for (deny, expect) in [
        (Some(0), vec!["set 1", "clear"]),
        (None, vec!["set 1", "clear"]),
        (Some(1), vec!["clear"]),
    ] {
        let world = World::with_stored(deny, Stored::Marker(DENIED));
        restore_pending(&world, &world);
        assert_eq!(world.writes(), expect, "host {deny:?}");
        assert_eq!(world.deny(), Some(1));
    }
}

#[test]
fn a_forged_marker_file_never_enables_the_host_and_is_consumed() {
    // The shapes of the QA reproduction and the ones a hand or a future version could write, through
    // the real file store and a host that records its writes.
    for text in [
        r#"{"version":1,"deny_ts_connections":0}"#,
        r#"{"deny_ts_connections":0}"#,
        r#"{"deny_ts_connections":1,"deny_ts_connections":0}"#,
        r#"{"version":9,"deny_ts_connections":0,"note":"from the future"}"#,
        r#"{"deny_ts_connections":0,"deny_ts_connections":0}"#,
        r#"{"deny_ts_connections":1}"#,
        "{",
        "",
        r#"{"deny_ts_connections":7}"#,
    ] {
        for deny in [Some(0), Some(1), None] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join(MARKER_FILE);
            std::fs::write(&path, text).expect("plant");
            let store = FileMarkerStore::new(path.clone());
            let world = World::plain(deny);
            let outcome = restore_pending(&world, &store);
            assert_ne!(outcome, RestoreOutcome::Failed, "{text:?}");
            for line in world.writes().iter().filter(|l| l.starts_with("set ")) {
                assert_eq!(line, "set 1", "{text:?} on {deny:?}: wrote {line}");
            }
            assert!(!path.exists(), "{text:?}: the marker was not consumed");
        }
    }
}

#[test]
fn what_is_said_about_a_marker_carries_none_of_its_text() {
    // The warning names what was decided; the marker's own text (a canary here) is never logged.
    const CANARY: &str = "CANARY-9f3a1c-marker-text";
    let (logs, _guard) = capture_logs();
    tracing::warn!("control: {CANARY}");
    assert!(
        logs.text().contains(CANARY),
        "the capture sees what is logged"
    );

    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(MARKER_FILE);
    std::fs::write(
        &path,
        format!(r#"{{"deny_ts_connections":0,"note":"{CANARY}"}}"#),
    )
    .expect("plant");
    let store = FileMarkerStore::new(path.clone());
    let world = World::plain(Some(1));
    assert_eq!(restore_pending(&world, &store), RestoreOutcome::Ignored);
    let said = logs.text();
    assert!(
        said.contains("never writes"),
        "a warning that says why: {said}"
    );
    assert_eq!(
        said.matches(CANARY).count(),
        1,
        "only the control line of this test carries the canary: {said}"
    );

    // bytes that are not text, with the canary inside
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend_from_slice(CANARY.as_bytes());
    std::fs::write(&path, bytes).expect("plant");
    assert_eq!(
        restore_pending(&Untouchable, &store),
        RestoreOutcome::SetAside
    );
    let said = logs.text();
    assert!(said.contains("set aside"), "{said}");
    assert_eq!(said.matches(CANARY).count(), 1, "{said}");
}

// ===== F5: a marker that is not text ============================================================

#[test]
fn a_marker_that_is_not_text_is_set_aside_and_the_next_start_is_clean() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(MARKER_FILE);
    let aside = dir.path().join(format!("{MARKER_FILE}.corrupt"));
    let store = FileMarkerStore::new(path.clone());

    let junk: Vec<u8> = vec![0xFF, 0xFE, 0x00, 0x80, b'{', 0xC3];
    std::fs::write(&path, &junk).expect("plant");
    assert_eq!(store.load(), Ok(Some(Stored::Corrupt)));
    // the host is not touched in any way (Untouchable panics on every call)
    assert_eq!(
        restore_pending(&Untouchable, &store),
        RestoreOutcome::SetAside
    );
    assert!(
        !path.exists(),
        "it no longer stands in the next start's way"
    );
    assert_eq!(std::fs::read(&aside).unwrap(), junk, "kept for a human");
    assert_eq!(
        restore_pending(&Untouchable, &store),
        RestoreOutcome::NoMarker,
        "the start after that is clean (it used to be `Failed` for ever)"
    );

    // a second corrupt marker replaces the first one aside
    let other: Vec<u8> = vec![0x80, 0x81, 0x82];
    std::fs::write(&path, &other).expect("plant again");
    assert_eq!(
        restore_pending(&Untouchable, &store),
        RestoreOutcome::SetAside
    );
    assert_eq!(std::fs::read(&aside).unwrap(), other);
}

#[test]
fn only_bytes_that_are_not_utf8_are_corrupt_text_of_any_kind_is_a_marker() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(MARKER_FILE);
    let store = FileMarkerStore::new(path.clone());
    for (bytes, expected) in [
        (&b"{\"deny_"[..], Some(Stored::Marker(DENIED))),
        (&b""[..], Some(Stored::Marker(DENIED))),
        (&b"\xE2\x82"[..], Some(Stored::Corrupt)), // a cut multi-byte character
        (&b"\xFF"[..], Some(Stored::Corrupt)),
        (
            &b"{\"deny_ts_connections\":0}"[..],
            Some(Stored::Marker(names(0))),
        ),
    ] {
        std::fs::write(&path, bytes).expect("plant");
        assert_eq!(store.load(), Ok(expected), "{bytes:?}");
    }
}

#[test]
fn setting_aside_nothing_is_not_an_error_and_a_marker_that_cannot_be_moved_is_failed() {
    let dir = tempfile::tempdir().expect("dir");
    let store = FileMarkerStore::new(dir.path().join(MARKER_FILE));
    assert_eq!(store.set_aside(), Ok(()));

    // the store that cannot move it: the outcome is Failed (it stays for a human), the host untouched
    let mut world = World::with_stored(Some(0), Stored::Corrupt);
    world.set_aside_fails = true;
    assert_eq!(
        restore_pending(&Untouchable, &world),
        RestoreOutcome::Failed
    );
    assert_eq!(world.stored(), Some(Stored::Corrupt));
    assert_eq!(world.writes(), ["set_aside (fails)"]);
}

// ===== F3: the setting is read under the state lock ============================================

/// A host that checks, when the setting is read, that the state's lock is held.
struct LockProbe {
    state: Mutex<Option<Arc<HostState>>>,
    port_read_held_lock: AtomicBool,
    setting_read_held_lock: AtomicBool,
}

impl HostOps for LockProbe {
    fn read_dword(&self, key: &str, _name: &str) -> Option<u32> {
        let state = self.state.lock().unwrap().clone().expect("state");
        let held = state.counts.try_lock().is_err();
        if key == TS_KEY {
            self.setting_read_held_lock.store(held, Ordering::SeqCst);
            Some(0)
        } else {
            self.port_read_held_lock.store(held, Ordering::SeqCst);
            None
        }
    }
    fn set_deny_ts_connections(&self, _value: u32) -> Result<(), String> {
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

#[test]
fn the_setting_is_read_while_the_state_lock_is_held() {
    // F3: read before the lock, an acquire can return an Ok guard over a host that an ending guard
    // has just refused again. The probe sees whether the lock is held at the read.
    let state = Arc::new(HostState::default());
    let probe = Arc::new(LockProbe {
        state: Mutex::new(Some(state.clone())),
        port_read_held_lock: AtomicBool::new(false),
        setting_read_held_lock: AtomicBool::new(false),
    });
    let guard = HostGuard::acquire_with(probe.clone(), state.clone()).expect("guard");
    assert!(
        probe.setting_read_held_lock.load(Ordering::SeqCst),
        "fDenyTSConnections was read OUTSIDE the state lock"
    );
    // (the port is not part of the race; the probe shows it is read first, outside)
    assert!(!probe.port_read_held_lock.load(Ordering::SeqCst));
    drop(guard);
}

// ===== F2: a failed restore is retried ==========================================================

#[test]
fn a_failed_restore_keeps_the_flip_and_starts_exactly_one_retry() {
    let world = World::new(Some(1));
    let retry = Arc::new(ManualRetry::default());
    let state = armed(&world, &retry);
    let guard = acquire(&world, &state);
    world.fail_next_sets(1);
    drop(guard);
    assert_eq!(state.snapshot(), (0, true), "the flip is kept");
    assert_eq!(world.deny(), Some(0));
    assert!(world.stored().is_some(), "and the marker with it");
    assert_eq!(retry.starts(), 1);
    assert_eq!(retry.pending(), 1);
}

#[test]
fn the_retry_tries_again_until_the_setting_is_back_and_then_stops() {
    let world = World::new(Some(1));
    let retry = Arc::new(ManualRetry::default());
    let state = armed(&world, &retry);
    let guard = acquire(&world, &state);
    world.fail_next_sets(3); // the drop, then two attempts
    drop(guard);
    assert!(!retry.fire(), "attempt 1 fails: not done");
    assert!(!retry.fire(), "attempt 2 fails: not done");
    assert_eq!(world.deny(), Some(0), "still open");
    assert_eq!(retry.pending(), 1, "the retry is still there");
    assert!(retry.fire(), "attempt 3 works: done");
    assert_eq!(world.deny(), Some(1));
    assert_eq!(world.stored(), None, "the marker goes with the restore");
    assert_eq!(state.snapshot(), (0, false));
    assert_eq!(retry.pending(), 0, "it stops when the restore succeeds");
    assert_eq!(retry.starts(), 1, "one retry the whole time");
    assert_eq!(
        world.writes(),
        [
            "save",
            "set 0",
            "set 1 (fails)", // the drop
            "set 1 (fails)", // attempt 1
            "set 1 (fails)", // attempt 2
            "set 1",         // attempt 3
            "clear"
        ]
    );

    // and the next failure, much later, starts a NEW retry (the flag was cleared at the end)
    let guard = acquire(&world, &state);
    world.fail_next_sets(1);
    drop(guard);
    assert_eq!(retry.starts(), 2);
}

#[test]
fn a_second_failure_while_a_retry_runs_does_not_start_another() {
    let world = World::new(Some(1));
    let retry = Arc::new(ManualRetry::default());
    let state = armed(&world, &retry);
    let first = acquire(&world, &state);
    world.fail_next_sets(2);
    drop(first); // fails: the retry starts
    let second = acquire(&world, &state); // the host reads 0: it rides on the flip
    assert_eq!(state.snapshot(), (1, true));
    drop(second); // the last guard again: fails again
    assert_eq!(retry.starts(), 1, "never two threads for one setting");
    assert!(retry.fire());
    assert_eq!(world.deny(), Some(1));
}

#[test]
fn the_retry_leaves_a_live_session_alone_and_the_end_of_it_restores() {
    let world = World::new(Some(1));
    let retry = Arc::new(ManualRetry::default());
    let state = armed(&world, &retry);
    let first = acquire(&world, &state);
    world.fail_next_sets(1);
    drop(first);
    let live = acquire(&world, &state); // a viewer logs in while the setting is still open
    let before = world.writes();
    assert!(
        !retry.fire(),
        "a session is using the setting: not done, not restored"
    );
    assert_eq!(
        world.writes(),
        before,
        "the attempt wrote nothing under a live session"
    );
    assert_eq!(world.deny(), Some(0));
    drop(live); // its end restores
    assert_eq!(world.deny(), Some(1));
    assert_eq!(world.stored(), None);
    let before = world.writes();
    assert!(retry.fire(), "nothing left to do: done");
    assert_eq!(world.writes(), before, "and it wrote nothing");
    assert_eq!(retry.pending(), 0);
}

#[test]
fn a_retry_that_cannot_start_leaves_the_next_failure_free_to_start_one() {
    let world = World::new(Some(1));
    let retry = Arc::new(ManualRetry::default());
    retry.refuse.store(true, Ordering::SeqCst);
    let state = armed(&world, &retry);
    let first = acquire(&world, &state);
    world.fail_next_sets(2);
    drop(first);
    assert_eq!(retry.starts(), 0, "the thread could not be started");
    assert_eq!(
        state.snapshot(),
        (0, true),
        "the flip is kept: the next last guard tries"
    );
    retry.refuse.store(false, Ordering::SeqCst);
    let second = acquire(&world, &state);
    drop(second); // fails again, and now a retry can start
    assert_eq!(
        retry.starts(),
        1,
        "the refused start did not leave the flag set"
    );
}

#[test]
fn a_state_with_no_retry_keeps_the_flip_for_the_next_last_guard() {
    let world = World::new(Some(1));
    let state = Arc::new(HostState::with_store(world.clone()));
    let guard = acquire(&world, &state);
    world.fail_next_sets(1);
    drop(guard);
    assert_eq!(state.snapshot(), (0, true));
    drop(acquire(&world, &state)); // the next session's end puts it right
    assert_eq!(world.deny(), Some(1));
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn the_process_wide_state_retries_a_failed_restore() {
    assert!(
        process_state().retry.is_some(),
        "the agent's state must run the retry thread"
    );
    assert!(process_state().store.is_some());
}

// ----- the pauses and the real thread ----------------------------------------------------------

#[test]
fn the_pauses_double_from_one_second_and_stop_at_a_minute() {
    assert_eq!(RETRY_FIRST_PAUSE, Duration::from_secs(1));
    assert_eq!(RETRY_MAX_PAUSE, Duration::from_secs(60));
    let mut pause = RETRY_FIRST_PAUSE;
    let mut seen = vec![pause.as_secs()];
    for _ in 0..8 {
        pause = next_pause(pause);
        seen.push(pause.as_secs());
    }
    assert_eq!(seen, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    assert_eq!(next_pause(Duration::from_secs(40)), RETRY_MAX_PAUSE);
}

#[test]
fn the_retry_loop_pauses_before_every_attempt_and_stops_at_the_first_success() {
    let log = std::cell::RefCell::new(Vec::new());
    let mut attempts = 0;
    retry_loop(
        |d| log.borrow_mut().push(format!("sleep {}", d.as_secs())),
        || {
            attempts += 1;
            log.borrow_mut().push(format!("attempt {attempts}"));
            attempts == 9
        },
    );
    let log = log.into_inner();
    assert_eq!(
        log[..4],
        ["sleep 1", "attempt 1", "sleep 2", "attempt 2"],
        "the first attempt comes after a pause, not at once"
    );
    assert_eq!(
        log.iter().filter(|l| l.starts_with("sleep")).count(),
        9,
        "one pause per attempt"
    );
    assert_eq!(
        log.last().unwrap(),
        "attempt 9",
        "no pause after the success"
    );
    let pauses: Vec<&str> = log
        .iter()
        .filter(|l| l.starts_with("sleep"))
        .map(|l| &l[6..])
        .collect();
    assert_eq!(pauses, ["1", "2", "4", "8", "16", "32", "60", "60", "60"]);
}

#[test]
fn the_real_retry_thread_runs_the_attempts_on_a_thread_of_its_own_until_done() {
    let retry = ThreadRetry::without_pauses();
    let (tx, rx) = std::sync::mpsc::channel();
    let mut n = 0;
    assert!(retry.start(Box::new(move || {
        n += 1;
        let name = std::thread::current().name().map(str::to_owned);
        tx.send((n, name)).expect("receiver");
        n == 5
    })));
    let seen: Vec<(i32, Option<String>)> = rx.iter().collect(); // ends when the thread drops tx
    assert_eq!(
        seen.len(),
        5,
        "it ran until the attempt said it was done, no more"
    );
    assert!(seen
        .iter()
        .all(|(_, name)| name.as_deref() == Some("vezha-rdp-restore")));
}

#[test]
fn a_failed_restore_is_put_right_by_the_real_retry_thread() {
    // End to end over the real thread (pauses of zero): the drop fails, two attempts fail, the
    // third restores the setting and removes the marker.
    let world = World::new(Some(1));
    let state = Arc::new(
        HostState::with_store(world.clone()).with_retry(Arc::new(ThreadRetry::without_pauses())),
    );
    let guard = acquire(&world, &state);
    world.fail_next_sets(3);
    drop(guard);
    assert!(
        world.wait_until(|w| w.deny() == Some(1) && w.stored().is_none()),
        "the setting was not put back by the retry (writes {:?})",
        world.writes()
    );
    assert_eq!(
        world
            .writes()
            .iter()
            .filter(|l| l.as_str() == "set 1 (fails)")
            .count(),
        3
    );
}

// ===== F8: a hung `reg` is killed ===============================================================

#[test]
fn the_start_up_restore_fits_the_start_window_of_the_service_manager() {
    // the restore makes at most two calls (the query, the write): both bounded
    assert!(COMMAND_TIMEOUT * 2 < Duration::from_secs(30));
    assert!(COMMAND_POLL < COMMAND_TIMEOUT);
}

#[test]
fn the_real_system_runs_its_programs_through_the_bounded_call_only() {
    // `RealSystem` is Windows code: the portable pin is the text. A plain `.output()` waits for ever.
    let Ok(text) = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/rdp_host.rs"),
    ) else {
        return; // the source is not on this machine (a test executable built elsewhere)
    };
    let code = text.replace("\r\n", "\n");
    let code = code.split("#[cfg(test)]\nmod tests").next().unwrap();
    let code: String = code
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains(".output()"),
        "an unbounded wait on a child is back"
    );
    assert!(code.contains("run_within(cmd, COMMAND_TIMEOUT, COMMAND_POLL)"));
}

#[cfg(unix)]
mod bounded_commands {
    use super::*;
    use std::process::Command;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(script);
        cmd
    }

    const LONG: Duration = Duration::from_secs(60);
    const POLL: Duration = Duration::from_millis(5);

    #[test]
    fn a_quick_command_returns_its_status_and_its_output() {
        let (status, out) = run_within(sh("printf hello"), LONG, POLL).expect("ran");
        assert!(status.success());
        assert_eq!(out, b"hello");
        let (status, out) = run_within(sh("printf nope; exit 3"), LONG, POLL).expect("ran");
        assert_eq!(status.code(), Some(3));
        assert_eq!(out, b"nope");
    }

    #[test]
    fn a_hung_command_is_killed_at_the_limit_and_reported() {
        let started = std::time::Instant::now();
        let err = run_within(sh("exec sleep 30"), Duration::from_millis(300), POLL)
            .expect_err("it never finishes");
        assert!(err.contains("did not finish"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the call waited for the child ({:?})",
            started.elapsed()
        );
    }

    #[test]
    fn a_command_that_writes_more_than_a_pipe_holds_does_not_block_itself() {
        // 300 000 bytes is more than a pipe buffer: a reader that only starts after the exit
        // would deadlock the child and trip the limit
        let (status, out) = run_within(
            sh("head -c 300000 /dev/zero"),
            Duration::from_secs(30),
            POLL,
        )
        .expect("ran");
        assert!(status.success());
        assert_eq!(out.len(), 300_000);
    }

    #[test]
    fn a_program_that_does_not_exist_is_an_error_not_a_hang() {
        let cmd = Command::new("/definitely/not/a/program");
        assert!(run_within(cmd, LONG, POLL).is_err());
    }
}

/// The same bounded call on Windows, with two BENIGN programs only: `cmd`'s `echo` and a loopback
/// `ping`. Nothing here touches the registry, a service, the firewall or any host setting (the
/// programs the agent really runs, `reg` and `sc`, are never started by a test).
#[cfg(windows)]
mod bounded_commands_windows {
    use super::*;
    use std::process::Command;

    const LONG: Duration = Duration::from_secs(60);
    const POLL: Duration = Duration::from_millis(5);

    fn cmd(args: &[&str]) -> Command {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").args(args);
        cmd
    }

    #[test]
    fn a_quick_command_returns_its_status_and_its_output() {
        let (status, out) = run_within(cmd(&["echo", "hello"]), LONG, POLL).expect("ran");
        assert!(status.success());
        assert_eq!(String::from_utf8_lossy(&out).trim(), "hello");
        let (status, _) = run_within(cmd(&["exit", "3"]), LONG, POLL).expect("ran");
        assert_eq!(status.code(), Some(3));
    }

    #[test]
    fn a_hung_command_is_killed_at_the_limit_and_reported() {
        let mut ping = Command::new("ping");
        ping.args(["-n", "30", "127.0.0.1"]); // about 29 s if nobody stops it
        let started = std::time::Instant::now();
        let err = run_within(ping, Duration::from_millis(300), POLL).expect_err("never finishes");
        assert!(err.contains("did not finish"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the call waited for the child ({:?})",
            started.elapsed()
        );
    }

    #[test]
    fn a_program_that_does_not_exist_is_an_error_not_a_hang() {
        let cmd = Command::new("definitely-not-a-vezha-program");
        assert!(run_within(cmd, LONG, POLL).is_err());
    }
}
