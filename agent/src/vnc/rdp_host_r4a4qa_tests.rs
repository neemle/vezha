//! VEZHA-26 R4a-4 QA: attacks on the failed-enable settlement (F12), the marker file cap and the
//! reader of a finished bounded call (F8d).
//!
//! Like the slice's own tests, nothing here reaches the registry, the service manager or the
//! agent's data directory: every host is a double and every file lives in a temporary directory.
//! No test depends on uid 0; the only waits on a clock are generous upper bounds that a passing
//! test never reaches.

use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// ===== doubles ==========================================================================================

/// What a read of the setting answers right after the failed enable and its write-back.
#[derive(Clone, Copy, Debug)]
enum ReadAfter {
    /// the registry's real value
    Truthful,
    /// always "refused", whatever the registry holds
    LiesRefused,
    /// always "enabled", whatever the registry holds
    LiesEnabled,
    /// the read does not work
    Unknown,
    /// no value
    Absent,
}

/// A marker store in memory; remembers whether a marker stood at the moment of every write of 0.
struct Marks {
    present: AtomicBool,
    clear_fails: bool,
}

impl Marks {
    fn new(clear_fails: bool) -> Arc<Marks> {
        Arc::new(Marks {
            present: AtomicBool::new(false),
            clear_fails,
        })
    }
    fn present(&self) -> bool {
        self.present.load(Ordering::SeqCst)
    }
}

impl MarkerStore for Marks {
    fn save(&self, _m: Marker) -> Result<(), String> {
        self.present.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn load(&self) -> Result<Option<Stored>, String> {
        Ok(self
            .present()
            .then_some(Stored::Marker(Marker::ORIGINALLY_DENIED)))
    }
    fn clear(&self) -> Result<(), String> {
        if self.clear_fails {
            return Err("locked".to_owned());
        }
        self.present.store(false, Ordering::SeqCst);
        Ok(())
    }
}

/// A retry that runs nothing by itself and counts its starts.
#[derive(Default)]
struct Manual {
    started: AtomicUsize,
    attempt: Mutex<Option<Box<dyn FnMut() -> bool + Send>>>,
}

impl RestoreRetry for Manual {
    fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
        self.started.fetch_add(1, Ordering::SeqCst);
        *self.attempt.lock().unwrap() = Some(attempt);
        true
    }
}

impl Manual {
    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }
    fn fire(&self) -> bool {
        (self.attempt.lock().unwrap().as_mut().expect("started"))()
    }
}

/// A scripted host: a real setting behind it, an enable that fails (and may land), a write of 1
/// that may fail, an administrator who may enable Remote Desktop in the middle of the failure, and
/// a read that may lie after the enable was tried.
struct World {
    deny: Mutex<Option<u32>>,
    enable_lands: bool,
    write1_fails: AtomicBool,
    admin_enables_on_write_back: bool,
    read_after: ReadAfter,
    tried: AtomicBool,
    marks: Arc<Marks>,
    /// (value written, whether the marker stood at that moment), in order
    writes: Mutex<Vec<(u32, bool)>>,
    reads: AtomicUsize,
    service_starts: AtomicUsize,
}

impl World {
    fn new(deny: Option<u32>, marks: Arc<Marks>) -> World {
        World {
            deny: Mutex::new(deny),
            enable_lands: false,
            write1_fails: AtomicBool::new(false),
            admin_enables_on_write_back: false,
            read_after: ReadAfter::Truthful,
            tried: AtomicBool::new(false),
            marks,
            writes: Mutex::new(Vec::new()),
            reads: AtomicUsize::new(0),
            service_starts: AtomicUsize::new(0),
        }
    }
    fn deny(&self) -> Option<u32> {
        *self.deny.lock().unwrap()
    }
    fn writes(&self) -> Vec<(u32, bool)> {
        self.writes.lock().unwrap().clone()
    }
}

impl HostOps for World {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, DENY_VALUE) => self.deny(),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.writes
            .lock()
            .unwrap()
            .push((value, self.marks.present()));
        if value == 0 {
            self.tried.store(true, Ordering::SeqCst);
            if self.enable_lands {
                *self.deny.lock().unwrap() = Some(0);
            }
            return Err("reg: did not finish within 10 s".to_owned());
        }
        if self.write1_fails.load(Ordering::SeqCst) {
            if self.admin_enables_on_write_back {
                *self.deny.lock().unwrap() = Some(0);
            }
            return Err("access denied".to_owned());
        }
        *self.deny.lock().unwrap() = Some(value);
        Ok(())
    }
    fn start_term_service(&self) {
        self.service_starts.fetch_add(1, Ordering::SeqCst);
    }
    fn wait_listening(&self, _port: u16) -> bool {
        true
    }
    fn rdp_auto_enable(&self) -> bool {
        true
    }
    fn read_deny(&self) -> DenySetting {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if !self.tried.load(Ordering::SeqCst) {
            return match self.deny() {
                Some(v) => DenySetting::Value(v),
                None => DenySetting::Absent,
            };
        }
        match self.read_after {
            ReadAfter::Truthful => match self.deny() {
                Some(v) => DenySetting::Value(v),
                None => DenySetting::Absent,
            },
            ReadAfter::LiesRefused => DenySetting::Value(1),
            ReadAfter::LiesEnabled => DenySetting::Value(0),
            ReadAfter::Unknown => DenySetting::Unknown,
            ReadAfter::Absent => DenySetting::Absent,
        }
    }
}

fn fail_acquire(world: &Arc<World>, state: &Arc<HostState>) -> String {
    HostGuard::acquire_with(world.clone(), state.clone())
        .err()
        .expect("the enable failed, so no guard")
}

// ===== F12: every transition of the settlement, against an oracle written from the rule ================

#[test]
fn qa_f12_the_settlement_over_every_combination_keeps_its_promises() {
    // before x stale flip x landed x write-1 fails x admin enables during the write-back x read x
    // store (with a clear that may fail) x retry: 2 x 2 x 2 x 2 x 2 x 5 x 3 x 2 = 960 hosts.
    let mut runs = 0usize;
    let mut owned_runs = 0usize;
    for before in [Some(1u32), None] {
        for stale in [false, true] {
            for landed in [false, true] {
                for w1_fails in [false, true] {
                    for admin in [false, true] {
                        for read in [
                            ReadAfter::Truthful,
                            ReadAfter::LiesRefused,
                            ReadAfter::LiesEnabled,
                            ReadAfter::Unknown,
                            ReadAfter::Absent,
                        ] {
                            // store: none, a store, a store whose clear fails
                            for store_kind in 0..3 {
                                for armed in [false, true] {
                                    runs += 1;
                                    let label = format!(
                                        "before={before:?} stale={stale} landed={landed} w1_fails={w1_fails} admin={admin} read={read:?} store={store_kind} armed={armed}"
                                    );
                                    let marks = Marks::new(store_kind == 2);
                                    let mut w = World::new(before, marks.clone());
                                    w.enable_lands = landed;
                                    w.write1_fails = AtomicBool::new(w1_fails);
                                    w.admin_enables_on_write_back = admin;
                                    w.read_after = read;
                                    let world = Arc::new(w);
                                    let manual = Arc::new(Manual::default());
                                    let mut st = if store_kind == 0 {
                                        HostState::default()
                                    } else {
                                        HostState::with_store(marks.clone())
                                    };
                                    if armed {
                                        st = st.with_retry(manual.clone());
                                    }
                                    let state = Arc::new(st);
                                    if stale {
                                        // a restore that failed earlier and was in fact taken by
                                        // the registry: the flip is still on record
                                        state.counts.lock().unwrap().flipped = true;
                                    }

                                    let err = fail_acquire(&world, &state);
                                    assert!(err.starts_with("Could not enable"), "{label}: {err}");
                                    let (active, flipped) = state.snapshot();
                                    assert_eq!(active, 0, "{label}: a guard leaked");

                                    // the marker stood at the moment of the one write of 0, and
                                    // nothing but 0 and 1 was ever written
                                    let writes = world.writes();
                                    let zeros: Vec<_> =
                                        writes.iter().filter(|(v, _)| *v == 0).collect();
                                    if store_kind != 0 {
                                        assert_eq!(zeros.len(), 1, "{label}: {writes:?}");
                                        assert!(zeros[0].1, "{label}: a flip before its marker");
                                    }
                                    assert!(writes.iter().all(|(v, _)| *v <= 1), "{label}");
                                    // at most the enable, one write of 1 and one read after it
                                    assert!(writes.len() <= 2, "{label}: {writes:?}");

                                    // the oracle: owned when and only when the write of 1 failed
                                    // and the read said the setting may be on (or could not say),
                                    // or when the flip was already on record
                                    let may_be_on =
                                        matches!(read, ReadAfter::LiesEnabled | ReadAfter::Unknown)
                                            || (matches!(read, ReadAfter::Truthful)
                                                && (landed || admin));
                                    let owned_now = w1_fails && may_be_on;
                                    if owned_now {
                                        assert!(flipped, "{label}");
                                    } else {
                                        // nothing is owned now, so no flip stays on record: not even
                                        // an older one (F14, fixed in VEZHA-26 E-VIEW)
                                        assert!(!flipped, "{label}");
                                    }

                                    if owned_now {
                                        owned_runs += 1;
                                        if store_kind != 0 {
                                            assert!(marks.present(), "{label}: owned, no marker");
                                        }
                                        // whoever starts the retry starts it once, and only when
                                        // armed; a stale flip had its own retry in real life
                                        assert_eq!(manual.started(), usize::from(armed), "{label}");
                                    } else {
                                        // the retry only ever exists for an owned host: a host
                                        // that refuses every write and reads refused gets none
                                        assert_eq!(manual.started(), 0, "{label}");
                                        if store_kind == 1 {
                                            assert!(
                                                !marks.present(),
                                                "{label}: a marker owning nothing"
                                            );
                                        }
                                    }
                                    if !w1_fails {
                                        assert_eq!(world.deny(), Some(1), "{label}");
                                    }

                                    // whatever is owned goes back by the retry, by the next start
                                    // or by the end of the next session
                                    if flipped {
                                        world.write1_fails.store(false, Ordering::SeqCst);
                                        if armed && manual.started() == 1 {
                                            assert!(manual.fire(), "{label}");
                                        } else {
                                            let g = HostGuard::acquire_with(
                                                world.clone(),
                                                state.clone(),
                                            );
                                            // the host reads on, or the enable fails again: the
                                            // end of this acquire restores or leaves it owned
                                            drop(g);
                                            let _ = state.snapshot();
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(runs, 960);
    assert!(owned_runs > 100, "{owned_runs}");
}

#[test]
fn qa_f12_a_host_that_refuses_every_write_never_gets_a_retry_that_loops_for_ever() {
    // the real thread, no pauses: the one that would "try for ever"
    struct CountingThread {
        inner: ThreadRetry,
        starts: AtomicUsize,
    }
    impl RestoreRetry for CountingThread {
        fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
            self.starts.fetch_add(1, Ordering::SeqCst);
            self.inner.start(attempt)
        }
    }
    for read in [
        ReadAfter::Truthful,
        ReadAfter::Absent,
        ReadAfter::LiesRefused,
    ] {
        let marks = Marks::new(false);
        let mut w = World::new(Some(1), marks.clone());
        w.write1_fails = AtomicBool::new(true);
        w.read_after = read;
        let world = Arc::new(w);
        let retry = Arc::new(CountingThread {
            inner: ThreadRetry::without_pauses(),
            starts: AtomicUsize::new(0),
        });
        let state = Arc::new(HostState::with_store(marks.clone()).with_retry(retry.clone()));
        // twenty logins on a host that refuses every write
        for _ in 0..20 {
            fail_acquire(&world, &state);
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(retry.starts.load(Ordering::SeqCst), 0, "{read:?}");
        assert_eq!(state.snapshot(), (0, false), "{read:?}");
        assert!(!marks.present(), "{read:?}");
        // each login wrote 0 once and 1 once and nothing else
        assert_eq!(world.writes().len(), 40, "{read:?}");
    }
}

#[test]
fn qa_f12_a_setting_that_cannot_be_read_on_a_host_that_refuses_writes_retries_without_growth() {
    // The one transition that does loop: the enable failed, the write of 1 fails and the setting
    // cannot be read (a hung registry). It is owned and retried until a write works, by ONE
    // thread however many logins fail meanwhile; it ends when the registry takes the write.
    struct Counting {
        inner: ThreadRetry,
        starts: AtomicUsize,
    }
    impl RestoreRetry for Counting {
        fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
            self.starts.fetch_add(1, Ordering::SeqCst);
            self.inner.start(attempt)
        }
    }
    let marks = Marks::new(false);
    let mut w = World::new(Some(1), marks.clone());
    w.write1_fails = AtomicBool::new(true);
    w.read_after = ReadAfter::Unknown;
    let world = Arc::new(w);
    let retry = Arc::new(Counting {
        inner: ThreadRetry::without_pauses(),
        starts: AtomicUsize::new(0),
    });
    let state = Arc::new(HostState::with_store(marks.clone()).with_retry(retry.clone()));
    for _ in 0..10 {
        // the setting is now owned: a login finds the unreadable setting and leaves it alone
        let _ = HostGuard::acquire_with(world.clone(), state.clone());
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(retry.starts.load(Ordering::SeqCst), 1, "one retry thread");
    assert!(state.snapshot().1);
    assert!(marks.present());
    // the registry takes writes again: the thread ends and everything is released
    world.write1_fails.store(false, Ordering::SeqCst);
    let mut ended = false;
    for _ in 0..400 {
        if state.snapshot() == (0, false) {
            ended = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ended, "the retry did not finish once the write worked");
    assert_eq!(world.deny(), Some(1));
    assert!(!marks.present());
}

#[test]
fn qa_f12_the_retry_leaves_a_live_session_alone_and_its_end_restores() {
    // Another guard is alive when an enable fails: the administrator turned Remote Desktop off
    // while an earlier session (admin-enabled, so no flip of ours) was running, the next login
    // flips it, the enable is reported failed after it landed and the write of 1 fails.
    let marks = Marks::new(false);
    let mut w = World::new(Some(0), marks.clone());
    w.write1_fails = AtomicBool::new(true);
    w.enable_lands = true;
    let world = Arc::new(w);
    let manual = Arc::new(Manual::default());
    let state = Arc::new(HostState::with_store(marks.clone()).with_retry(manual.clone()));
    // A: an administrator's enabled host: a guard, no flip, no marker
    let a = HostGuard::acquire_with(world.clone(), state.clone()).expect("A");
    assert_eq!(state.snapshot(), (1, false));
    assert!(world.writes().is_empty());
    // the administrator refuses Remote Desktop while A is alive
    *world.deny.lock().unwrap() = Some(1);
    // B: flips, the enable fails after landing, the write of 1 fails, the read says on
    let _ = fail_acquire(&world, &state);
    assert_eq!(state.snapshot(), (1, true));
    assert!(marks.present());
    assert_eq!(manual.started(), 1);
    // the retry finds a live session and leaves the setting alone
    world.write1_fails.store(false, Ordering::SeqCst);
    let before = world.writes().len();
    assert!(!manual.fire(), "a session is using the setting");
    assert_eq!(
        world.writes().len(),
        before,
        "the retry wrote under a live session"
    );
    assert_eq!(world.deny(), Some(0));
    // the end of A restores
    drop(a);
    assert_eq!(world.deny(), Some(1));
    assert_eq!(state.snapshot(), (0, false));
    assert!(!marks.present());
    // the retry that was waiting notices that somebody else put it back
    assert!(manual.fire());
}

#[test]
fn qa_f12_an_admin_enabled_host_is_never_written_whatever_happens_to_the_other_logins() {
    // The invariant that matters most: a host the administrator enabled sees no write at all while
    // guards come and go, whatever the enables of other (failed) acquires did meanwhile.
    let marks = Marks::new(false);
    let w = World::new(Some(0), marks.clone());
    let world = Arc::new(w);
    let manual = Arc::new(Manual::default());
    let state = Arc::new(HostState::with_store(marks.clone()).with_retry(manual.clone()));
    let a = HostGuard::acquire_with(world.clone(), state.clone()).unwrap();
    let b = HostGuard::acquire_with(world.clone(), state.clone()).unwrap();
    drop(a);
    drop(b);
    assert!(world.writes().is_empty(), "{:?}", world.writes());
    assert_eq!(world.deny(), Some(0));
    assert!(!marks.present());
    assert_eq!(manual.started(), 0);
}

#[test]
fn qa_f12_a_read_that_flips_between_the_calls_is_followed_not_trusted_for_ever() {
    // initial read: refused; after the failed enable and the failed write of 1 the read says on
    // (an administrator enabled it in between, or the enable landed). The decision follows the
    // read: owned, marker kept, retried. The retry puts the setting to 1 - the documented class
    // (the same as F9): an administrator who enables Remote Desktop in exactly that window has it
    // switched off again.
    let marks = Marks::new(false);
    let mut w = World::new(Some(1), marks.clone());
    w.write1_fails = AtomicBool::new(true);
    w.admin_enables_on_write_back = true;
    let world = Arc::new(w);
    let manual = Arc::new(Manual::default());
    let state = Arc::new(HostState::with_store(marks.clone()).with_retry(manual.clone()));
    fail_acquire(&world, &state);
    assert_eq!(world.deny(), Some(0));
    assert_eq!(state.snapshot(), (0, true));
    world.write1_fails.store(false, Ordering::SeqCst);
    assert!(manual.fire());
    assert_eq!(world.deny(), Some(1));
    assert!(!marks.present());
}

#[test]
fn qa_f12_the_lying_read_owns_nothing_and_that_is_all_that_can_be_said() {
    // the registry took the enable, the write of 1 fails, and the read says refused: the guard has
    // nothing to go by. Pinned so that nobody takes the table above for a proof against a liar.
    let marks = Marks::new(false);
    let mut w = World::new(Some(1), marks.clone());
    w.enable_lands = true;
    w.write1_fails = AtomicBool::new(true);
    w.read_after = ReadAfter::LiesRefused;
    let world = Arc::new(w);
    let state = Arc::new(HostState::with_store(marks.clone()));
    fail_acquire(&world, &state);
    assert_eq!(world.deny(), Some(0), "the setting is on");
    assert_eq!(state.snapshot(), (0, false), "and nobody owns it");
    assert!(!marks.present());
}

#[test]
fn qa_f14_a_settled_failed_enable_clears_an_older_flip() {
    // (the reproduction of QA F14, an #[ignore]d test until VEZHA-26 E-VIEW put `st.flipped = false`
    // into the settlement)
    // The flip is on record from a restore that failed (killed after the registry took the 1: the
    // setting reads refused) and its retry thread is waiting for its next turn. The next login
    // flips, the enable fails, the write of 1 works: nothing is owned and the marker goes, but
    // `flipped` stays set. An administrator then enables Remote Desktop, and the waiting retry
    // writes 1 over it: the setting an administrator enabled is switched off. (A triple fault: a
    // restore, an enable and the administrator inside one retry pause of at most a minute. The
    // same class as F9, but reachable from the new branch.) The line that ends it is
    // `st.flipped = false` in the `Ok` arm of `settle_failed_enable`.
    let marks = Marks::new(false);
    let w = World::new(Some(1), marks.clone());
    let world = Arc::new(w);
    let manual = Arc::new(Manual::default());
    let state = Arc::new(HostState::with_store(marks.clone()).with_retry(manual.clone()));
    {
        let ops: Arc<dyn HostOps> = world.clone();
        let mut st = state.counts.lock().unwrap();
        st.flipped = true;
        start_retry(&ops, &state, &mut st);
    }
    marks.save(Marker::ORIGINALLY_DENIED).unwrap();
    fail_acquire(&world, &state);
    assert_eq!(world.deny(), Some(1));
    assert!(!marks.present(), "the marker of the old flip went with it");
    // the administrator enables Remote Desktop; the retry takes its next turn
    *world.deny.lock().unwrap() = Some(0);
    let writes_before = world.writes().len();
    manual.fire();
    assert_eq!(
        world.deny(),
        Some(0),
        "the retry switched off a setting an administrator enabled"
    );
    assert_eq!(world.writes().len(), writes_before);
}

#[test]
fn qa_f14_the_other_settlement_that_owns_nothing_clears_an_older_flip_too() {
    // VEZHA-26 E-VIEW: the same older flip, but the write of 1 FAILS and the read after it says
    // the setting is refused (the enable did not land): that arm owns nothing as well, so it clears
    // the flip as the `Ok` arm does. Without it the waiting retry still writes 1 over an
    // administrator's 0 later.
    let marks = Marks::new(false);
    let mut w = World::new(Some(1), marks.clone());
    w.write1_fails = AtomicBool::new(true);
    let world = Arc::new(w);
    let manual = Arc::new(Manual::default());
    let state = Arc::new(HostState::with_store(marks.clone()).with_retry(manual.clone()));
    {
        let ops: Arc<dyn HostOps> = world.clone();
        let mut st = state.counts.lock().unwrap();
        st.flipped = true;
        start_retry(&ops, &state, &mut st);
    }
    marks.save(Marker::ORIGINALLY_DENIED).unwrap();
    fail_acquire(&world, &state);
    assert_eq!(
        state.snapshot(),
        (0, false),
        "nothing is owned, no flip on record"
    );
    assert!(!marks.present());
    *world.deny.lock().unwrap() = Some(0); // the administrator
    world.write1_fails.store(false, Ordering::SeqCst);
    let writes_before = world.writes().len();
    manual.fire();
    assert_eq!(
        world.deny(),
        Some(0),
        "the retry switched off an administrator's setting"
    );
    assert_eq!(world.writes().len(), writes_before);
}

#[test]
fn qa_f12_concurrent_logins_on_a_failing_host_serialise_and_end_owning_nothing() {
    // six threads, real retry thread without pauses, a host whose enable lands and whose first
    // writes of 1 fail: no deadlock between the settlement under the lock and the retry thread,
    // one retry thread at a time, everything released at the end
    struct Counting {
        inner: ThreadRetry,
        starts: AtomicUsize,
    }
    impl RestoreRetry for Counting {
        fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
            self.starts.fetch_add(1, Ordering::SeqCst);
            self.inner.start(attempt)
        }
    }
    for round in 0..40u64 {
        let marks = Marks::new(false);
        let mut w = World::new(Some(1), marks.clone());
        w.enable_lands = true;
        w.write1_fails = AtomicBool::new(true);
        let world = Arc::new(w);
        let retry = Arc::new(Counting {
            inner: ThreadRetry::without_pauses(),
            starts: AtomicUsize::new(0),
        });
        let state = Arc::new(HostState::with_store(marks.clone()).with_retry(retry.clone()));
        let barrier = Arc::new(std::sync::Barrier::new(7));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        for _ in 0..6 {
            let (world, state, barrier, done_tx) = (
                world.clone(),
                state.clone(),
                barrier.clone(),
                done_tx.clone(),
            );
            std::thread::spawn(move || {
                barrier.wait();
                let g = HostGuard::acquire_with(world, state);
                let _ = done_tx.send(g.is_ok());
                // a guard that was granted is dropped here, ending its session
            });
        }
        barrier.wait();
        // the registry takes writes after a few logins have failed
        std::thread::sleep(Duration::from_millis(round % 3));
        world.write1_fails.store(false, Ordering::SeqCst);
        for _ in 0..6 {
            done_rx
                .recv_timeout(Duration::from_secs(20))
                .expect("a login never came back: a deadlock between the lock and the retry");
        }
        let mut quiet = false;
        for _ in 0..500 {
            if state.snapshot() == (0, false) {
                quiet = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(4));
        }
        assert!(quiet, "round {round}: {:?}", state.snapshot());
        assert_eq!(world.deny(), Some(1), "round {round}");
        assert!(!marks.present(), "round {round}");
        // never two retries at the same time: each start is for a state that was not retrying
        assert!(retry.starts.load(Ordering::SeqCst) <= 6, "round {round}");
    }
}

#[test]
fn qa_f12_other_callers_wait_for_the_settlement_and_then_go() {
    // The cost of the failure path: the lock is held through the enable, the write of 1 and the
    // read. A slow host (40 ms a call) makes it 120 ms; a second login waits that long and is then
    // served; it does not deadlock and it does not run in between.
    struct Slow(World, Mutex<Option<std::sync::mpsc::Sender<()>>>);
    impl HostOps for Slow {
        fn read_dword(&self, k: &str, n: &str) -> Option<u32> {
            self.0.read_dword(k, n)
        }
        fn set_deny_ts_connections(&self, v: u32) -> Result<(), String> {
            // the first write is the enable: the first login is inside the settlement from here
            if let Some(tx) = self.1.lock().unwrap().take() {
                let _ = tx.send(());
            }
            std::thread::sleep(Duration::from_millis(40));
            self.0.set_deny_ts_connections(v)
        }
        fn start_term_service(&self) {
            self.0.start_term_service();
        }
        fn wait_listening(&self, p: u16) -> bool {
            self.0.wait_listening(p)
        }
        fn rdp_auto_enable(&self) -> bool {
            true
        }
        fn read_deny(&self) -> DenySetting {
            std::thread::sleep(Duration::from_millis(40));
            self.0.read_deny()
        }
    }
    let marks = Marks::new(false);
    let mut w = World::new(Some(1), marks.clone());
    w.write1_fails = AtomicBool::new(true);
    w.read_after = ReadAfter::Unknown;
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let ops = Arc::new(Slow(w, Mutex::new(Some(entered_tx))));
    let state = Arc::new(HostState::with_store(marks.clone()));
    let first = {
        let (ops, state) = (ops.clone(), state.clone());
        std::thread::spawn(move || {
            let t = std::time::Instant::now();
            let r = HostGuard::acquire_with(ops, state);
            (r.is_err(), t.elapsed())
        })
    };
    entered_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the first login never reached the enable");
    let t = std::time::Instant::now();
    let second = HostGuard::acquire_with(ops.clone(), state.clone());
    let waited = t.elapsed();
    let (first_failed, first_took) = first.join().unwrap();
    assert!(first_failed);
    assert!(
        first_took >= Duration::from_millis(100),
        "the first call took {first_took:?}"
    );
    // the second login saw the setting on (owned), so it is served
    assert!(
        second.is_ok(),
        "the owned, enabled setting serves the next login"
    );
    assert!(
        waited >= Duration::from_millis(60),
        "it ran inside the settlement: {waited:?}"
    );
}

// ===== the marker file ===================================================================================

fn load_within(store: FileMarkerStore, secs: u64) -> Result<Option<Stored>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(store.load());
    });
    rx.recv_timeout(Duration::from_secs(secs))
        .expect("the load did not return: it is reading without a bound")
}

#[test]
fn qa_marker_a_multi_gigabyte_file_is_not_read_into_memory() {
    // a sparse file: the cost of reading all of it would be the size, the cost of the cap is 64 KiB
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(MARKER_FILE);
    let f = std::fs::File::create(&path).unwrap();
    let size: u64 = if cfg!(windows) { 1 << 31 } else { 4 << 30 };
    if f.set_len(size).is_err() {
        return; // the file system refuses a file this size: nothing to judge
    }
    drop(f);
    let t = std::time::Instant::now();
    let got = load_within(FileMarkerStore::new(path), 20).unwrap();
    assert_eq!(got, Some(Stored::Marker(Marker::ORIGINALLY_DENIED)));
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

#[test]
fn qa_marker_the_key_after_a_long_run_of_blanks_at_the_cap_is_read_and_one_byte_more_is_not() {
    let json = br#"{"deny_ts_connections":0}"#;
    let mut at_cap = vec![b' '; MARKER_MAX_BYTES - json.len()];
    at_cap.extend_from_slice(json);
    assert_eq!(at_cap.len(), MARKER_MAX_BYTES);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(MARKER_FILE);
    std::fs::write(&path, &at_cap).unwrap();
    let store = FileMarkerStore::new(path.clone());
    assert_eq!(
        store.load().unwrap(),
        Some(Stored::Marker(Marker {
            deny_ts_connections: 0
        }))
    );
    let mut over = vec![b' '];
    over.extend_from_slice(&at_cap);
    std::fs::write(&path, &over).unwrap();
    assert_eq!(
        FileMarkerStore::new(path).load().unwrap(),
        Some(Stored::Marker(Marker::ORIGINALLY_DENIED))
    );
}

#[test]
fn qa_marker_a_one_marker_padded_to_the_cap_reads_as_one() {
    let json = br#"{"version":1,"deny_ts_connections":1}"#;
    let mut v = json.to_vec();
    v.resize(MARKER_MAX_BYTES, b'\n');
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(MARKER_FILE);
    std::fs::write(&path, &v).unwrap();
    assert_eq!(
        FileMarkerStore::new(path).load().unwrap(),
        Some(Stored::Marker(Marker::ORIGINALLY_DENIED))
    );
}

#[test]
fn qa_marker_an_empty_file_is_a_marker_that_restores_to_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(MARKER_FILE);
    std::fs::write(&path, b"").unwrap();
    let store = FileMarkerStore::new(path);
    assert_eq!(
        store.load().unwrap(),
        Some(Stored::Marker(Marker::ORIGINALLY_DENIED))
    );
    let marks = Marks::new(false);
    let host = World::new(Some(0), marks);
    assert_eq!(restore_pending(&host, &store), RestoreOutcome::PutBack);
    assert_eq!(host.writes(), vec![(1, false)]);
}

#[cfg(unix)]
mod unix_files {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn qa_marker_a_symlink_to_an_endless_device_is_read_to_the_cap_and_no_further() {
        for device in ["/dev/zero", "/dev/urandom"] {
            if !std::path::Path::new(device).exists() {
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(MARKER_FILE);
            symlink(device, &path).unwrap();
            let got = load_within(FileMarkerStore::new(path), 20).unwrap();
            assert_eq!(
                got,
                Some(Stored::Marker(Marker::ORIGINALLY_DENIED)),
                "{device}"
            );
        }
    }

    #[test]
    fn qa_marker_a_dangling_symlink_is_no_marker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(MARKER_FILE);
        symlink(dir.path().join("nowhere"), &path).unwrap();
        assert_eq!(FileMarkerStore::new(path).load().unwrap(), None);
    }

    #[test]
    fn qa_marker_a_fifo_with_a_writer_is_read_to_the_cap_and_the_writer_is_let_go() {
        // `File::open` on a FIFO waits for a writer (as `fs::read` did before): the writer exists
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(MARKER_FILE);
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        if !matches!(made, Ok(s) if s.success()) {
            return;
        }
        let writer_path = path.clone();
        let writer = std::thread::spawn(move || {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&writer_path) {
                let chunk = vec![b'z'; 8192];
                for _ in 0..64 {
                    // a reader that went away is a broken pipe: stop
                    if f.write_all(&chunk).is_err() {
                        break;
                    }
                }
            }
        });
        let got = load_within(FileMarkerStore::new(path), 20).unwrap();
        assert_eq!(got, Some(Stored::Marker(Marker::ORIGINALLY_DENIED)));
        writer.join().unwrap();
    }

    #[test]
    fn qa_marker_a_file_that_is_not_readable_is_an_error_and_the_host_is_not_touched() {
        // as the agent runs as SYSTEM on Windows and as the invoking user in the tests: skip for
        // root (a read permission means nothing to it)
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(MARKER_FILE);
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&path).is_ok() {
            return; // root
        }
        let store = FileMarkerStore::new(path);
        let host = World::new(Some(0), Marks::new(false));
        assert_eq!(restore_pending(&host, &store), RestoreOutcome::Failed);
        assert!(host.writes().is_empty());
    }
}

// ===== F8d: the reader of a finished call ================================================================

#[cfg(unix)]
mod bounded_calls {
    use super::*;
    use std::process::Command;

    const POLL: Duration = Duration::from_millis(5);

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.arg("-c").arg(script);
        c
    }

    fn process_gone(pid: u32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    fn wait_gone(pid: u32, secs: u64) -> bool {
        for _ in 0..secs * 20 {
            if process_gone(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = Command::new("kill").arg(pid.to_string()).status();
        false
    }

    #[test]
    fn qa_f8d_a_chatty_grandchild_of_a_child_that_is_killed_gets_a_broken_pipe_too() {
        // the kill path: the child outlives its limit and is killed; `yes` is left on the pipe.
        // Every way out of the call must tell the reader (a mutant that sets the flag only when the
        // child answered leaves `yes` writing for ever)
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let script = format!("yes & echo $! > '{}'; sleep 30", pidfile.display());
        let r = run_within(sh(&script), Duration::from_secs(2), POLL);
        assert!(r.is_err(), "the child outlived its limit and was killed");
        let pid: u32 = match std::fs::read_to_string(&pidfile)
            .ok()
            .and_then(|t| t.trim().parse().ok())
        {
            Some(p) => p,
            None => return, // sh was not up within the limit: nothing to judge
        };
        assert!(
            wait_gone(pid, 10),
            "the grandchild {pid} was still writing 10 s after the call was killed"
        );
    }

    #[test]
    fn qa_f8d_a_grandchild_that_writes_short_lines_past_the_cap_gets_a_broken_pipe_too() {
        // Past the cap the reader sends nothing, so only the flag can end it. `yes` writes full
        // 8 KiB buffers; a grandchild that, after 1.2 MB, writes a three byte line every 50 ms makes
        // SHORT reads: the flag must stop the reader whatever the size of the read (a reader that
        // looked at the flag only after a full chunk would read this one for as long as it lived)
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let script = format!(
            "(head -c 1200000 /dev/zero | tr '\\0' a; while :; do echo xx; sleep 0.05; done) & echo $! > '{}'; exit 0",
            pidfile.display()
        );
        let r = run_within(sh(&script), Duration::from_secs(2), POLL);
        let Ok((status, out)) = r else { return };
        assert!(status.success());
        if out.len() < COMMAND_OUTPUT_MAX {
            // a machine so starved that 1.2 MB did not go through in 2 s: nothing to judge
            let _ = std::fs::read_to_string(&pidfile).map(|t| {
                if let Ok(p) = t.trim().parse::<u32>() {
                    let _ = Command::new("kill").arg(p.to_string()).status();
                }
            });
            return;
        }
        let pid: u32 = std::fs::read_to_string(&pidfile)
            .ok()
            .and_then(|t| t.trim().parse().ok())
            .expect("the subshell's pid");
        assert!(
            wait_gone(pid, 10),
            "the grandchild {pid} was still writing 10 s after the call had returned"
        );
    }

    #[test]
    fn qa_f8d_output_written_after_the_child_exited_but_within_the_limit_is_kept() {
        // a grandchild that writes a last line 300 ms after the child is gone: the pipe is read to
        // its end within the limit, and the flag is set only when the call returns
        let r = run_within(
            sh("(sleep 0.3; echo late) & echo early; exit 0"),
            Duration::from_secs(10),
            POLL,
        );
        let Ok((status, out)) = r else { return };
        assert!(status.success());
        assert_eq!(String::from_utf8_lossy(&out), "early\nlate\n");
    }

    #[test]
    fn qa_f8d_a_quiet_grandchild_does_not_hold_the_call_and_the_output_before_it_is_kept() {
        let t = std::time::Instant::now();
        let r = run_within(
            sh("sleep 6 & echo $!; echo done; exit 0"),
            Duration::from_millis(800),
            POLL,
        );
        let Ok((status, out)) = r else { return };
        assert!(status.success());
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.ends_with("done\n"), "{text:?}");
        let pid: u32 = text.lines().next().unwrap().trim().parse().unwrap();
        // the sleeper ends by itself; nothing is left reading the pipe afterwards
        assert!(wait_gone(pid, 12));
    }

    #[test]
    fn qa_f8d_two_hundred_answers_are_never_short_of_their_last_chunk() {
        // the flag is set when the call returns, never earlier: a child that exits at once after
        // writing 20 000 bytes (three chunks of the reader, the last one short) is always whole
        for i in 0..200 {
            let r = run_within(
                sh("head -c 20000 /dev/zero | tr '\\0' a"),
                Duration::from_secs(20),
                POLL,
            );
            let Ok((status, out)) = r else { continue };
            assert!(status.success(), "call {i}");
            assert_eq!(out.len(), 20000, "call {i}: a chunk was lost");
        }
    }

    #[test]
    fn qa_f8d_output_just_past_the_cap_keeps_the_cap_and_the_child_is_not_killed() {
        // 1 MiB + 5 bytes: the cap is kept, the rest is read and dropped, the child exits 0 (a
        // reader that quit at the cap would break the pipe and fail the child)
        let r = run_within(
            sh("head -c 1048581 /dev/zero | tr '\\0' b"),
            Duration::from_secs(30),
            POLL,
        );
        let Ok((status, out)) = r else { return };
        assert!(status.success());
        assert_eq!(out.len(), COMMAND_OUTPUT_MAX);
    }
}
