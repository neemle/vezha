//! VEZHA-26 E-VIEW-3 QA: attacks on the end-of-bridge guard (`EndOfBridge`, `bridge_thread_main`)
//! and on the re-check in `start_rdp`, beyond what `bridge_guard_tests` plays.
//!
//! * `the_guard_of_a_runtime_that_is_gone_does_not_panic`: the agent's runtime shut down before the
//!   bridge thread ended (the agent is going away): the guard's `Drop` must not panic (a panic in
//!   a `Drop` that runs during an unwind aborts the process).
//! * `one_bridge_future_at_a_time_under_many_concurrent_failing_logins`: the invariant of F-QA-2
//!   under a storm from many tasks, with bridges that fail at once and bridges that take a moment:
//!   never two bridge futures of one session at the same time, and the session ends with no route
//!   and one capture loop.
//! * two repros of the QA's findings, red on the E-VIEW-3 tip and un-ignored by E-VIEW-4 with
//!   their one-line fixes: F-QA-6 a login that arrives after the bridge thread has ended and
//!   before `bridge_ended` ran went into a closed channel and was lost; F-QA-7 `bridge_ended` ran
//!   after the bridge's runtime was torn down, so a blocking task of the bridge that outlives its
//!   future held up the route and the stream restart (before the slice it ran before the teardown).

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::platform::{Bridge, BridgeJob};
use super::testing::{scripted_platform, BridgeScript, RecordingCapture};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..5000 {
        if cond() {
            return;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("never happened: {what}");
}

async fn route_is_set(mgr: &VncManager, id: &str) -> bool {
    mgr.sessions
        .read()
        .await
        .get(id)
        .is_some_and(|e| e.rdp_input.is_some())
}

async fn until_route_freed(mgr: &VncManager, id: &str) {
    for _ in 0..5000 {
        if !route_is_set(mgr, id).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("the route of {id} was never freed");
}

/// A bridge that counts how many of its futures are alive at once and fails after `hold`.
struct CountingBridge {
    runs: AtomicUsize,
    alive: AtomicUsize,
    max_alive: AtomicUsize,
    hold: Duration,
}

impl CountingBridge {
    fn new(hold: Duration) -> Arc<Self> {
        Arc::new(Self {
            runs: AtomicUsize::new(0),
            alive: AtomicUsize::new(0),
            max_alive: AtomicUsize::new(0),
            hold,
        })
    }
}

impl Bridge for CountingBridge {
    fn run(&self, mut job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            self.runs.fetch_add(1, Ordering::SeqCst);
            let now = self.alive.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_alive.fetch_max(now, Ordering::SeqCst);
            if self.hold.is_zero() {
                tokio::task::yield_now().await;
            } else {
                // like a live bridge it reads its input meanwhile
                let _ = tokio::time::timeout(self.hold, async {
                    while job.input_rx.recv().await.is_some() {}
                })
                .await;
            }
            self.alive.fetch_sub(1, Ordering::SeqCst);
        })
    }
}

async fn manager_with(
    bridge: Arc<dyn Bridge>,
) -> (
    VncManager,
    Arc<RecordingCapture>,
    mpsc::Receiver<AgentToServer>,
) {
    let (platform, capture, _unused) = scripted_platform(BridgeScript::NeverConnects, true);
    let platform = platform.with_bridge(bridge);
    let (tx, rx) = mpsc::channel(4096);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    (mgr, capture, rx)
}

// ----- the guard where the agent's runtime is gone -----------------------------------------------

/// The agent's runtime is shut down while the bridge thread still runs (the process is exiting):
/// when the thread ends the guard has a handle to a runtime that no longer exists. `Handle::spawn`
/// on it must be a no-op and not a panic (a panic in `drop` during the unwind of a panicking bridge
/// would abort the process).
#[test]
fn the_guard_of_a_runtime_that_is_gone_does_not_panic() {
    let doomed = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    // the manager is built on the runtime that is about to go (it spawns its reaper there)
    let (mgr, capture, end, _route, _route_rx, _rx) = doomed.block_on(async {
        let (platform, capture, _b) = scripted_platform(BridgeScript::NeverConnects, true);
        let (tx, rx) = mpsc::channel(8);
        let mgr = VncManager::for_test_with(tx.clone(), IdlePolicy::default(), platform);
        let (route, route_rx) = input_queue::channel();
        let end = EndOfBridge {
            agent_rt: tokio::runtime::Handle::current(),
            sessions: mgr.sessions.clone(),
            sid: "s".to_owned(),
            bridge: route.downgrade(),
            capture: mgr.platform.capture.clone(),
            tx,
        };
        (mgr, capture, end, route, route_rx, rx)
    });
    drop(doomed); // the agent's runtime is gone
                  // the thread of the bridge, panicking: the guard drops during the unwind
    let joined = std::thread::spawn(move || {
        bridge_thread_main(end, build_bridge_runtime, || async {
            panic!("the bridge panics while the agent exits (a QA test)")
        })
    })
    .join();
    assert!(
        joined.is_err(),
        "it was the bridge's own panic, not an abort from the guard"
    );
    assert_eq!(capture.starts(), 0, "no runtime: nothing was started");
    drop(mgr);
}

// ----- F-QA-2 under a storm ----------------------------------------------------------------------

/// Eight tasks send 60 logins each to ONE session whose bridges fail at once (and, in the second
/// round, hold the session for a moment and read their input). The bridges come and go; at no
/// moment are two futures of the bridge alive, and when it is over the route is free and exactly one
/// capture loop runs (the invariant of the E-VIEW-2 QA, now with concurrent senders).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_bridge_future_at_a_time_under_many_concurrent_failing_logins() {
    for hold in [Duration::ZERO, Duration::from_millis(3)] {
        let bridge = CountingBridge::new(hold);
        let (mgr, capture, _rx) = manager_with(bridge.clone()).await;
        let mgr = Arc::new(mgr);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let m = mgr.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..60 {
                    m.handle_input("s", LOGIN).await;
                    tokio::task::yield_now().await;
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        // quiescence: every bridge that started has ended and its end was handled
        until("every bridge ended", || {
            bridge.alive.load(Ordering::SeqCst) == 0
        })
        .await;
        until_route_freed(&mgr, "s").await;
        until("one capture loop", || capture.running() == 1).await;
        for _ in 0..30 {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let (runs, max_alive) = (
            bridge.runs.load(Ordering::SeqCst),
            bridge.max_alive.load(Ordering::SeqCst),
        );
        println!(
            "QAEV3 storm hold={hold:?}: bridges started {runs}, most alive at once {max_alive}, loop starts {}",
            capture.starts()
        );
        assert!(runs >= 1);
        assert_eq!(
            max_alive, 1,
            "two bridge futures of one session were alive at once"
        );
        assert_eq!(capture.running(), 1, "one capture loop at the end");
        assert!(!route_is_set(&mgr, "s").await);
        // every bridge that started handed the stream back at most once (the session's own start plus
        // one per bridge; a bridge whose dead route a later login replaced would hand nothing back,
        // which is what the fix of F-QA-6 does): never more, and the last one did
        assert!(
            (2..=1 + runs).contains(&capture.starts()),
            "{} loop starts for {runs} bridges",
            capture.starts()
        );
        mgr.stop_session("s").await;
    }
}

// ----- F-QA-6 (red on the E-VIEW-3 tip, fixed in E-VIEW-4): a login between the end of the thread and `bridge_ended` --------------

/// The window the dev named ("a login arriving just before `bridge_ended` clears the route still
/// reaches the dead bridge"), made DETERMINISTIC: the test runs on a current-thread runtime and does
/// not yield, so the task the guard spawns on the agent's runtime cannot run; the bridge thread is
/// really over (its input channel is closed). A login now finds a route that is `Some` but dead:
/// `handle_input` (and the re-check in `start_rdp`) send into it, ignore the error, and the login
/// is lost: no bridge, no `rdp_connecting`; the viewer's own 15 s login deadline is what ends it.
///
/// The fix is `is_closed()` on the route (a closed route is no route: fall through to `start_rdp`,
/// which replaces it; `bridge_ended` of the dead bridge then finds a route that is not its own and
/// does nothing). Red on the E-VIEW-3 tip; fixed in E-VIEW-4 as written here (checked first in a copy of the tree: with that fix, in `handle_input`
/// and in the re-check of `start_rdp`, this passes and so do all the other `vnc::bridge` tests,
/// PROVIDED the `ScriptedBridge` double of `testing.rs` keeps its input receiver (it destructures
/// the job with `..`, edition 2021 captures only the fields it names, so the receiver is dropped
/// when `run` returns and every scripted route looks closed from the start; the real bridge holds
/// its receiver to the end): bind `input_rx: _keep_alive` there, done in E-VIEW-4).
#[tokio::test(flavor = "current_thread")]
async fn a_login_between_the_end_of_the_bridge_thread_and_its_end_handling_starts_a_bridge() {
    let bridge = CountingBridge::new(Duration::ZERO);
    let (mgr, capture, _rx) = manager_with(bridge.clone()).await;
    mgr.handle_input("s", LOGIN).await; // the first bridge: ends at once, on its own thread
                                        // wait WITHOUT yielding to the runtime until that thread is over: its route is closed
    let mut over = false;
    for _ in 0..10_000 {
        if let Ok(map) = mgr.sessions.try_read() {
            if map
                .get("s")
                .and_then(|e| e.rdp_input.as_ref())
                .is_some_and(|tx| tx.is_closed())
            {
                over = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(over, "the bridge thread never ended");
    assert_eq!(
        capture.starts(),
        1,
        "the end is not handled yet (this runtime has not run the task)"
    );

    // the viewer's next login, in that window
    mgr.handle_input("s", LOGIN).await;
    // let the runtime run: the first bridge's end is handled
    until_route_freed(&mgr, "s").await;
    until("the second login's bridge or the restart settled", || {
        bridge.runs.load(Ordering::SeqCst) >= 2 || capture.running() == 1
    })
    .await;
    for _ in 0..40 {
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        bridge.runs.load(Ordering::SeqCst),
        2,
        "the second login was lost: it went into the closed channel of the first bridge"
    );
}

// ----- F-QA-7 (red on the E-VIEW-3 tip, fixed in E-VIEW-4): the end is handled before the runtime of the bridge is torn down -------

/// `bridge_ended` used to be spawned right after `block_on` returned, BEFORE the thread's runtime was
/// dropped; the guard of this slice runs after the runtime is dropped (the doc says "as the call did
/// before": it did not). Dropping a runtime waits for its blocking tasks, so a bridge that leaves a
/// blocking task behind (a DNS lookup of a Kerberos KDC through `reqwest`, `spawn_blocking` of the
/// host guard) holds up the freeing of the route and the restart of the stream for as long as that
/// task runs. Here the task waits on a gate; the end must be handled while it waits. Red on the E-VIEW-3 tip, green with the fix.
///
/// The fix is the order of two locals in `bridge_thread_main` (`end` moved into a local declared AFTER
/// the runtime drops it first): no new mechanism.
#[test]
fn the_end_of_a_bridge_is_handled_while_a_blocking_task_of_its_runtime_still_runs() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (platform, capture, _b) = scripted_platform(BridgeScript::NeverConnects, true);
        let (tx, _rx) = mpsc::channel(64);
        let mgr = VncManager::for_test_with(tx.clone(), IdlePolicy::default(), platform);
        mgr.start_session("s", 50, 10).await;
        let (route, _route_rx) = input_queue::channel();
        {
            let mut map = mgr.sessions.write().await;
            let entry = map.get_mut("s").unwrap();
            entry.capture_cancel.cancel();
            entry.rdp_input = Some(route.clone());
        }
        let end = EndOfBridge {
            agent_rt: tokio::runtime::Handle::current(),
            sessions: mgr.sessions.clone(),
            sid: "s".to_owned(),
            bridge: route.downgrade(),
            capture: mgr.platform.capture.clone(),
            tx,
        };
        let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let witness = started.clone();
        let thread = std::thread::spawn(move || {
            bridge_thread_main(end, build_bridge_runtime, move || async move {
                // a blocking task of the bridge's own runtime that outlives the bridge future
                drop(tokio::task::spawn_blocking(move || {
                    witness.store(true, Ordering::SeqCst);
                    let _ = gate_rx.recv();
                }));
                while !started.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
            })
        });
        // the bridge future is over; the blocking task still waits on its gate. Its end must be handled.
        let mut handled = false;
        for _ in 0..1500 {
            if !route_is_set(&mgr, "s").await && capture.starts() == 2 {
                handled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        gate_tx.send(()).unwrap(); // release the blocking task so that the thread can end
        thread.join().unwrap();
        assert!(
            handled,
            "the route stayed set and the stream stayed down for 3 s while a blocking task of the bridge ran"
        );
    });
}

// ----- E-VIEW-5 (E4-1, F-QA-13): the thread of a bridge gives its allocator heap back -----------

/// A bridge that notes the thread it runs on.
struct ThreadBridge {
    threads: std::sync::Mutex<Vec<std::thread::ThreadId>>,
}

impl Bridge for ThreadBridge {
    fn run(&self, _job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            self.threads
                .lock()
                .unwrap()
                .push(std::thread::current().id());
        })
    }
}

/// The bridge encodes JPEG frames on its thread, and a thread that ends leaves its allocator heap
/// behind on the windows-gnu build (QA F-QA-13, measured: about 10.5 MiB per fresh thread that
/// encodes). E-VIEW-4 kept the threads in a pool; E-VIEW-5 (E4-1) gives each bridge thread its own
/// life and hands the heap back as the thread ends (`thread_heap`). Through the real `start_rdp`:
/// every bridge runs on a thread of its own, and every one of those threads calls the manager's
/// heap hook as its last act (the hook is a recorder here: the production one is a no-op off
/// Windows).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_thread_of_every_bridge_gives_its_heap_back_when_it_ends() {
    static GAVE_BACK: std::sync::Mutex<Vec<std::thread::ThreadId>> =
        std::sync::Mutex::new(Vec::new());
    fn record() {
        GAVE_BACK.lock().unwrap().push(std::thread::current().id());
    }
    let bridge = Arc::new(ThreadBridge {
        threads: std::sync::Mutex::new(Vec::new()),
    });
    let (mut mgr, _capture, _rx) = manager_with(bridge.clone()).await;
    mgr.heap_done = record;
    for round in 1..=12 {
        mgr.handle_input("s", LOGIN).await;
        until("the bridge ran", || {
            bridge.threads.lock().unwrap().len() == round
        })
        .await;
        until_route_freed(&mgr, "s").await;
    }
    let ids = bridge.threads.lock().unwrap().clone();
    let distinct: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(
        distinct.len(),
        12,
        "each bridge has a thread of its own: {ids:?}"
    );
    // the hook is the thread's last act, after the end of the bridge was handed over: wait for it
    until("every bridge thread gave its heap back", || {
        let gave = GAVE_BACK.lock().unwrap();
        ids.iter().all(|id| gave.contains(id))
    })
    .await;
    mgr.stop_session("s").await;
}

// ----- E-VIEW-4: a session's own start must not start a loop that a login has stopped already -----

/// `start_session` registers the session, says `Started` (an await), THEN starts its capture loop. A
/// login that comes in between stops the loop that has not started yet (`start_rdp` cancels the
/// session's capture token) and its bridge can fail and hand a NEW loop back before the original start
/// goes on; the original start then ran a second loop on a token that was cancelled before it began,
/// which the strict capture of `replacing_the_session_between_logins_never_overlaps_two_capture_loops`
/// counted as an overlap (flaky under load: found by the E-STALL-2 dev). Made deterministic: the two
/// halves of `start_session` are driven by hand, with the cancel the login does in between.
#[tokio::test(flavor = "current_thread")]
async fn a_start_whose_capture_token_a_login_cancelled_in_between_starts_no_loop() {
    let (platform, capture, _bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);

    let (_, cancelled) = mgr.register_session("s", 50, 10).await;
    cancelled.cancel(); // the login of `start_rdp`, between the registration and the start
    mgr.start_registered("s", 50, 10, cancelled).await;
    assert_eq!(
        capture.starts(),
        0,
        "a loop was started on a capture token that was cancelled before it began"
    );

    // the same start with a token that is alive starts its loop, as before
    let (_, alive) = mgr.register_session("t", 50, 10).await;
    mgr.start_registered("t", 50, 10, alive).await;
    assert_eq!(capture.starts(), 1);
}
