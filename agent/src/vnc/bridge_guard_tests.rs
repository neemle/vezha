//! VEZHA-26 E-VIEW-3 (QA F-QA-1, F-QA-2): the end of an RDP bridge is handled on EVERY way the
//! thread of the bridge can go, and two logins of one session cannot start two bridges.
//!
//! F-QA-1: `bridge_ended` (frees the viewer's input route, brings the desktop stream back) used to
//! follow `block_on` on the bridge thread, so a bridge that panicked, a runtime that could not be
//! built and a thread that could not be spawned all skipped it. It runs from the `Drop` of a guard
//! made before the thread exists (`EndOfBridge`); the ways out are played here on the REAL
//! `bridge_thread_main` and the real manager, with the doubles of `vnc::testing`.
//!
//! F-QA-2: `handle_input` finds no route under a read lock, `start_rdp` takes the write lock after:
//! the route is looked at again under the write lock.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use super::platform::{Bridge, BridgeJob};
use super::testing::{scripted_platform, BridgeScript, RecordingCapture};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

/// Wait (real time: the bridge runs on a thread of its own) until `cond` holds.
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

/// A bridge that panics on every run and counts its runs.
struct PanickingBridge {
    runs: AtomicUsize,
}

impl Bridge for PanickingBridge {
    fn run(&self, _job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { panic!("the bridge panics (a test)") })
    }
}

/// A bridge that stays up and records every message it is sent, like the live one.
struct RecordingBridge {
    runs: AtomicUsize,
    got: Mutex<Vec<Vec<u8>>>,
}

impl Bridge for RecordingBridge {
    fn run(&self, mut job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            loop {
                tokio::select! {
                    _ = job.cancel.cancelled() => return,
                    msg = job.input_rx.recv() => match msg {
                        Some(m) => self.got.lock().unwrap().push(m),
                        None => return,
                    },
                }
            }
        })
    }
}

/// A manager with a session that has a bridge route set by hand (no thread, no bridge): the state
/// a bridge thread leaves behind when it goes, and the guard of that bridge.
struct Stage {
    mgr: VncManager,
    capture: Arc<RecordingCapture>,
    // keeps the route alive: the guard holds only a weak handle to it
    _route: input_queue::InputTx,
}

async fn stage() -> (Stage, EndOfBridge) {
    let (platform, capture, _bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx.clone(), IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    assert_eq!(capture.running(), 1, "the session streams");
    let (route, _rx) = input_queue::channel();
    {
        // what `start_rdp` does when it accepts a login
        let mut map = mgr.sessions.write().await;
        let entry = map.get_mut("s").unwrap();
        entry.capture_cancel.cancel();
        entry.rdp_input = Some(route.clone());
    }
    assert!(route_is_set(&mgr, "s").await);
    let end = EndOfBridge {
        agent_rt: tokio::runtime::Handle::current(),
        sessions: mgr.sessions.clone(),
        sid: "s".to_owned(),
        bridge: route.downgrade(),
        capture: mgr.platform.capture.clone(),
        tx,
    };
    (
        Stage {
            mgr,
            capture,
            _route: route,
        },
        end,
    )
}

/// The state every way out must end in: no route, one loop (the old one was stopped by the login),
/// and exactly one restart.
async fn assert_ended_once(st: &Stage) {
    until_route_freed(&st.mgr, "s").await;
    until("the desktop stream is back", || st.capture.running() == 1).await;
    // let a second, wrongly scheduled restart show itself
    for _ in 0..20 {
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        st.capture.starts(),
        2,
        "the session's own loop and ONE restart"
    );
    assert_eq!(st.capture.running(), 1);
}

// ----- F-QA-1: every way out of the thread of a bridge -------------------------------------------

/// Nothing is wrong: the bridge future ends. The end of the bridge is handled (as before the guard).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bridge_thread_that_ends_normally_hands_its_end_to_the_agent() {
    let (st, end) = stage().await;
    std::thread::spawn(move || bridge_thread_main(end, build_bridge_runtime, || async {}))
        .join()
        .unwrap();
    assert_ended_once(&st).await;
}

/// The bridge future panics: the unwind used to pass over `bridge_ended`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bridge_thread_that_panics_hands_its_end_to_the_agent() {
    let (st, end) = stage().await;
    let joined = std::thread::spawn(move || {
        bridge_thread_main(end, build_bridge_runtime, || async {
            panic!("the bridge panics (a test)")
        })
    })
    .join();
    assert!(joined.is_err(), "the thread really panicked");
    assert_ended_once(&st).await;
}

/// The runtime of the bridge cannot be built: the early `return` used to skip `bridge_ended`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bridge_thread_that_cannot_build_its_runtime_hands_its_end_to_the_agent() {
    let (st, end) = stage().await;
    let ran = Arc::new(AtomicUsize::new(0));
    let witness = ran.clone();
    std::thread::spawn(move || {
        bridge_thread_main(
            end,
            || Err(std::io::Error::other("no runtime today")),
            move || {
                witness.fetch_add(1, Ordering::SeqCst);
                async {}
            },
        )
    })
    .join()
    .unwrap();
    assert_eq!(ran.load(Ordering::SeqCst), 0, "the bridge never ran");
    assert_ended_once(&st).await;
}

/// The thread cannot be spawned: `std` drops the closure unrun, and with it the guard it owns. (An
/// operating system that refuses a thread cannot be played here; the drop of the unrun closure is
/// what `Builder::spawn` does with it on that path.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closure_dropped_unrun_hands_its_end_to_the_agent() {
    let (st, end) = stage().await;
    let never_called = move || bridge_thread_main(end, build_bridge_runtime, || async {});
    drop(never_called);
    assert_ended_once(&st).await;
}

/// The end of a bridge whose session is gone starts nothing (the guard hands over; `bridge_ended`
/// decides): a stop that came first leaves no loop behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_guard_of_a_session_that_was_stopped_starts_nothing() {
    let (st, end) = stage().await;
    st.mgr.stop_session("s").await;
    std::thread::spawn(move || {
        bridge_thread_main(end, build_bridge_runtime, || async {
            panic!("the bridge panics (a test)")
        })
    })
    .join()
    .unwrap_err();
    for _ in 0..30 {
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        st.capture.starts(),
        1,
        "no restart for a session that is gone"
    );
    assert_eq!(st.capture.running(), 0);
}

/// The whole path, three times in a row: a login whose bridge PANICS through the real `start_rdp`
/// thread. The route is freed, the desktop stream comes back, and the viewer's NEXT login starts a
/// bridge (before, it went into the closed channel of the dead one and was lost). The QA's own
/// repro of F-QA-1 is `bridge_resume_qa_tests::a_bridge_that_panics_gives_the_desktop_stream_back_and_frees_the_route`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_panicking_bridge_every_later_login_starts_a_bridge_again() {
    let (platform, capture, _unused) = scripted_platform(BridgeScript::NeverConnects, true);
    let bridge = Arc::new(PanickingBridge {
        runs: AtomicUsize::new(0),
    });
    let platform = platform.with_bridge(bridge.clone());
    let (tx, _rx) = mpsc::channel(256);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    for round in 1..=3usize {
        mgr.handle_input("s", LOGIN).await;
        until("the bridge ran", || {
            bridge.runs.load(Ordering::SeqCst) == round
        })
        .await;
        until_route_freed(&mgr, "s").await;
        until("the desktop stream is back", || {
            capture.starts() == round + 1 && capture.running() == 1
        })
        .await;
    }
    assert_eq!(capture.running(), 1);
}

// ----- F-QA-2: two logins at once -----------------------------------------------------------------

/// (The QA's own repro of F-QA-2, eight tasks at once for 100 rounds, is
/// `bridge_resume_qa_tests::concurrent_logins_of_one_session_start_one_bridge`.)
///
/// The window itself, played by hand and deterministic: a login that passed the read lock when
/// there was no route reaches `start_rdp` after another login has started the bridge. It is routed
/// to that bridge (like any message that comes while one runs), not into a second bridge, and it is
/// not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_login_that_loses_the_race_for_the_write_lock_goes_to_the_running_bridge() {
    let (platform, capture, _unused) = scripted_platform(BridgeScript::NeverConnects, true);
    let bridge = Arc::new(RecordingBridge {
        runs: AtomicUsize::new(0),
        got: Mutex::new(Vec::new()),
    });
    let platform = platform.with_bridge(bridge.clone());
    let (tx, _rx) = mpsc::channel(256);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("the bridge runs", || {
        bridge.runs.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(route_is_set(&mgr, "s").await);

    // the late login: parsed before the route existed, handed to start_rdp now
    let late = br#"{"type":"rdp_login","username":"late","password":"p"}"#;
    let login = rdp::parse_login(late).expect("a login");
    mgr.start_rdp("s", login, late).await;

    until("the bridge got the late login", || {
        bridge.got.lock().unwrap().iter().any(|m| m == late)
    })
    .await;
    assert_eq!(
        bridge.runs.load(Ordering::SeqCst),
        1,
        "no second bridge for the same session"
    );
    assert_eq!(
        capture.starts(),
        1,
        "and no restart: the bridge is still up"
    );
    assert!(route_is_set(&mgr, "s").await);
    mgr.stop_session("s").await;
}

// ----- E-VIEW-5 (E4-1): the thread of a bridge gives its allocator heap back as it ends -----------

/// The thread of a bridge that ends normally: its own id and the blocking thread of its runtime
/// both call the heap hook, and the end of the bridge is handled as before. The hook of the test is
/// a recorder (off Windows the production hook does nothing).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bridge_thread_that_ends_normally_gives_its_heap_back() {
    static GAVE_BACK: Mutex<Vec<std::thread::ThreadId>> = Mutex::new(Vec::new());
    fn record() {
        GAVE_BACK.lock().unwrap().push(std::thread::current().id());
    }
    let (st, end) = stage().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let witness = seen.clone();
    spawn_bridge_thread(end, record, move || async move {
        let on_blocking = tokio::task::spawn_blocking(|| std::thread::current().id())
            .await
            .unwrap();
        *witness.lock().unwrap() = vec![std::thread::current().id(), on_blocking];
    })
    .unwrap()
    .join()
    .unwrap();
    let ids = seen.lock().unwrap().clone();
    assert_eq!(ids.len(), 2, "the bridge ran");
    let gave = GAVE_BACK.lock().unwrap().clone();
    assert!(
        gave.contains(&ids[0]),
        "the bridge thread kept its heap: {gave:?}"
    );
    assert!(
        gave.contains(&ids[1]),
        "a blocking thread of the bridge's runtime kept its heap: {gave:?}"
    );
    assert_ended_once(&st).await;
}

/// A bridge that panics: the guard runs in the unwind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bridge_thread_that_panics_gives_its_heap_back() {
    static GAVE_BACK: Mutex<Vec<std::thread::ThreadId>> = Mutex::new(Vec::new());
    fn record() {
        GAVE_BACK.lock().unwrap().push(std::thread::current().id());
    }
    let (st, end) = stage().await;
    let seen = Arc::new(Mutex::new(None));
    let witness = seen.clone();
    let joined = spawn_bridge_thread(end, record, move || async move {
        *witness.lock().unwrap() = Some(std::thread::current().id());
        panic!("the bridge panics (a test)")
    })
    .unwrap()
    .join();
    assert!(joined.is_err(), "the thread really panicked");
    let id = seen.lock().unwrap().expect("the bridge ran");
    assert!(
        GAVE_BACK.lock().unwrap().contains(&id),
        "a bridge thread that unwound kept its heap"
    );
    assert_ended_once(&st).await;
}

/// The thread is a plain thread of its own, named for what it is (the diagnostics of a Windows
/// process list show it), and it is not the caller's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bridge_thread_is_a_named_thread_of_its_own() {
    fn nothing() {}
    let (_st, end) = stage().await;
    let name = Arc::new(Mutex::new(None));
    let witness = name.clone();
    let caller = std::thread::current().id();
    spawn_bridge_thread(end, nothing, move || async move {
        *witness.lock().unwrap() = Some((
            std::thread::current().name().map(str::to_owned),
            std::thread::current().id(),
        ));
    })
    .unwrap()
    .join()
    .unwrap();
    let (name, id) = name.lock().unwrap().clone().expect("the bridge ran");
    assert_eq!(name.as_deref(), Some("vezha-rdp"));
    assert_ne!(id, caller);
}
