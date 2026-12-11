//! VEZHA-26 E-VIEW-4 QA: attacks on the flaky-race fix (`start_registered` starts no capture loop on
//! a token that is already cancelled, the check and the start under the registry lock).
//!
//! * the check is made AFTER the registry lock is taken, not before it: a writer (a login in
//!   `start_rdp`) that holds the lock while it cancels the token is seen;
//! * no deadlock with a reader that is held and a writer that is queued (tokio's lock is fair: a
//!   reader that arrives behind a queued writer waits for it);
//! * a stopped session and a replaced one start nothing; a live one starts its loop;
//! * under the login/restart storm of the flaky test, NO start path (not only `start_registered`:
//!   `bridge_ended` too) hands the capture a token that is cancelled already.
//!
//! Every wait is bounded only to turn a deadlock into a failure instead of a hang.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use super::platform::Capture;
use super::testing::{platform, scripted_platform, BridgeScript, ScriptedBridge};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

/// Waits for a future that must finish; a deadlock is a failure, not a hang.
async fn within<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), f)
        .await
        .unwrap_or_else(|_| panic!("never finished: {what}"))
}

async fn yield_a_lot() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// The check is made under the lock: a writer that holds the registry while it cancels the token
/// (the login of `start_rdp`) is seen by a start that was waiting for the lock. A check made BEFORE
/// the lock would pass (the token was alive when it looked) and then start on a cancelled token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_that_waits_for_the_registry_sees_the_cancel_of_the_writer_it_waited_for() {
    let (platform, capture, _bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, mut rx) = mpsc::channel(64);
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));
    let (_, token) = mgr.register_session("s", 50, 10).await;

    let writer = mgr.sessions.write().await; // a login holds the registry
    let start = {
        let (mgr, token) = (mgr.clone(), token.clone());
        tokio::spawn(async move { mgr.start_registered("s", 50, 10, token).await })
    };
    // the start says `Started` BEFORE it looks at the token and the registry: once that frame is
    // here it is on its way to the lock (a check made before the lock has passed or is about to)
    within("the Started frame", rx.recv()).await.unwrap();
    yield_a_lot().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(capture.starts(), 0, "the start did not wait for the lock");
    token.cancel(); // what the login does under the write lock
    drop(writer);
    within("the start", start).await.unwrap();
    assert_eq!(
        capture.starts(),
        0,
        "a loop was started on a token the writer cancelled while the start waited"
    );
}

/// The same wait with no cancel: the start goes on when the writer is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_that_waits_for_the_registry_goes_on_when_nothing_was_cancelled() {
    let (platform, capture, _bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));
    let (_, token) = mgr.register_session("s", 50, 10).await;
    let writer = mgr.sessions.write().await;
    let start = {
        let mgr = mgr.clone();
        tokio::spawn(async move { mgr.start_registered("s", 50, 10, token).await })
    };
    yield_a_lot().await;
    assert_eq!(capture.starts(), 0);
    drop(writer);
    within("the start", start).await.unwrap();
    assert_eq!(capture.starts(), 1);
}

/// No deadlock: a reader is held, a writer queues behind it, the start queues behind the writer
/// (tokio's lock is fair), the reader lets go: the writer runs, then the start. All three finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_held_reader_a_queued_writer_and_a_start_do_not_deadlock() {
    let (platform, capture, _bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));
    let (_, token) = mgr.register_session("s", 50, 10).await;
    let reader = mgr.sessions.read().await;
    let writer = {
        let mgr = mgr.clone();
        tokio::spawn(async move {
            let _w = mgr.sessions.write().await;
        })
    };
    yield_a_lot().await;
    let start = {
        let mgr = mgr.clone();
        tokio::spawn(async move { mgr.start_registered("s", 50, 10, token).await })
    };
    yield_a_lot().await;
    drop(reader);
    within("the writer", writer).await.unwrap();
    within("the start", start).await.unwrap();
    assert_eq!(capture.starts(), 1);
}

/// A session that was stopped, or replaced under its id, between the registration and the start
/// starts nothing (its token was cancelled by the teardown); the live one starts its loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_or_replaced_session_starts_no_loop() {
    let (platform, capture, _bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);

    let (_, stopped) = mgr.register_session("a", 50, 10).await;
    mgr.stop_session("a").await;
    mgr.start_registered("a", 50, 10, stopped).await;
    assert_eq!(capture.starts(), 0, "a stopped session started a loop");

    let (_, old) = mgr.register_session("b", 50, 10).await;
    let (_, new) = mgr.register_session("b", 50, 10).await; // replaces the first under the same id
    mgr.start_registered("b", 50, 10, old).await;
    assert_eq!(capture.starts(), 0, "a replaced session started a loop");
    mgr.start_registered("b", 50, 10, new).await;
    assert_eq!(capture.starts(), 1);

    let (_, all) = mgr.register_session("c", 50, 10).await;
    mgr.stop_all().await;
    mgr.start_registered("c", 50, 10, all).await;
    assert_eq!(capture.starts(), 1, "stop_all left a start through");
}

/// A service-mode session (a machine with no screen: `start` answers "no loop") whose token is
/// alive still gets its heartbeat from the start; one whose token is cancelled gets none from here
/// (`start_rdp` begins it itself when it takes the session over).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cancelled_start_of_a_service_session_begins_no_heartbeat_the_live_one_does() {
    let (platform, _capture, _bridge) = scripted_platform(BridgeScript::NeverConnects, false);
    let (tx, _rx) = mpsc::channel(64);
    let mut mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.heartbeat_every = Some(Duration::from_millis(5));
    let (_, cancelled) = mgr.register_session("s", 50, 10).await;
    cancelled.cancel();
    mgr.start_registered("s", 50, 10, cancelled).await;
    let (_, live) = mgr.register_session("t", 50, 10).await;
    mgr.start_registered("t", 50, 10, live).await;
    let map = mgr.sessions.read().await;
    assert!(
        map.get("t").unwrap().heartbeating,
        "the live service session has no heartbeat"
    );
    assert!(
        !map.get("s").unwrap().heartbeating,
        "the cancelled start began a heartbeat"
    );
}

/// A capture that records, AT the start, whether the token it was handed was already cancelled
/// (the flaky test's strict capture only sees an overlap; this one sees the cause).
struct CancelledAtStart {
    tokens: Mutex<Vec<CancellationToken>>,
    cancelled_at_start: AtomicUsize,
}

impl Capture for CancelledAtStart {
    fn start(
        &self,
        _sid: String,
        _tx: mpsc::Sender<AgentToServer>,
        _quality: u8,
        _fps: u32,
        cancel: CancellationToken,
    ) -> bool {
        if cancel.is_cancelled() {
            self.cancelled_at_start.fetch_add(1, Ordering::SeqCst);
        }
        self.tokens.lock().unwrap().push(cancel);
        true
    }
}

/// The login/restart storm of the flaky test (300 logins against 60 restarts and stops, bridges that
/// fail at once, on 4 threads), repeated: NO path starts a capture loop on a token that is
/// cancelled already, and the session ends with exactly one live loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_the_login_storm_no_path_starts_a_loop_on_a_cancelled_token() {
    let spy = Arc::new(CancelledAtStart {
        tokens: Mutex::new(Vec::new()),
        cancelled_at_start: AtomicUsize::new(0),
    });
    let base = platform().0;
    let bridge = ScriptedBridge::new(BridgeScript::NeverConnects);
    let platform = VncPlatform::new(spy.clone(), base.host.clone())
        .with_bridge(bridge.clone())
        .with_rdp_bridge(true);
    let (tx, _rx) = mpsc::channel(1 << 16);
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));
    mgr.start_session("s", 50, 10).await;
    let logins = {
        let mgr = mgr.clone();
        tokio::spawn(async move {
            for _ in 0..300 {
                mgr.handle_input("s", LOGIN).await;
                tokio::task::yield_now().await;
            }
        })
    };
    let restarts = {
        let mgr = mgr.clone();
        tokio::spawn(async move {
            for i in 0..60 {
                if i % 2 == 0 {
                    mgr.start_session("s", 50, 10).await;
                } else {
                    mgr.stop_session("s").await;
                    mgr.start_session("s", 50, 10).await;
                }
                tokio::task::yield_now().await;
            }
        })
    };
    within("the logins", logins).await.unwrap();
    within("the restarts", restarts).await.unwrap();
    for _ in 0..5000 {
        if bridge.ended() == bridge.runs() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(bridge.ended(), bridge.runs(), "a bridge never ended");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        spy.cancelled_at_start.load(Ordering::SeqCst),
        0,
        "a capture loop was started on a token that was cancelled already"
    );
    let live = spy
        .tokens
        .lock()
        .unwrap()
        .iter()
        .filter(|t| !t.is_cancelled())
        .count();
    assert_eq!(live, 1, "the one session ends with one live loop");
}
