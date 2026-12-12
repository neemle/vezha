//! VEZHA-26 E-VIEW-2 QA: the restart of the capture loop when an RDP bridge ends, attacked beyond
//! the slice's six tests: a login storm, races between the end of a bridge and a stop, a replace,
//! a `stop_all`, the idle reaper and a second login, the one-loop-at-a-time invariant under many
//! concurrent logins, the order of the viewer-visible messages, a service that must stay
//! unchanged, and a bridge that panics.
//!
//! The invariant every race below ends on: once every bridge of a live session has ended,
//! NO route is set and exactly ONE capture loop runs (a machine with a screen); for a session
//! that is gone, NO loop runs.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use super::platform::{Bridge, BridgeJob, Capture};
use super::testing::{platform, scripted_platform, BridgeScript, ScriptedBridge};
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

async fn route_set(mgr: &VncManager, id: &str) -> Option<bool> {
    mgr.sessions
        .read()
        .await
        .get(id)
        .map(|e| e.rdp_input.is_some())
}

async fn wait_route_freed(mgr: &VncManager, id: &str) {
    for _ in 0..5000 {
        if route_set(mgr, id).await == Some(false) {
            return;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("the bridge of {id} never ended");
}

/// The kinds of the `[0x03] + JSON` statuses, and the number of raw JPEG frames (`0xFF...`), in the
/// order they were queued.
fn wire(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            match v.data.first() {
                Some(0x03) => {
                    let j: serde_json::Value = serde_json::from_slice(&v.data[1..]).unwrap();
                    out.push(j["type"].as_str().unwrap_or("").to_owned());
                }
                Some(0xFF) => out.push("raw".to_owned()),
                _ => out.push("other".to_owned()),
            }
        }
    }
    out
}

// ----- a login storm ------------------------------------------------------------------------

/// 200 failed sign-ins in a row (the user mashing the button): every cycle ends with exactly one
/// loop and a free route, nothing accumulates, the registry holds the newest token, and the
/// viewer was told about every cycle.
#[tokio::test]
async fn a_storm_of_200_failed_logins_leaves_one_loop_one_route_and_the_newest_token() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, mut rx) = mpsc::channel(4096);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    for i in 0..200usize {
        mgr.handle_input("s", LOGIN).await;
        until("the bridge ended", || bridge.ended() == i + 1).await;
        wait_route_freed(&mgr, "s").await;
        assert_eq!(capture.running(), 1, "cycle {i}: exactly one loop runs");
        assert_eq!(capture.starts(), i + 2, "cycle {i}: one start per cycle");
    }
    assert_eq!(bridge.runs(), 200);
    // every loop but the newest was stopped by the login that followed it
    for n in 0..200 {
        assert!(capture.token(n).is_cancelled(), "loop {n} must be stopped");
    }
    assert!(!capture.token(200).is_cancelled());
    mgr.sessions
        .read()
        .await
        .get("s")
        .unwrap()
        .capture_cancel
        .cancel();
    assert!(
        capture.token(200).is_cancelled(),
        "the registry holds the token of the loop that runs"
    );
    let said = wire(&mut rx);
    assert_eq!(said.iter().filter(|s| *s == "rdp_connecting").count(), 200);
    assert_eq!(said.iter().filter(|s| *s == "rdp_error").count(), 200);
    // and the session still ends cleanly
    mgr.stop_session("s").await;
    assert!(mgr.sessions.read().await.is_empty());
}

/// A service (no screen): the same 200 cycles start nothing, keep no token alive, and the manager
/// asks the capture exactly once per end (it answers "no screen" each time, with no side effect).
#[tokio::test]
async fn a_storm_of_failed_logins_on_a_service_starts_nothing() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::NeverConnects, false);
    let (tx, mut rx) = mpsc::channel(4096);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    for i in 0..200usize {
        mgr.handle_input("s", LOGIN).await;
        until("the bridge ended", || bridge.ended() == i + 1).await;
        wait_route_freed(&mgr, "s").await;
        assert_eq!(capture.running(), 0, "cycle {i}");
    }
    assert_eq!(capture.starts(), 201);
    let said = wire(&mut rx);
    assert!(!said.iter().any(|s| s == "raw"), "a service has no frames");
    assert!(mgr.platform.capabilities().rdp_bridge);
    assert!(!mgr.platform.capabilities().capture);
}

// ----- the end of a bridge is handled once -------------------------------------------------------

/// The same bridge's end handled twice (a double restart): the second does nothing.
#[tokio::test]
async fn the_end_of_one_bridge_restarts_the_loop_once_even_if_handled_twice() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::ConnectsThenEnds, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("connected", || bridge.is_connected()).await;
    let route = mgr
        .sessions
        .read()
        .await
        .get("s")
        .unwrap()
        .rdp_input
        .clone()
        .unwrap()
        .downgrade();
    bridge.end();
    until("ended", || bridge.ended() == 1).await;
    wait_route_freed(&mgr, "s").await;
    assert_eq!(capture.starts(), 2);
    for _ in 0..5 {
        bridge_ended(
            &mgr.sessions,
            "s",
            &route,
            capture.as_ref() as &dyn Capture,
            &mgr.tx,
        )
        .await;
    }
    assert_eq!(capture.starts(), 2, "a bridge's end is handled once");
    assert_eq!(capture.running(), 1);
}

// ----- races -------------------------------------------------------------------------------------

/// After every bridge of session `s` has ended: no route, one loop (or none and no session).
async fn settle_and_check(
    mgr: &VncManager,
    capture: &super::testing::RecordingCapture,
    bridge: &ScriptedBridge,
    round: usize,
    what: &str,
) {
    // let the end handlers run, then end a bridge that a late login started
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        if bridge.is_connected() {
            bridge.end();
        }
    }
    until("every bridge ended", || bridge.ended() == bridge.runs()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    match route_set(mgr, "s").await {
        None => assert_eq!(
            capture.running(),
            0,
            "round {round} ({what}): a session that is gone has no loop"
        ),
        Some(route) => {
            assert!(!route, "round {round} ({what}): no bridge runs, no route");
            assert_eq!(
                capture.running(),
                1,
                "round {round} ({what}): the session has exactly one loop"
            );
            // the registry holds the token of the loop that runs
            let token = mgr
                .sessions
                .read()
                .await
                .get("s")
                .unwrap()
                .capture_cancel
                .clone();
            token.cancel();
            assert_eq!(
                capture.running(),
                0,
                "round {round} ({what}): the token in the registry stops the loop that runs"
            );
        }
    }
}

/// The end of a bridge racing a stop, a replace, a `stop_all` and a second login, on a runtime
/// with real threads. Whatever order wins, the invariant holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_bridge_racing_stop_replace_stop_all_and_a_login_keeps_the_invariant() {
    for round in 0..80usize {
        let (platform, capture, bridge) = scripted_platform(BridgeScript::ConnectsThenEnds, true);
        let (tx, _rx) = mpsc::channel(4096);
        let mgr = Arc::new(VncManager::for_test_with(
            tx,
            IdlePolicy::default(),
            platform,
        ));
        mgr.start_session("s", 50, 10).await;
        mgr.handle_input("s", LOGIN).await;
        until("connected", || bridge.is_connected()).await;
        let kind = round % 5;
        let racer = {
            let mgr = mgr.clone();
            tokio::spawn(async move {
                match kind {
                    0 => mgr.stop_session("s").await,
                    1 => mgr.start_session("s", 50, 10).await,
                    2 => mgr.stop_all().await,
                    3 => mgr.handle_input("s", LOGIN).await,
                    _ => {
                        mgr.stop_session("s").await;
                        mgr.stop_session("s").await;
                    }
                }
            })
        };
        let ender = {
            let bridge = bridge.clone();
            tokio::spawn(async move { bridge.end() })
        };
        let _ = tokio::join!(racer, ender);
        let what = ["stop", "replace", "stop_all", "second login", "double stop"][kind];
        settle_and_check(&mgr, &capture, &bridge, round, what).await;
    }
}

/// The idle reaper takes a session while its bridge is up: the bridge ends on the cancel and the
/// end starts no loop for the reaped session.
#[tokio::test]
async fn a_reaped_session_gets_no_loop_when_its_bridge_ends() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::ConnectsThenEnds, true);
    let (tx, _rx) = mpsc::channel(64);
    let policy = IdlePolicy {
        evict_after: Duration::from_millis(60),
        sweep_every: Duration::from_millis(10),
    };
    let mgr = VncManager::for_test_with(tx, policy, platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("connected", || bridge.is_connected()).await;
    until("the reaper took the session", || {
        // sync check through try_read: the map is only written by the reaper here
        mgr.sessions
            .try_read()
            .map(|m| m.is_empty())
            .unwrap_or(false)
    })
    .await;
    until("the bridge ended", || bridge.ended() == 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(capture.starts(), 1, "no loop for a session the reaper took");
    assert_eq!(capture.running(), 0);
}

/// `stop_all` (the agent's shutdown) while a bridge is up: the end starts nothing.
#[tokio::test]
async fn stop_all_then_the_end_of_a_bridge_starts_nothing() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::ConnectsThenEnds, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("connected", || bridge.is_connected()).await;
    mgr.stop_all().await;
    until("the bridge ended on the cancel", || bridge.ended() == 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(capture.starts(), 1);
    assert_eq!(capture.running(), 0);
}

// ----- one loop at a time, under many concurrent logins -------------------------------------------------

/// A capture that records, at every start, whether an EARLIER loop of any session still ran: the
/// restart must never overlap the loop it replaces (two GDI grabbers at once, two writers of frames).
struct StrictCapture {
    tokens: Mutex<Vec<CancellationToken>>,
    overlaps: AtomicUsize,
}

impl Capture for StrictCapture {
    fn start(
        &self,
        _sid: String,
        _tx: mpsc::Sender<AgentToServer>,
        _quality: u8,
        _fps: u32,
        cancel: CancellationToken,
    ) -> bool {
        let mut tokens = self.tokens.lock().unwrap();
        if tokens.iter().any(|t| !t.is_cancelled()) {
            self.overlaps.fetch_add(1, Ordering::SeqCst);
        }
        tokens.push(cancel);
        true
    }
}

impl StrictCapture {
    fn live(&self) -> usize {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .filter(|t| !t.is_cancelled())
            .count()
    }
}

/// The user mashes the sign-in button 320 times against a bridge that fails at once, on real
/// threads: a loop is never started while another still runs, one bridge at a time, and the
/// session ends with one loop and a free route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mashing_the_sign_in_never_overlaps_two_capture_loops() {
    let strict = Arc::new(StrictCapture {
        tokens: Mutex::new(Vec::new()),
        overlaps: AtomicUsize::new(0),
    });
    let base = platform().0;
    let bridge = ScriptedBridge::new(BridgeScript::NeverConnects);
    let platform = VncPlatform::new(strict.clone(), base.host.clone())
        .with_bridge(bridge.clone())
        .with_rdp_bridge(true);
    let (tx, _rx) = mpsc::channel(1 << 16);
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));
    mgr.start_session("s", 50, 10).await;
    // ONE sender: the agent's command loop awaits every frame (`adapters/commands/session.rs`), so the
    // frames of a session reach `handle_input` one after the other; the concurrency below is the
    // bridge threads and the end handlers racing the next login
    for _ in 0..320 {
        mgr.handle_input("s", LOGIN).await;
        tokio::task::yield_now().await;
    }
    until("every bridge ended", || bridge.ended() == bridge.runs()).await;
    wait_route_freed(&mgr, "s").await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(strict.overlaps.load(Ordering::SeqCst), 0, "no overlap");
    assert_eq!(strict.live(), 1, "one loop at the end");
    assert!(bridge.runs() >= 1 && bridge.runs() <= 320);
    // every bridge hands the stream back once, except a bridge whose closed route a later login
    // replaced before its end was handled: it hands nothing back (E-VIEW-4, QA F-QA-6: a closed
    // route is no route; the later login's bridge restarts the loop when IT ends). The session's own
    // start counts one, and the last bridge always restarts the loop. (701.1: this was an equality,
    // `runs + 1`, which held only while a login could be lost in the closed channel.)
    let starts = strict.tokens.lock().unwrap().len();
    assert!(
        (2..=bridge.runs() + 1).contains(&starts),
        "{starts} loop starts for {} bridges",
        bridge.runs()
    );
}

/// The same, with the end of a connected bridge and a stop interleaved: still no overlap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacing_the_session_between_logins_never_overlaps_two_capture_loops() {
    let strict = Arc::new(StrictCapture {
        tokens: Mutex::new(Vec::new()),
        overlaps: AtomicUsize::new(0),
    });
    let base = platform().0;
    let bridge = ScriptedBridge::new(BridgeScript::NeverConnects);
    let platform = VncPlatform::new(strict.clone(), base.host.clone())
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
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    logins.await.unwrap();
    restarts.await.unwrap();
    until("every bridge ended", || bridge.ended() == bridge.runs()).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(strict.overlaps.load(Ordering::SeqCst), 0, "no overlap");
    assert_eq!(strict.live(), 1, "the one session has one loop");
    assert_eq!(route_set(&mgr, "s").await, Some(false));
}

// ----- what the viewer sees ----------------------------------------------------------------------------

/// A capture whose start sends one raw frame at once, as the live loop's first frame does (its
/// keep-frame timer starts expired). The viewer's "Back to the screen" rule (a raw frame after the
/// failure) depends on the ORDER: the `rdp_error` first, the raw frame after it.
struct FirstFrameCapture;

impl Capture for FirstFrameCapture {
    fn start(
        &self,
        sid: String,
        tx: mpsc::Sender<AgentToServer>,
        _quality: u8,
        _fps: u32,
        _cancel: CancellationToken,
    ) -> bool {
        let _ = tx.try_send(AgentToServer {
            payload: Some(agent_to_server::Payload::VncData(VncData {
                session_id: sid,
                data: vec![0xFF, 0xD8, 0xFF, 0xD9],
                action: VncAction::Frame.into(),
            })),
        });
        true
    }
}

#[tokio::test]
async fn the_error_reaches_the_viewer_before_the_first_frame_of_the_loop_that_came_back() {
    for script in [BridgeScript::NeverConnects, BridgeScript::ConnectsThenEnds] {
        let base = platform().0;
        let bridge = ScriptedBridge::new(script);
        let platform = VncPlatform::new(Arc::new(FirstFrameCapture), base.host.clone())
            .with_bridge(bridge.clone())
            .with_rdp_bridge(true);
        let (tx, mut rx) = mpsc::channel(64);
        let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
        mgr.start_session("s", 50, 10).await;
        mgr.handle_input("s", LOGIN).await;
        if script == BridgeScript::ConnectsThenEnds {
            until("connected", || bridge.is_connected()).await;
            bridge.end();
        }
        until("ended", || bridge.ended() == 1).await;
        wait_route_freed(&mgr, "s").await;
        let said = wire(&mut rx);
        let mut expected = vec!["other", "raw"]; // the Started frame is empty ("other"), then the first loop's frame
        expected.extend(["rdp_connecting"]);
        if script == BridgeScript::ConnectsThenEnds {
            expected.push("rdp_connected");
        }
        expected.extend(["rdp_error", "raw"]);
        assert_eq!(
            said.iter().map(String::as_str).collect::<Vec<_>>(),
            expected,
            "{script:?}: the status of the end, then the frame of the loop that came back"
        );
    }
}

/// QA finding F-QA-2 (info; NOT reachable in the agent), FIXED in VEZHA-26 E-VIEW-3: `handle_input`
/// looks for a running bridge under a READ lock and `start_rdp` took the WRITE lock afterwards, so
/// two logins of one session that ran CONCURRENTLY both found no route and started two bridges; the
/// second replaced the route of the first, whose end then restarted nothing (it is no longer the
/// session's own bridge: that part was right). The agent's command loop awaits every frame, so the
/// frames of one session reach `handle_input` one after the other and the window is closed by the
/// caller; now it is closed by the manager as well: `start_rdp` looks at the route again under the
/// write lock (`bridge_guard_tests` plays the window by hand).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_logins_of_one_session_start_one_bridge() {
    for round in 0..100usize {
        let (platform, _capture, bridge) = scripted_platform(BridgeScript::ConnectsThenEnds, true);
        let (tx, _rx) = mpsc::channel(256);
        let mgr = Arc::new(VncManager::for_test_with(
            tx,
            IdlePolicy::default(),
            platform,
        ));
        mgr.start_session("s", 50, 10).await;
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let mgr = mgr.clone();
            tasks.push(tokio::spawn(
                async move { mgr.handle_input("s", LOGIN).await },
            ));
        }
        for t in tasks {
            t.await.unwrap();
        }
        // the bridge runs on a thread of its own: wait until it has started (a fixed sleep alone
        // is not enough on a loaded machine: QA E-VIEW-3 F-QA-10), then give a second one time to show
        until("the bridge started", || bridge.runs() >= 1).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            bridge.runs(),
            1,
            "round {round}: one bridge for one session"
        );
        bridge.end();
    }
}

// ----- a bridge that panics ------------------------------------------------------------------------

struct PanicBridge;

impl Bridge for PanicBridge {
    fn run(&self, _job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async { panic!("QA: the bridge panics") })
    }
}

/// QA finding F-QA-1 (low, robustness), FIXED in VEZHA-26 E-VIEW-3: the thread of a bridge that
/// PANICS ended without running `bridge_ended` (the call followed `block_on` on the same thread and
/// the panic unwound past it): the session kept a dead input route (every later login went into a
/// closed channel and was lost), the capture loop never came back and the viewer was never told.
/// The end is now handled by the `Drop` of a guard (`EndOfBridge`); a runtime that cannot be built
/// and a thread that cannot be spawned are played in `bridge_guard_tests`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bridge_that_panics_gives_the_desktop_stream_back_and_frees_the_route() {
    let base = platform().0;
    let capture = Arc::new(super::testing::RecordingCapture::with_screen());
    let platform = VncPlatform::new(capture.clone(), base.host.clone())
        .with_bridge(Arc::new(PanicBridge))
        .with_rdp_bridge(true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("the route is freed", || {
        mgr.sessions
            .try_read()
            .map(|m| m.get("s").is_some_and(|e| e.rdp_input.is_none()))
            .unwrap_or(false)
    })
    .await;
    assert_eq!(capture.running(), 1);
}

// ----- E-VIEW-5 (E4-2): the replace/stop race, as a dense stress (a probe: it prints, by hand) ---------

/// The window that E-VIEW-5 closed (a replaced or stopped session cancelled AFTER the registry lock was
/// released) hit `replacing_the_session_between_logins_never_overlaps_two_capture_loops` about 2 times in
/// 2 500 runs under load. This runs the same shape back to back in ONE process so that the window is
/// crossed far more often: `EV5_STRESS` rounds (default 2 000) of start / stop+start against a login
/// storm on four worker threads, counting every start that found an earlier loop still alive. On the
/// E-VIEW-4 code the count is above zero under load; with the fix it is zero (by
/// `cancel_under_lock_tests`, deterministically; this is the measurement of the symptom).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "probe: prints the overlaps of a dense replace/stop/login stress; EV5_STRESS rounds (default 2000)"]
async fn probe_the_overlaps_of_a_dense_replace_stop_login_stress() {
    let rounds: usize = std::env::var("EV5_STRESS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let strict = Arc::new(StrictCapture {
        tokens: Mutex::new(Vec::new()),
        overlaps: AtomicUsize::new(0),
    });
    let base = platform().0;
    let bridge = ScriptedBridge::new(BridgeScript::NeverConnects);
    let platform = VncPlatform::new(strict.clone(), base.host.clone())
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
            for _ in 0..rounds * 5 {
                mgr.handle_input("s", LOGIN).await;
                tokio::task::yield_now().await;
            }
        })
    };
    let restarts = {
        let mgr = mgr.clone();
        tokio::spawn(async move {
            for i in 0..rounds {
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
    logins.await.unwrap();
    restarts.await.unwrap();
    until("every bridge ended", || bridge.ended() == bridge.runs()).await;
    println!(
        "EV5-STRESS rounds {rounds}: starts {}, overlaps {}",
        strict.tokens.lock().unwrap().len(),
        strict.overlaps.load(Ordering::SeqCst)
    );
}
