//! VEZHA-26 E-VIEW-2 (QA F3): the desktop stream of a user-session agent comes back when its RDP
//! bridge ends. A login stops the session's capture loop (the bridge owns the picture); before this
//! slice nothing started it again, so after a failed sign-in the viewer's "Back to the screen"
//! showed a frozen frame for ever. Now a bridge that ENDS, whether it never connected (login failed,
//! cancelled, timed out) or connected and then ended, gives the session its capture loop back, and
//! a machine with no screen (a Windows service) stays a bridge-only session.
//!
//! The real `VncManager` runs against the doubles of `vnc::testing`; the bridge is a scripted one
//! (`ScriptedBridge`) because a bridge that CONNECTS needs an RDP server. The table in
//! `tests/fixtures/rdp_inband/bridge_lifecycle.json` is shared with the simulator of `mock-agent`,
//! whose tests read the same file.

use super::platform::Capture;
use super::testing::{scripted_platform, BridgeScript};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

const TABLE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/rdp_inband/bridge_lifecycle.json"
));

struct Case {
    name: String,
    screen: bool,
    connects: bool,
    during: bool,
    after: bool,
}

fn table() -> Vec<Case> {
    let v: serde_json::Value = serde_json::from_str(TABLE).expect("the lifecycle table");
    v["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| Case {
            name: c["name"].as_str().expect("name").to_owned(),
            screen: match c["machine"].as_str().expect("machine") {
                "screen" => true,
                "none" => false,
                other => panic!("unknown machine {other}"),
            },
            connects: match c["bridge_end"].as_str().expect("bridge_end") {
                "never_connected" => false,
                "connected_then_ended" => true,
                other => panic!("unknown bridge_end {other}"),
            },
            during: c["capture_during_bridge"].as_bool().expect("during"),
            after: c["capture_after_bridge"].as_bool().expect("after"),
        })
        .collect()
}

fn script_of(connects: bool) -> BridgeScript {
    if connects {
        BridgeScript::ConnectsThenEnds
    } else {
        BridgeScript::NeverConnects
    }
}

/// Wait (in real time: the bridge runs on a thread of its own) until `cond` holds.
async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..5000 {
        if cond() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("never happened: {what}");
}

async fn route_is_free(mgr: &VncManager, id: &str) -> bool {
    mgr.sessions
        .read()
        .await
        .get(id)
        .is_some_and(|e| e.rdp_input.is_none())
}

async fn wait_route_freed(mgr: &VncManager, id: &str) {
    for _ in 0..5000 {
        if route_is_free(mgr, id).await {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("the bridge of {id} never ended");
}

fn statuses(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            if v.data.first() == Some(&0x03) {
                let j: serde_json::Value = serde_json::from_slice(&v.data[1..]).unwrap();
                out.push(j["type"].as_str().unwrap_or("").to_owned());
            }
        }
    }
    out
}

/// Every row of the shared lifecycle table, for the real manager: the login stops the loop, and
/// the end of the bridge brings it back exactly when the row says so.
#[tokio::test]
async fn the_agent_follows_the_lifecycle_table() {
    let rows = table();
    assert!(rows.len() >= 4, "the table has the four rows");
    for case in rows {
        let (platform, capture, bridge) = scripted_platform(script_of(case.connects), case.screen);
        let (tx, mut rx) = mpsc::channel(64);
        let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
        mgr.start_session("s", 60, 7).await;
        assert_eq!(
            capture.running(),
            usize::from(case.screen),
            "{}: the session starts with its capture",
            case.name
        );

        mgr.handle_input("s", LOGIN).await;
        // the login stopped the loop before the bridge was even started
        assert!(
            capture.token(0).is_cancelled(),
            "{}: the login must stop the capture loop",
            case.name
        );
        if case.connects {
            until(&case.name, || bridge.is_connected()).await;
            assert_eq!(
                capture.running() > 0,
                case.during,
                "{}: the loop while the bridge is connected",
                case.name
            );
            bridge.end();
        }
        wait_route_freed(&mgr, "s").await;
        // the capture is asked again, with the session's own quality and fps, in the same step
        // that frees the viewer to log in again
        assert_eq!(
            capture.started(),
            vec![("s".to_owned(), 60, 7), ("s".to_owned(), 60, 7)],
            "{}: the capture is asked once more when the bridge has ended",
            case.name
        );
        assert_eq!(
            capture.running() > 0,
            case.after,
            "{}: the capture loop after the bridge",
            case.name
        );
        // the viewer was told what happened: the login's own status frames are not lost
        let said = statuses(&mut rx);
        assert!(
            said.contains(&"rdp_error".to_owned()),
            "{}: {said:?}",
            case.name
        );
        assert_eq!(
            said.contains(&"rdp_connected".to_owned()),
            case.connects,
            "{}",
            case.name
        );
    }
}

/// A second sign-in after the desktop came back stops the NEW loop (the registry holds the token of
/// the loop that runs now), and the bridge of the second login is its own.
#[tokio::test]
async fn a_second_login_stops_the_loop_that_came_back() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("the first bridge ended", || bridge.ended() == 1).await;
    wait_route_freed(&mgr, "s").await;
    assert_eq!(capture.running(), 1, "the desktop is back");
    assert!(!capture.token(1).is_cancelled());

    mgr.handle_input("s", LOGIN).await;
    assert!(
        capture.token(1).is_cancelled(),
        "the second login must stop the loop that came back, not only the first one"
    );
    until("the second bridge ended", || bridge.ended() == 2).await;
    wait_route_freed(&mgr, "s").await;
    assert_eq!(capture.starts(), 3);
    assert_eq!(capture.running(), 1);
    assert_eq!(bridge.runs(), 2);
}

/// The registry entry holds the token of the loop that runs now.
#[tokio::test]
async fn the_entry_keeps_the_token_of_the_restarted_loop() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("the bridge ended", || bridge.ended() == 1).await;
    wait_route_freed(&mgr, "s").await;
    let entry_token = mgr
        .sessions
        .read()
        .await
        .get("s")
        .unwrap()
        .capture_cancel
        .clone();
    entry_token.cancel();
    assert!(
        capture.token(1).is_cancelled(),
        "the token in the registry is the one the restarted loop watches"
    );
}

/// A bridge that ends after its session is gone does not start a loop for it: not for a session
/// that was stopped, and not for a NEW session that took the same id (the viewer reconnected).
#[tokio::test]
async fn a_bridge_that_ends_after_its_session_was_stopped_or_replaced_starts_nothing() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::ConnectsThenEnds, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("connected", || bridge.is_connected()).await;
    // the handle of the running bridge, as `start_rdp` keeps it
    let old_route = {
        let sessions = mgr.sessions.read().await;
        sessions
            .get("s")
            .unwrap()
            .rdp_input
            .clone()
            .unwrap()
            .downgrade()
    };
    // the viewer reconnected: a new session under the same id replaces the old one (and its bridge)
    mgr.start_session("s", 50, 10).await;
    assert_eq!(capture.starts(), 2);
    until("the old bridge ended", || bridge.ended() == 1).await;
    // the old bridge's end, run by hand and deterministically: the new session has no route of
    // that bridge, so nothing is started and nothing is touched
    bridge_ended(
        &mgr.sessions,
        "s",
        &old_route,
        capture.as_ref() as &dyn Capture,
        &mgr.tx,
    )
    .await;
    assert_eq!(
        capture.starts(),
        2,
        "no loop for the new session from the old bridge"
    );
    assert!(
        !capture.token(1).is_cancelled(),
        "the new session's own loop is untouched"
    );

    // a stopped session: no entry, nothing to give back
    mgr.stop_session("s").await;
    bridge_ended(
        &mgr.sessions,
        "s",
        &old_route,
        capture.as_ref() as &dyn Capture,
        &mgr.tx,
    )
    .await;
    assert_eq!(capture.starts(), 2);
}

/// A session that is being torn down (its token cancelled but its entry still in the map, as when
/// the manager is dropped) starts nothing: the loop would run for a session that is over.
#[tokio::test]
async fn a_session_that_is_being_torn_down_gets_no_loop() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::ConnectsThenEnds, true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("connected", || bridge.is_connected()).await;
    let route = {
        let sessions = mgr.sessions.read().await;
        sessions
            .get("s")
            .unwrap()
            .rdp_input
            .clone()
            .unwrap()
            .downgrade()
    };
    mgr.sessions.read().await.get("s").unwrap().cancel.cancel();
    until("the bridge ended on the cancel", || bridge.ended() == 1).await;
    bridge_ended(
        &mgr.sessions,
        "s",
        &route,
        capture.as_ref() as &dyn Capture,
        &mgr.tx,
    )
    .await;
    assert_eq!(capture.starts(), 1, "no loop for a session that is ending");
}

/// A capture whose loop is a task of the runtime it is started on, as `LiveCapture` is (it
/// `tokio::spawn`s). `live` counts the loops that are running: a loop counts from its first poll
/// until it is cancelled OR dropped (a task of a runtime that went away is dropped).
struct SpawningCapture {
    live: Arc<std::sync::atomic::AtomicUsize>,
}

struct LiveGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Capture for SpawningCapture {
    fn start(
        &self,
        _sid: String,
        _tx: mpsc::Sender<AgentToServer>,
        _quality: u8,
        _fps: u32,
        cancel: CancellationToken,
    ) -> bool {
        let live = self.live.clone();
        tokio::spawn(async move {
            live.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _guard = LiveGuard(live);
            cancel.cancelled().await;
        });
        true
    }
}

/// The bridge runs on a thread of its own with a runtime of its own, which is gone when the bridge
/// has ended. The capture loop that comes back must not be spawned there: it would be dropped with
/// that runtime and the viewer would get no picture, whatever the registry says. (The doubles of
/// the other tests record the start and run nothing, so they cannot see this; the live capture
/// `tokio::spawn`s.)
#[tokio::test]
async fn the_capture_loop_that_comes_back_is_a_task_of_the_agents_runtime() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let live = Arc::new(AtomicUsize::new(0));
    let (base, _doubles) = super::testing::platform();
    let bridge = super::testing::ScriptedBridge::new(BridgeScript::NeverConnects);
    let platform = VncPlatform::new(
        Arc::new(SpawningCapture { live: live.clone() }),
        base.host.clone(),
    )
    .with_bridge(bridge.clone())
    .with_rdp_bridge(true);
    let (tx, _rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    until("the first loop runs", || live.load(Ordering::SeqCst) == 1).await;
    mgr.handle_input("s", LOGIN).await;
    until("the bridge ended", || bridge.ended() == 1).await;
    wait_route_freed(&mgr, "s").await;
    // the first loop was stopped by the login, the second is the one that came back: exactly one
    // runs, and it keeps running after the bridge thread is gone
    until("the loop that came back runs", || {
        live.load(Ordering::SeqCst) == 1
    })
    .await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(
            live.load(Ordering::SeqCst),
            1,
            "the restarted loop must outlive the bridge's thread"
        );
    }
    // and it ends with the session
    mgr.stop_session("s").await;
    until("the loop ended with the session", || {
        live.load(Ordering::SeqCst) == 0
    })
    .await;
}
