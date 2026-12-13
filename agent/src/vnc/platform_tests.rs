//! VEZHA-26 R4a: the platform seam. These tests drive the REAL `VncManager` (registry, reaper, the
//! whole `rdp_login` path, the bridge thread, the session's tokens) on the doubles of
//! `vnc::testing`: a recording capture and a host that refuses. They replace the text pins of the
//! two `cfg!(test)` guards that used to sit in the production files: instead of checking that a
//! guard is written, they check what the seam does, and a test cannot reach the machine unless it
//! builds its platform from `VncPlatform::production()` (called from `adapters::commands::build`
//! only), which no test here does.

use super::testing::{platform, FAKE_HOST_REFUSAL};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

fn channel() -> (mpsc::Sender<AgentToServer>, mpsc::Receiver<AgentToServer>) {
    mpsc::channel(64)
}

/// `[tag] + JSON` status frames of `rx` as JSON, in order (the other frames are skipped).
fn statuses(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            if v.data.first() == Some(&0x03) {
                out.push(serde_json::from_slice(&v.data[1..]).expect("status JSON"));
            }
        }
    }
    out
}

/// Wait (real time: the bridge runs on a thread of its own) until the session's input route is
/// freed, i.e. the bridge ended.
async fn wait_route_freed(mgr: &VncManager, id: &str) -> bool {
    for _ in 0..1000 {
        let routed = mgr
            .sessions
            .read()
            .await
            .get(id)
            .is_some_and(|e| e.rdp_input.is_some());
        if !routed {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test]
async fn a_session_starts_the_capture_of_its_platform_with_its_parameters() {
    let (tx, _rx) = channel();
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    assert_eq!(
        doubles.capture.starts(),
        0,
        "building the manager starts nothing"
    );
    mgr.start_session("s-1", 61, 7).await;
    assert_eq!(doubles.capture.started(), [("s-1".to_owned(), 61, 7)]);
    mgr.start_session("s-2", 40, 12).await;
    assert_eq!(
        doubles.capture.started(),
        [("s-1".to_owned(), 61, 7), ("s-2".to_owned(), 40, 12)]
    );
}

#[tokio::test]
async fn the_capture_loop_stops_with_its_session() {
    let (tx, _rx) = channel();
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    let token = doubles.capture.token(0);
    assert!(!token.is_cancelled());
    mgr.stop_session("s").await;
    assert!(token.is_cancelled(), "the stop ends the capture");

    // a replacing start ends the old session's capture and starts the new one's
    mgr.start_session("r", 50, 10).await;
    let old = doubles.capture.token(1);
    mgr.start_session("r", 50, 10).await;
    assert!(old.is_cancelled());
    assert!(!doubles.capture.token(2).is_cancelled());
    assert_eq!(doubles.capture.starts(), 3);
}

#[tokio::test]
async fn an_rdp_login_asks_the_host_of_the_platform_and_the_viewer_hears_why_it_failed() {
    let (tx, mut rx) = channel();
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    assert_eq!(doubles.host.asked(), 0, "a start asks nothing of the host");
    let capture = doubles.capture.token(0);

    for round in 1..=2 {
        mgr.handle_input("s", LOGIN).await;
        assert!(
            wait_route_freed(&mgr, "s").await,
            "round {round}: the bridge never ended"
        );
        assert_eq!(
            doubles.host.asked(),
            round,
            "round {round}: one guard asked per login"
        );
    }
    let seen = statuses(&mut rx);
    let types: Vec<_> = seen.iter().map(|s| s["type"].as_str().unwrap()).collect();
    assert_eq!(
        types,
        ["rdp_connecting", "rdp_error", "rdp_connecting", "rdp_error"],
        "{seen:?}"
    );
    for error in seen.iter().filter(|s| s["type"] == "rdp_error") {
        assert_eq!(error["message"], FAKE_HOST_REFUSAL);
    }
    assert!(
        capture.is_cancelled(),
        "a login takes the legacy capture over"
    );
    mgr.stop_all().await;
}

#[tokio::test]
async fn only_an_rdp_login_reaches_the_host() {
    let (tx, _rx) = channel();
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform);
    mgr.start_session("s", 50, 10).await;
    for data in [
        br#"{"type":"mousemove","x":1,"y":2}"#.as_slice(),
        br#"{"type":"rdp_login"}"#,
        br#"{"type":"rdp_login","username":"","password":"p"}"#,
        br#"{"type":"rdp_login","username":"u"}"#,
        br#"{"type":"rdp_login","username":"u","password":7}"#,
        b"{",
        b"\x02\x00\x01",
        b"",
    ] {
        mgr.handle_input("s", data).await;
    }
    // and a well-formed login for a session that does not exist
    mgr.handle_input("nobody", LOGIN).await;
    assert_eq!(doubles.host.asked(), 0);
    mgr.handle_input("s", LOGIN).await;
    assert!(wait_route_freed(&mgr, "s").await);
    assert_eq!(doubles.host.asked(), 1);
}

#[tokio::test]
async fn the_manager_in_this_file_is_never_built_on_the_real_machine() {
    // A tripwire for the constructors a test can reach: the manager is built on the platform it
    // is GIVEN. A `VncManager` made by `for_test`, `for_test_with` or `on_platform` runs the login
    // and the capture on the doubles; the only constructor without a platform does not exist.
    let (tx, _rx) = channel();
    let (platform, doubles) = platform();
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    assert!(wait_route_freed(&mgr, "s").await);
    // two starts of the capture: the session's own, and the one that gives the desktop stream back
    // when the refused login's bridge has ended (VEZHA-26 E-VIEW-2, QA F3; it was 1 before)
    assert_eq!((doubles.capture.starts(), doubles.host.asked()), (2, 1));

    let (tx, _rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    assert!(
        wait_route_freed(&mgr, "s").await,
        "for_test: the double host refused and the bridge ended"
    );
}

#[cfg(not(windows))]
#[tokio::test]
async fn off_windows_the_production_host_refuses_and_nothing_else_happens() {
    // What the agent's own platform does with a login where there is no bridge. Building the
    // platform touches nothing; the capture is not started here (it would grab a screen).
    let production = VncPlatform::production();
    let refusal = production.host.acquire().await.err().expect("refused");
    assert_eq!(
        refusal,
        "The Remote Desktop bridge is only available on Windows"
    );
}

#[cfg(windows)]
#[test]
fn building_the_production_platform_touches_nothing() {
    // Building it reads no registry value, starts no service and no capture: `real()` only
    // assembles the provider. (Nothing here ASKS the host for a guard: that would flip the
    // machine's Remote Desktop setting.)
    let _platform = VncPlatform::production();
}

/// `AS_SERVICE` is one flag of the whole test process: the tests that flip it must not overlap, or
/// one restores the flag under the other (QA F2: the two tests below failed 94 times in 300 native
/// runs with the E-VIEW test added; the lock is the only change to the older one).
#[cfg(windows)]
static AS_SERVICE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Windows: as a service the live capture starts nothing. The test has NO tokio runtime on
/// purpose: if the service check were missing, `LiveCapture::start` would reach `tokio::spawn`
/// and panic with "no reactor running" instead of starting the GDI grabber.
#[cfg(windows)]
#[test]
fn the_live_capture_as_a_service_starts_nothing() {
    use super::platform::{Capture, LiveCapture};
    use std::sync::atomic::Ordering;

    let _lock = AS_SERVICE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::service::AS_SERVICE.store(self.0, Ordering::Relaxed);
        }
    }
    let _restore = Restore(crate::service::AS_SERVICE.swap(true, Ordering::Relaxed));
    let (tx, mut rx) = channel();
    let started = LiveCapture.start("s".to_owned(), tx, 50, 10, CancellationToken::new());
    assert!(
        !started,
        "the service says no loop was started: the session is an RDP-bridge session (heartbeat)"
    );
    assert!(
        rx.try_recv().is_err(),
        "the service starts no capture and sends nothing"
    );
}

/// VEZHA-26 E-VIEW: what the capability hello says about the capture is `available()`, the same
/// question `start` asks. As a Windows service it is no; in a process of a user session it is yes.
#[cfg(windows)]
#[test]
fn the_live_capture_as_a_service_is_not_available() {
    use super::platform::{Capture, LiveCapture};
    use std::sync::atomic::Ordering;

    let _lock = AS_SERVICE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::service::AS_SERVICE.store(self.0, Ordering::Relaxed);
        }
    }
    let _restore = Restore(crate::service::AS_SERVICE.swap(true, Ordering::Relaxed));
    assert!(
        !LiveCapture.available(),
        "a service has no desktop to capture"
    );
    crate::service::AS_SERVICE.store(false, Ordering::Relaxed);
    assert!(LiveCapture.available(), "a process of a user session has");
}

#[cfg(not(windows))]
#[test]
fn the_live_capture_off_windows_is_available() {
    use super::platform::{Capture, LiveCapture};
    assert!(LiveCapture.available());
}
