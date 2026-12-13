//! VEZHA-26 E-VIEW-5 (E4-2): a session that leaves the registry has its token cancelled BEFORE the
//! registry lock is released.
//!
//! `start_registered` decides under the registry lock whether the capture token of its session is
//! still alive (E-VIEW-4). If a session could leave the registry (replaced, stopped, reaped, ended
//! by its input queue) and be cancelled only AFTER the lock was released, there was a window in
//! which that check saw a session that was already gone with a live token, and the start of the OLD
//! session ran a capture loop next to the new one's: the flaky
//! `replacing_the_session_between_logins_never_overlaps_two_capture_loops` (2 in 2 500 runs under
//! load on the E-VIEW-4 tip). The race cannot be forced from outside, so the test looks at the
//! moment itself: a probe waker is registered on the token, and tokio-util calls a registered waker
//! SYNCHRONOUSLY, on the thread that cancels, inside `cancel()`. The probe asks, at that instant,
//! whether the registry is locked (`try_read` fails while a writer holds it). No clock, no thread
//! race: the answer is a fact of the code path.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Wake, Waker};

use super::testing::{scripted_platform, BridgeScript};
use super::*;

struct Probe {
    sessions: Arc<RwLock<HashMap<String, VncSessionEntry>>>,
    fired: AtomicBool,
    registry_locked: AtomicBool,
}

impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.fired.store(true, Ordering::SeqCst);
        // called by `cancel()` on the cancelling thread: a writer that holds the registry lock makes
        // `try_read` fail, a canceller that already released it does not
        self.registry_locked
            .store(self.sessions.try_read().is_err(), Ordering::SeqCst);
    }
}

/// Register the probe on `token` (the future stays pending until the token is cancelled).
fn watch(
    token: &CancellationToken,
    sessions: &Arc<RwLock<HashMap<String, VncSessionEntry>>>,
) -> (Arc<Probe>, impl Future<Output = ()>) {
    let probe = Arc::new(Probe {
        sessions: sessions.clone(),
        fired: AtomicBool::new(false),
        registry_locked: AtomicBool::new(false),
    });
    let mut cancelled = Box::pin(token.clone().cancelled_owned());
    let waker = Waker::from(probe.clone());
    assert!(
        cancelled
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending(),
        "the token was cancelled already"
    );
    (probe, cancelled)
}

fn assert_cancelled_inside_the_lock(probe: &Probe, what: &str) {
    assert!(
        probe.fired.load(Ordering::SeqCst),
        "{what}: the token was never cancelled"
    );
    assert!(
        probe.registry_locked.load(Ordering::SeqCst),
        "{what}: the token was cancelled AFTER the registry lock was released (a start that decides \
         under that lock sees a live token of a session that is already gone)"
    );
}

async fn manager() -> (VncManager, mpsc::Receiver<AgentToServer>) {
    let (platform, _capture, _bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, rx) = mpsc::channel(64);
    (
        VncManager::for_test_with(tx, IdlePolicy::default(), platform),
        rx,
    )
}

/// A start for an id that is registered replaces the session: the old tokens (the session's and its
/// capture loop's) are cancelled inside the lock that swaps the entries.
#[tokio::test(flavor = "current_thread")]
async fn replacing_a_session_cancels_the_old_one_inside_the_registry_lock() {
    let (mgr, _rx) = manager().await;
    let (cancel, capture_cancel) = mgr.register_session("s", 50, 10).await;
    let (session, _w1) = watch(&cancel, &mgr.sessions);
    let (capture, _w2) = watch(&capture_cancel, &mgr.sessions);
    mgr.register_session("s", 50, 10).await;
    assert_cancelled_inside_the_lock(&session, "the replaced session's token");
    assert_cancelled_inside_the_lock(&capture, "the replaced session's capture token");
}

/// An explicit stop.
#[tokio::test(flavor = "current_thread")]
async fn stopping_a_session_cancels_it_inside_the_registry_lock() {
    let (mgr, _rx) = manager().await;
    let (cancel, capture_cancel) = mgr.register_session("s", 50, 10).await;
    let (session, _w1) = watch(&cancel, &mgr.sessions);
    let (capture, _w2) = watch(&capture_cancel, &mgr.sessions);
    mgr.stop_session("s").await;
    assert_cancelled_inside_the_lock(&session, "the stopped session's token");
    assert_cancelled_inside_the_lock(&capture, "the stopped session's capture token");
}

/// The idle reaper.
#[tokio::test(flavor = "current_thread")]
async fn reaping_a_session_cancels_it_inside_the_registry_lock() {
    let (mgr, _rx) = manager().await;
    let (cancel, capture_cancel) = mgr.register_session("s", 50, 10).await;
    let (session, _w1) = watch(&cancel, &mgr.sessions);
    let (capture, _w2) = watch(&capture_cancel, &mgr.sessions);
    let reaped = reap_idle(
        &mgr.sessions,
        &mgr.tx,
        Instant::now() + Duration::from_secs(3600),
        Duration::from_secs(60),
    )
    .await;
    assert_eq!(reaped, vec!["s".to_string()]);
    assert_cancelled_inside_the_lock(&session, "the reaped session's token");
    assert_cancelled_inside_the_lock(&capture, "the reaped session's capture token");
}

/// A session ended by its own input queue (a stall, a backlog, an oversized message).
#[tokio::test(flavor = "current_thread")]
async fn ending_a_session_for_its_input_queue_cancels_it_inside_the_registry_lock() {
    let (mgr, _rx) = manager().await;
    let (cancel, capture_cancel) = mgr.register_session("s", 50, 10).await;
    let (route, _route_rx) = input_queue::channel();
    mgr.sessions
        .write()
        .await
        .get_mut("s")
        .expect("registered")
        .rdp_input = Some(route.clone());
    let (session, _w1) = watch(&cancel, &mgr.sessions);
    let (capture, _w2) = watch(&capture_cancel, &mgr.sessions);
    end_for_input(
        &mgr.sessions,
        &mgr.tx,
        "s".to_string(),
        route.downgrade(),
        rdp::InputEnd::Stalled,
    )
    .await;
    assert_cancelled_inside_the_lock(&session, "the token of a session ended for its queue");
    assert_cancelled_inside_the_lock(&capture, "its capture token");
}

/// The probe itself: a cancel made AFTER the lock was released is seen as such (the two halves of
/// the claim above are not vacuous).
#[tokio::test(flavor = "current_thread")]
async fn the_probe_tells_a_cancel_inside_the_lock_from_one_after_it() {
    let (mgr, _rx) = manager().await;
    let inside = CancellationToken::new();
    let outside = CancellationToken::new();
    let (probe_in, _w1) = watch(&inside, &mgr.sessions);
    let (probe_out, _w2) = watch(&outside, &mgr.sessions);
    {
        let _writer = mgr.sessions.write().await;
        inside.cancel();
    }
    outside.cancel();
    assert!(probe_in.registry_locked.load(Ordering::SeqCst));
    assert!(probe_out.fired.load(Ordering::SeqCst));
    assert!(!probe_out.registry_locked.load(Ordering::SeqCst));
}
