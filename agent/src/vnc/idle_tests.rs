//! Tests of the VNC idle reaper (VEZHA-222). The reaper's clock is injected
//! (`reap_at`, `touch_at`), and the tests that run the real reaper task use
//! tokio's paused virtual time (`start_paused`, `Instant` is `tokio::time::Instant`),
//! so the 30-minute bound is exercised with no real waiting and no timing bound
//! that a loaded machine could miss. The wake-lock is a Windows-only OS call, so the tests observe
//! the guards (`wake_lock::test_held`); `#[tokio::test]` is single-threaded and
//! the counter is per thread, so the tests do not disturb one another.

use super::*;
use crate::wake_lock::test_held::held;

impl VncManager {
    async fn session_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    async fn last_activity(&self, id: &str) -> Option<Instant> {
        self.sessions.read().await.get(id).map(|e| e.last_activity)
    }

    /// The token that stops the legacy capture loop (a child of the session's
    /// `cancel`, which is also the parent of the RDP bridge's token).
    async fn capture_token(&self, id: &str) -> Option<CancellationToken> {
        self.sessions
            .read()
            .await
            .get(id)
            .map(|e| e.capture_cancel.clone())
    }

    /// The session's own token (the parent of the capture loop's and the RDP
    /// bridge's tokens).
    async fn session_token(&self, id: &str) -> Option<CancellationToken> {
        self.sessions.read().await.get(id).map(|e| e.cancel.clone())
    }

    /// One reaper pass with an injected clock.
    async fn reap_at(&self, now: Instant, evict_after: Duration) -> Vec<String> {
        reap_idle(&self.sessions, &self.tx, now, evict_after).await
    }
}

const MIN: Duration = Duration::from_secs(60);
const BOUND: Duration = VNC_IDLE_EVICT_AFTER;

fn channel() -> (mpsc::Sender<AgentToServer>, mpsc::Receiver<AgentToServer>) {
    mpsc::channel::<AgentToServer>(256)
}

/// How many `Stopped` notifications for `id` are waiting in the channel.
fn stopped_count(rx: &mut mpsc::Receiver<AgentToServer>, id: &str) -> usize {
    let mut n = 0;
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            if v.session_id == id && v.action == i32::from(VncAction::Stopped) {
                n += 1;
            }
        }
    }
    n
}

/// Drain the channel: (`Started`, `Stopped`) notifications for `id`.
fn started_stopped(rx: &mut mpsc::Receiver<AgentToServer>, id: &str) -> (usize, usize) {
    let (mut started, mut stopped) = (0, 0);
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            if v.session_id == id {
                if v.action == i32::from(VncAction::Started) {
                    started += 1;
                } else if v.action == i32::from(VncAction::Stopped) {
                    stopped += 1;
                }
            }
        }
    }
    (started, stopped)
}

/// The action of the next VNC message, waiting (in virtual time) for it.
async fn recv_action(rx: &mut mpsc::Receiver<AgentToServer>) -> i32 {
    let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("no message arrived")
        .expect("channel closed");
    match msg.payload {
        Some(agent_to_server::Payload::VncData(v)) => v.action,
        other => panic!("not a VNC message: {other:?}"),
    }
}

#[test]
fn default_bound_is_thirty_minutes_like_terminals() {
    assert_eq!(VNC_IDLE_EVICT_AFTER, Duration::from_secs(30 * 60));
    assert_eq!(IdlePolicy::default().evict_after, VNC_IDLE_EVICT_AFTER);
    assert!(VNC_IDLE_SWEEP_INTERVAL < VNC_IDLE_EVICT_AFTER);
}

/// The bug: the stop never arrives. After the bound the session is gone, the
/// capture token is cancelled, the wake-lock is released and the backend is told.
#[tokio::test]
async fn orphaned_session_is_reaped_and_wake_lock_released() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("orphan", 50, 10).await;
    let token = mgr.capture_token("orphan").await.unwrap();
    let t0 = Instant::now();
    assert_eq!(held(), 1);

    // Just inside the bound: untouched.
    assert!(mgr.reap_at(t0 + BOUND - MIN, BOUND).await.is_empty());
    assert_eq!(mgr.session_count().await, 1);
    assert_eq!(held(), 1);
    assert!(!token.is_cancelled());

    // Past the bound: reaped through the explicit-stop teardown.
    let reaped = mgr.reap_at(t0 + BOUND + MIN, BOUND).await;
    assert_eq!(reaped, vec!["orphan".to_string()]);
    assert_eq!(mgr.session_count().await, 0);
    assert_eq!(
        held(),
        0,
        "wake-lock must be released when a session is reaped"
    );
    assert!(
        token.is_cancelled(),
        "capture / RDP bridge must be cancelled on reap"
    );
    assert_eq!(stopped_count(&mut rx, "orphan"), 1);
}

/// A viewer that keeps sending input (inside the bound each time) is never reaped,
/// however long it lasts; the same session is reaped once the input stops.
#[tokio::test]
async fn session_with_periodic_input_is_never_reaped() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("live", 50, 10).await;
    let t0 = Instant::now();

    // Ten simulated hours: an input every 20 minutes, a sweep right after each.
    for k in 1..=30u32 {
        let at = t0 + 20 * MIN * k;
        assert!(mgr.touch_at("live", at).await);
        assert!(
            mgr.reap_at(at + MIN, BOUND).await.is_empty(),
            "an active session was reaped at input #{k}"
        );
    }
    assert_eq!(mgr.session_count().await, 1);
    assert_eq!(held(), 1);
    assert_eq!(stopped_count(&mut rx, "live"), 0);

    // Input stops: reaped relative to the LAST input, not to the start.
    let last = t0 + 20 * MIN * 30;
    assert!(mgr.reap_at(last + BOUND - MIN, BOUND).await.is_empty());
    assert_eq!(
        mgr.reap_at(last + BOUND + MIN, BOUND).await,
        vec!["live".to_string()]
    );
    assert_eq!(held(), 0);
    assert_eq!(stopped_count(&mut rx, "live"), 1);
}

/// A stale refresh (older than the stored stamp) never shortens a session's life.
#[tokio::test]
async fn refresh_never_moves_activity_backwards() {
    let (tx, _rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("s", 50, 10).await;
    let start = mgr.last_activity("s").await.unwrap();
    assert!(mgr.touch_at("s", start - 5 * MIN).await);
    assert_eq!(mgr.last_activity("s").await.unwrap(), start);
    assert!(
        !mgr.touch_at("ghost", start).await,
        "touching an unknown session must not create it"
    );
}

/// Every inbound `Input` message (through the real `handle_input`) refreshes the
/// session's activity; one for an unknown session is ignored.
#[tokio::test(start_paused = true)]
async fn inbound_input_refreshes_activity() {
    let (tx, _rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("s", 50, 10).await;
    let before = mgr.last_activity("s").await.unwrap();
    tokio::time::sleep(5 * MIN).await;
    mgr.handle_input("s", br#"{"type":"mousemove","x":1,"y":2}"#)
        .await;
    let after = mgr.last_activity("s").await.unwrap();
    assert_eq!(
        after,
        before + 5 * MIN,
        "handle_input must refresh the activity stamp to now"
    );

    mgr.handle_input("ghost", b"{}").await;
    assert_eq!(mgr.session_count().await, 1);
}

/// The real reaper task with the PRODUCTION policy (30 min bound, 60 s sweep) on
/// virtual time: the orphan is reaped on its own between 30 and 31 minutes, the
/// session that keeps getting input is not, then it is once the input stops.
/// (QA: replaces a 300 ms real-time version that could flake on a loaded runner.)
#[tokio::test(start_paused = true)]
async fn reaper_task_ends_the_orphan_and_spares_the_active_session() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("orphan", 50, 10).await;
    mgr.start_session("active", 50, 10).await;
    assert_eq!(held(), 2);

    // Input for "active" every 10 minutes; the orphan gets none.
    for _ in 0..2 {
        tokio::time::sleep(10 * MIN).await;
        mgr.handle_input("active", b"{}").await;
    }
    // t = 20 min: inside the bound for both.
    assert_eq!(mgr.session_count().await, 2);
    tokio::time::sleep(9 * MIN).await; // t = 29 min
    assert!(
        mgr.last_activity("orphan").await.is_some(),
        "reaped before the bound"
    );
    mgr.handle_input("active", b"{}").await;
    tokio::time::sleep(3 * MIN).await; // t = 32 min: past the bound plus a sweep
    assert!(
        mgr.last_activity("orphan").await.is_none(),
        "the orphan must be reaped by the task"
    );
    assert!(
        mgr.last_activity("active").await.is_some(),
        "the active session must survive"
    );
    assert_eq!(held(), 1);
    assert_eq!(stopped_count(&mut rx, "orphan"), 1);
    assert_eq!(stopped_count(&mut rx, "active"), 0);

    // Three more hours of input every 20 minutes: still alive.
    for _ in 0..9 {
        tokio::time::sleep(20 * MIN).await;
        mgr.handle_input("active", b"{}").await;
    }
    assert_eq!(mgr.session_count().await, 1);

    // Input stops: the same task reaps it within bound + one sweep.
    tokio::time::sleep(BOUND + 2 * MIN).await;
    assert_eq!(
        mgr.session_count().await,
        0,
        "the idle session was never reaped"
    );
    assert_eq!(held(), 0);
    assert_eq!(stopped_count(&mut rx, "active"), 1);
}

/// The explicit stop is unchanged: teardown, one `Stopped`, and a repeat (or a
/// later reap) is a no-op.
#[tokio::test]
async fn explicit_stop_is_unchanged_and_idempotent() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("s", 50, 10).await;
    let token = mgr.capture_token("s").await.unwrap();

    mgr.stop_session("s").await;
    assert_eq!(mgr.session_count().await, 0);
    assert_eq!(held(), 0);
    assert!(token.is_cancelled());
    assert_eq!(stopped_count(&mut rx, "s"), 1);

    mgr.stop_session("s").await;
    mgr.stop_session("never-started").await;
    assert!(mgr
        .reap_at(Instant::now() + 2 * BOUND, BOUND)
        .await
        .is_empty());
    assert_eq!(
        stopped_count(&mut rx, "s"),
        0,
        "a repeated stop or a late reap must not notify again"
    );
    assert_eq!(held(), 0, "the wake-lock must not be released twice");
}

/// A stop after the reaper already ended the session does nothing more.
#[tokio::test]
async fn stop_after_reap_is_a_noop() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("s", 50, 10).await;
    assert_eq!(
        mgr.reap_at(Instant::now() + 2 * BOUND, BOUND).await.len(),
        1
    );
    mgr.stop_session("s").await;
    assert_eq!(stopped_count(&mut rx, "s"), 1);
    assert_eq!(held(), 0);
    // A second pass finds nothing.
    assert!(mgr
        .reap_at(Instant::now() + 3 * BOUND, BOUND)
        .await
        .is_empty());
}

/// An explicit stop racing the reaper: exactly one of them tears the session
/// down, exactly one `Stopped` goes out, the wake-lock is released once.
#[tokio::test]
async fn stop_racing_the_reaper_tears_down_exactly_once() {
    for round in 0..50 {
        let (tx, mut rx) = channel();
        let mgr = VncManager::for_test(tx);
        mgr.start_session("s", 50, 10).await;
        let late = Instant::now() + 2 * BOUND;
        let (_, reaped) = tokio::join!(mgr.stop_session("s"), mgr.reap_at(late, BOUND));
        assert!(reaped.len() <= 1, "round {round}");
        assert_eq!(
            stopped_count(&mut rx, "s"),
            1,
            "round {round}: one teardown, one notification"
        );
        assert_eq!(mgr.session_count().await, 0, "round {round}");
        assert_eq!(held(), 0, "round {round}");
    }
}

/// Stream teardown is unchanged: `stop_all` ends every session and releases every
/// wake-lock; dropping the manager cancels the tokens and ends the reaper task.
#[tokio::test(start_paused = true)]
async fn stream_teardown_is_unchanged_and_ends_the_reaper_task() {
    let (tx, _rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("a", 50, 10).await;
    mgr.start_session("b", 50, 10).await;
    let (ta, tb) = (
        mgr.capture_token("a").await.unwrap(),
        mgr.capture_token("b").await.unwrap(),
    );
    assert_eq!(held(), 2);

    mgr.stop_all().await;
    assert_eq!(mgr.session_count().await, 0);
    assert_eq!(held(), 0);
    assert!(ta.is_cancelled() && tb.is_cancelled());

    // Manager dropped with a live session (the gRPC stream went away).
    mgr.start_session("c", 50, 10).await;
    let tc = mgr.capture_token("c").await.unwrap();
    let weak = Arc::downgrade(&mgr.sessions);
    drop(mgr);
    assert!(tc.is_cancelled());
    // The task ends at once (no tick needed); the registry goes with it.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        weak.upgrade().is_none(),
        "the reaper task must end with the manager (it still holds the registry)"
    );
    assert_eq!(held(), 0);
}

/// The reaper task also ends when the outbound channel is closed.
#[tokio::test(start_paused = true)]
async fn reaper_task_ends_when_the_stream_is_gone() {
    let (tx, rx) = channel();
    let mgr = VncManager::for_test(tx);
    drop(rx);
    // The manager (and its registry) stays alive; only the task's clone may go.
    let strong_before = Arc::strong_count(&mgr.sessions);
    tokio::time::sleep(2 * VNC_IDLE_SWEEP_INTERVAL).await;
    assert!(
        Arc::strong_count(&mgr.sessions) < strong_before,
        "the reaper task must exit once the gRPC stream's channel is closed"
    );
}

/// Every shape of inbound traffic for a session is liveness: input events of all
/// kinds, the RDP login, raw RDP bytes, an empty keepalive frame, even garbage.
/// (`handle_input` is the only agent entry for backend VNC traffic: the stream
/// loop forwards every `VncData` with action Input to it and nothing else.)
#[tokio::test(start_paused = true)]
async fn every_inbound_message_shape_refreshes_activity() {
    let (tx, _rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("s", 50, 10).await;
    let shapes: Vec<(&str, &[u8])> = vec![
        ("mousemove", br#"{"type":"mousemove","x":1,"y":2}"#),
        ("mousedown", br#"{"type":"mousedown","button":0}"#),
        ("mouseup", br#"{"type":"mouseup","button":0}"#),
        ("wheel", br#"{"type":"wheel","dx":0,"dy":3}"#),
        ("keydown", br#"{"type":"keydown","key":"a"}"#),
        ("keyup", br#"{"type":"keyup","key":"a"}"#),
        ("resize", br#"{"type":"resize","width":800,"height":600}"#),
        (
            "rdp login",
            br#"{"type":"rdp_login","username":"u","password":"p"}"#,
        ),
        ("raw rdp bytes", &[0x03, 0x00, 0x00, 0x0b, 0xff, 0x80]),
        ("empty keepalive frame", b""),
        ("not json", b"ping"),
        ("not utf-8", &[0xff, 0xfe, 0x00]),
    ];
    for (name, data) in shapes {
        tokio::time::sleep(MIN).await;
        let now = Instant::now();
        mgr.handle_input("s", data).await;
        assert_eq!(
            mgr.last_activity("s").await.unwrap(),
            now,
            "inbound `{name}` did not refresh the activity stamp"
        );
    }
}

/// A second start for a registered id replaces the session AND tears the old one
/// down: its capture loop / RDP bridge (children of its token) are cancelled,
/// the wake-lock is held once, the old session is not announced as stopped (the
/// id lives on), and the new session is judged by its own start time.
#[tokio::test(start_paused = true)]
async fn start_with_a_registered_id_replaces_and_cancels_the_old_session() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("s", 50, 10).await;
    let old_capture = mgr.capture_token("s").await.unwrap();
    let old_root = mgr.session_token("s").await.unwrap();
    assert_eq!(held(), 1);

    tokio::time::sleep(25 * MIN).await;
    mgr.start_session("s", 80, 5).await;

    assert!(
        old_root.is_cancelled(),
        "the replaced session must be cancelled"
    );
    assert!(
        old_capture.is_cancelled(),
        "its capture loop must be cancelled"
    );
    let new_capture = mgr.capture_token("s").await.unwrap();
    let new_root = mgr.session_token("s").await.unwrap();
    assert!(!new_capture.is_cancelled() && !new_root.is_cancelled());
    assert_eq!(mgr.session_count().await, 1);
    assert_eq!(
        held(),
        1,
        "the replaced session's wake-lock must be released"
    );
    let (started, stopped) = started_stopped(&mut rx, "s");
    assert_eq!(
        (started, stopped),
        (2, 0),
        "Started per start, no Stopped for the replaced one"
    );

    // The restart counts as activity: 25 minutes of the old session's age must
    // not carry over (it would be reaped five minutes from now).
    assert!(mgr
        .reap_at(Instant::now() + BOUND - MIN, BOUND)
        .await
        .is_empty());
    assert_eq!(
        mgr.reap_at(Instant::now() + BOUND + MIN, BOUND).await,
        vec!["s".to_string()]
    );
    assert!(new_root.is_cancelled());
    assert_eq!(held(), 0);
    assert_eq!(started_stopped(&mut rx, "s"), (0, 1));
}

/// Replacing and then stopping leaves nothing behind: one stop ends the
/// replacement, a second does nothing.
#[tokio::test(start_paused = true)]
async fn stop_after_a_replacing_start_ends_only_the_replacement() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("s", 50, 10).await;
    mgr.start_session("s", 50, 10).await;
    mgr.start_session("s", 50, 10).await;
    let root = mgr.session_token("s").await.unwrap();
    assert_eq!((mgr.session_count().await, held()), (1, 1));
    mgr.stop_session("s").await;
    mgr.stop_session("s").await;
    assert!(root.is_cancelled());
    assert_eq!((mgr.session_count().await, held()), (0, 0));
    assert_eq!(started_stopped(&mut rx, "s"), (3, 1));
}

/// The notification can wait on a full outbound channel; the sessions it is
/// about are torn down BEFORE any wait, all of them: with the channel stalled
/// the reaped sessions' capture and wake-lock are not held hostage.
#[tokio::test(start_paused = true)]
async fn reap_tears_every_session_down_before_it_notifies() {
    let (tx, _rx) = mpsc::channel::<AgentToServer>(1);
    // No real sweep during the test: the pass below is driven by hand.
    let mgr = VncManager::for_test_with(
        tx,
        IdlePolicy {
            evict_after: BOUND,
            sweep_every: 1000 * BOUND,
        },
        crate::vnc::testing::platform().0,
    );
    for id in ["a", "b", "c"] {
        mgr.register_session(id, 50, 10).await; // no capture task, no stray messages
    }
    let tokens = [
        mgr.session_token("a").await.unwrap(),
        mgr.session_token("b").await.unwrap(),
        mgr.session_token("c").await.unwrap(),
    ];
    assert_eq!(held(), 3);
    // Stall the stream: one message nobody takes fills the channel.
    mgr.tx.try_send(AgentToServer { payload: None }).unwrap();

    let pass = mgr.reap_at(Instant::now() + 2 * BOUND, BOUND);
    let waited = tokio::time::timeout(Duration::from_secs(5), pass).await;
    assert!(
        waited.is_err(),
        "the pass must be waiting on the full channel"
    );
    assert_eq!(mgr.session_count().await, 0);
    assert_eq!(held(), 0, "wake-locks must not wait for the notifications");
    assert!(
        tokens.iter().all(|t| t.is_cancelled()),
        "every reaped session must be cancelled before the first notification waits"
    );
}

/// A reap or a stop with the outbound channel already gone (the stream ended)
/// still tears the session down and does not panic.
#[tokio::test(start_paused = true)]
async fn reap_and_stop_tear_down_even_when_the_stream_is_gone() {
    let (tx, rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.start_session("a", 50, 10).await;
    mgr.start_session("b", 50, 10).await;
    let (ta, tb) = (
        mgr.session_token("a").await.unwrap(),
        mgr.session_token("b").await.unwrap(),
    );
    drop(rx);
    assert_eq!(
        mgr.reap_at(Instant::now() + 2 * BOUND, BOUND).await.len(),
        2
    );
    assert!(ta.is_cancelled() && tb.is_cancelled());
    assert_eq!((mgr.session_count().await, held()), (0, 0));

    mgr.start_session("c", 50, 10).await;
    mgr.stop_session("c").await;
    assert_eq!((mgr.session_count().await, held()), (0, 0));
}

/// A stalled stream delays the notification but never wedges the reaper: once the
/// channel drains the task announces the stop and goes on reaping later sessions.
#[tokio::test(start_paused = true)]
async fn reaper_task_survives_a_stalled_stream_and_keeps_reaping() {
    let (tx, mut rx) = mpsc::channel::<AgentToServer>(1);
    let mgr = VncManager::for_test(tx);
    mgr.register_session("a", 50, 10).await;
    mgr.tx.try_send(AgentToServer { payload: None }).unwrap(); // stall the stream
    tokio::time::sleep(BOUND + 2 * MIN).await;
    assert_eq!(
        mgr.session_count().await,
        0,
        "reaped although the channel is full"
    );
    assert_eq!(held(), 0);

    // Drain: the filler, then the Stopped the reaper was waiting to send.
    assert!(rx.recv().await.unwrap().payload.is_none());
    assert_eq!(recv_action(&mut rx).await, i32::from(VncAction::Stopped));

    mgr.register_session("b", 50, 10).await;
    tokio::time::sleep(BOUND + 2 * MIN).await;
    assert_eq!(mgr.session_count().await, 0, "the reaper stopped working");
    assert_eq!(recv_action(&mut rx).await, i32::from(VncAction::Stopped));
}

/// A manager that was dropped (its stream is gone) never announces anything
/// afterwards: its reaper task ends instead of making one more pass.
#[tokio::test(start_paused = true)]
async fn dropped_manager_never_announces_after_the_drop() {
    for round in 0..20 {
        let (tx, mut rx) = channel();
        let mgr = VncManager::for_test(tx);
        mgr.start_session("s", 50, 10).await;
        let weak = Arc::downgrade(&mgr.sessions);
        let _ = started_stopped(&mut rx, "s");
        drop(mgr);
        // Far past the bound and many sweeps: a reaper that outlived the manager
        // would find the idle session in the registry it still holds and send.
        tokio::time::sleep(BOUND + 5 * MIN).await;
        assert_eq!(started_stopped(&mut rx, "s"), (0, 0), "round {round}");
        assert!(
            weak.upgrade().is_none(),
            "round {round}: the registry leaked"
        );
    }
}

impl VncManager {
    /// Install an RDP input route on a session (what `start_rdp` does) and
    /// return the weak handle its bridge thread keeps.
    async fn attach_rdp(
        &self,
        id: &str,
    ) -> (
        mpsc::WeakUnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (rdp_tx, rdp_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let bridge = rdp_tx.downgrade();
        self.sessions.write().await.get_mut(id).unwrap().rdp_input = Some(rdp_tx);
        (bridge, rdp_rx)
    }

    async fn has_rdp(&self, id: &str) -> bool {
        self.sessions
            .read()
            .await
            .get(id)
            .is_some_and(|e| e.rdp_input.is_some())
    }

    async fn clear_rdp(&self, id: &str, bridge: &mpsc::WeakUnboundedSender<Vec<u8>>) {
        let mut map = self.sessions.write().await;
        clear_rdp_input(&mut map, id, bridge);
    }
}

/// A bridge that ends frees its own session's viewer to log in again.
#[tokio::test(start_paused = true)]
async fn ended_bridge_clears_its_own_rdp_input() {
    let (tx, _rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.register_session("s", 50, 10).await;
    let (bridge, _in) = mgr.attach_rdp("s").await;
    assert!(mgr.has_rdp("s").await);

    mgr.clear_rdp("s", &bridge).await;
    assert!(
        !mgr.has_rdp("s").await,
        "the ended bridge must free the viewer"
    );

    // A session that is gone is not an error.
    mgr.clear_rdp("nobody", &bridge).await;
}

/// The Windows race QA could not run: the old bridge thread of a replaced
/// session ends AFTER the replacement started its own bridge. It must not cut
/// the replacement's input route.
#[tokio::test(start_paused = true)]
async fn old_bridge_ending_after_a_replace_leaves_the_replacements_rdp_input() {
    let (tx, _rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.register_session("s", 50, 10).await;
    let (old_bridge, old_in) = mgr.attach_rdp("s").await;

    // Replace: the old entry (and with it the old sender) is torn down, and the
    // replacement starts a bridge of its own.
    mgr.register_session("s", 50, 10).await;
    drop(old_in);
    let (new_bridge, mut new_in) = mgr.attach_rdp("s").await;

    // The old thread only now finishes and runs its cleanup.
    mgr.clear_rdp("s", &old_bridge).await;
    assert!(
        mgr.has_rdp("s").await,
        "the old bridge must not clear the replacement's rdp_input"
    );
    // ...and the replacement's route still delivers.
    let route = mgr
        .sessions
        .read()
        .await
        .get("s")
        .unwrap()
        .rdp_input
        .clone()
        .unwrap();
    route.send(b"x".to_vec()).unwrap();
    assert_eq!(new_in.recv().await.unwrap(), b"x".to_vec());

    // The replacement's own end still clears it.
    mgr.clear_rdp("s", &new_bridge).await;
    assert!(!mgr.has_rdp("s").await);
}

/// The viewer's keepalive (an empty frame) stamps activity, so a watch-only
/// viewer that sends one every 20 s outlives the bound that an orphan does not.
#[tokio::test(start_paused = true)]
async fn empty_keepalive_frames_keep_a_watch_only_session_alive() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::for_test(tx);
    mgr.register_session("watcher", 50, 10).await;
    mgr.register_session("orphan", 50, 10).await;

    // Two hours of watching: only empty frames, every 20 s, for one session.
    for _ in 0..(2 * 60 * 3) {
        tokio::time::sleep(Duration::from_secs(20)).await;
        mgr.handle_input("watcher", b"").await;
    }
    assert!(
        mgr.last_activity("watcher").await.is_some(),
        "watcher was reaped"
    );
    assert!(
        mgr.last_activity("orphan").await.is_none(),
        "the orphan was not reaped"
    );
    // One drain for both ids (each helper call empties the channel).
    let mut stopped: Vec<String> = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            if v.action == i32::from(VncAction::Stopped) {
                stopped.push(v.session_id);
            }
        }
    }
    assert_eq!(stopped, vec!["orphan".to_string()]);
}
