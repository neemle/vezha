//! Tests of the VNC idle reaper (VEZHA-222). The reaper's clock is injected
//! (`reap_at`, `touch_at`), so the 30-minute bound is exercised without waiting;
//! the real reaper task and `handle_input` are exercised in milliseconds with
//! `IdlePolicy`. The wake-lock is a Windows-only OS call, so the tests observe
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

fn fast(evict_ms: u64, sweep_ms: u64) -> IdlePolicy {
    IdlePolicy {
        evict_after: Duration::from_millis(evict_ms),
        sweep_every: Duration::from_millis(sweep_ms),
    }
}

async fn until<F: FnMut() -> bool>(mut cond: F, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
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
    let mgr = VncManager::new(tx);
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
    let mgr = VncManager::new(tx);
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
    let mgr = VncManager::new(tx);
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
#[tokio::test]
async fn inbound_input_refreshes_activity() {
    let (tx, _rx) = channel();
    let mgr = VncManager::new(tx);
    mgr.start_session("s", 50, 10).await;
    let before = mgr.last_activity("s").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    mgr.handle_input("s", br#"{"type":"mousemove","x":1,"y":2}"#)
        .await;
    let after = mgr.last_activity("s").await.unwrap();
    assert!(
        after > before,
        "handle_input must refresh the activity stamp"
    );

    mgr.handle_input("ghost", b"{}").await;
    assert_eq!(mgr.session_count().await, 1);
}

/// The real reaper task, in milliseconds: the orphan is reaped on its own, the
/// session that keeps getting input is not, then it is once the input stops.
#[tokio::test]
async fn reaper_task_ends_the_orphan_and_spares_the_active_session() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::with_idle_policy(tx, fast(300, 20));
    mgr.start_session("orphan", 50, 10).await;
    mgr.start_session("active", 50, 10).await;
    assert_eq!(held(), 2);

    // 900 ms of input every 40 ms for "active" only: three times the bound.
    let until_at = Instant::now() + Duration::from_millis(900);
    while Instant::now() < until_at {
        mgr.handle_input("active", b"{}").await;
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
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

    // Input stops: the same task reaps it.
    let mut gone = false;
    for _ in 0..200 {
        if mgr.session_count().await == 0 {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(gone, "the idle session was never reaped");
    assert_eq!(held(), 0);
    assert_eq!(stopped_count(&mut rx, "active"), 1);
}

/// The explicit stop is unchanged: teardown, one `Stopped`, and a repeat (or a
/// later reap) is a no-op.
#[tokio::test]
async fn explicit_stop_is_unchanged_and_idempotent() {
    let (tx, mut rx) = channel();
    let mgr = VncManager::new(tx);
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
    let mgr = VncManager::new(tx);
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
        let mgr = VncManager::new(tx);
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
#[tokio::test]
async fn stream_teardown_is_unchanged_and_ends_the_reaper_task() {
    let (tx, _rx) = channel();
    let mgr = VncManager::new(tx);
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
    assert!(
        until(|| weak.upgrade().is_none(), Duration::from_secs(2)).await,
        "the reaper task must end with the manager (it still holds the registry)"
    );
    assert_eq!(held(), 0);
}

/// The reaper task also ends when the outbound channel is closed.
#[tokio::test]
async fn reaper_task_ends_when_the_stream_is_gone() {
    let (tx, rx) = channel();
    let mgr = VncManager::with_idle_policy(tx, fast(300, 20));
    drop(rx);
    // The manager (and its registry) stays alive; only the task's clone may go.
    let strong_before = Arc::strong_count(&mgr.sessions);
    assert!(
        until(
            || Arc::strong_count(&mgr.sessions) < strong_before,
            Duration::from_secs(2)
        )
        .await,
        "the reaper task must exit once the gRPC stream's channel is closed"
    );
}
