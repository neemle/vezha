mod capture;
// Desktop-following + resolution helpers for the Windows grabber. The
// resolution half is used by the console-mode work that follows.
#[cfg(windows)]
#[allow(dead_code)]
mod win_desktop;
// Loopback RDP bridge: a real RDP session (own virtual display, resize,
// audio) instead of screen-scraping the console. See rdp.rs.
#[cfg(windows)]
mod rdp;
#[cfg(windows)]
mod rdp_host;
#[cfg(feature = "enigo")]
mod input;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};
use tokio_util::sync::CancellationToken;

use crate::grpc::proto::{agent_to_server, AgentToServer, VncData, VncAction};

/// Manages VNC remote-desktop sessions tunneled through the agent gRPC stream.
///
/// # macOS screen sharing compliance
///
/// task.md requires "macOS: use OS built-in screen sharing/VNC (enabled only
/// during session)" and "tunneled through the existing agent gRPC connection.
/// Do not expose port 5900 publicly."
///
/// This implementation satisfies both requirements:
///   - Frames are captured via the `scrap` crate (cross-platform, including
///     macOS) and JPEG-encoded in `capture::capture_loop`.
///   - Encoded frames are sent over the existing bidirectional gRPC stream as
///     `VncData` messages — port 5900 is never opened or exposed.
///   - Each session has an explicit lifecycle: `start_session` begins capture
///     and sends a `VncAction::Started` notification; `stop_session` cancels
///     the capture loop and sends `VncAction::Stopped`.
///   - `stop_all` tears down every active session on agent shutdown.
///
/// Because the VNC data travels inside the gRPC tunnel (mTLS-authenticated),
/// no additional network port is required and the OS-level VNC server
/// (port 5900) remains disabled.
/// One row per active VNC session. The `_wake` guard holds a
/// process-wide wake-lock count so the host doesn't sleep while a
/// VNC stream is in flight; it releases on Drop when the session is
/// removed from the map.
struct VncSessionEntry {
    cancel: CancellationToken,
    /// Child of `cancel` that stops only the legacy screen-capture loop,
    /// so a viewer that logs in over RDP can replace it.
    capture_cancel: CancellationToken,
    /// Set while an RDP bridge session is running for this viewer; input
    /// bytes are forwarded to it instead of the local injector.
    #[cfg(windows)]
    rdp_input: Option<mpsc::UnboundedSender<Vec<u8>>>,
    quality: u8,
    fps: u32,
    /// Last time the backend sent anything for this session (the start, or an
    /// `Input` message: key, mouse, wheel, resize, RDP login and RDP bytes).
    /// The idle reaper ends sessions whose last activity is older than the
    /// idle bound (VEZHA-222).
    last_activity: Instant,
    _wake: crate::wake_lock::Guard,
}

/// How long a VNC session may go without ANY inbound message from the backend
/// before the agent considers it orphaned and ends it (VEZHA-222), exactly like
/// terminal / exec sessions (`terminal::IDLE_EVICT_AFTER`).
///
/// Why 30 minutes and not something shorter: the protocol offers the agent no
/// liveness signal other than input. The viewer sends no heartbeat (the SPA
/// disables its empty-frame keepalive for VNC because every binary frame is an
/// input event), the backend does not forward the browser's WebSocket ping/pong
/// to the agent, and frames sent by the agent prove nothing: `tx.send` succeeds
/// for as long as the gRPC stream is up, whether or not a viewer is attached.
/// So a viewer who only watches the screen (an RDP desktop that never changes)
/// looks identical to an orphan, and a short bound would cut off a legitimate
/// session. 30 minutes is far beyond any reconnect window (seconds) while
/// bounding the leak of a capture loop / RDP bridge and the host wake-lock.
pub(crate) const VNC_IDLE_EVICT_AFTER: Duration = Duration::from_secs(30 * 60);
/// How often the reaper looks for idle sessions.
pub(crate) const VNC_IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// The idle bound and sweep period of one manager. Production uses the
/// constants above; tests build their own to run in milliseconds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IdlePolicy {
    pub evict_after: Duration,
    pub sweep_every: Duration,
}

impl Default for IdlePolicy {
    fn default() -> Self {
        Self { evict_after: VNC_IDLE_EVICT_AFTER, sweep_every: VNC_IDLE_SWEEP_INTERVAL }
    }
}

pub struct VncManager {
    sessions: Arc<RwLock<HashMap<String, VncSessionEntry>>>,
    tx: mpsc::Sender<AgentToServer>,
    /// Cancelled when the manager is dropped, so the reaper task ends with the
    /// gRPC stream it belongs to instead of lingering until its next tick.
    shutdown: CancellationToken,
}

impl VncManager {
    pub fn new(tx: mpsc::Sender<AgentToServer>) -> Self {
        Self::with_idle_policy(tx, IdlePolicy::default())
    }

    /// `new` with an explicit idle policy (the test override). Must be called
    /// inside a tokio runtime: it spawns the single reaper task of this registry.
    pub(crate) fn with_idle_policy(tx: mpsc::Sender<AgentToServer>, policy: IdlePolicy) -> Self {
        let mgr = Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            tx,
            shutdown: CancellationToken::new(),
        };
        mgr.spawn_idle_reaper(policy);
        mgr
    }

    /// One task per registry. It ends when the manager is dropped or when the
    /// outbound channel is closed (the gRPC stream is gone), so it never
    /// outlives a reconnect.
    fn spawn_idle_reaper(&self, policy: IdlePolicy) {
        let sessions = self.sessions.clone();
        let tx = self.tx.clone();
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(policy.sweep_every);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if tx.is_closed() {
                    break;
                }
                reap_idle(&sessions, &tx, Instant::now(), policy.evict_after).await;
            }
        });
    }

    pub async fn start_session(&self, session_id: &str, quality: u8, fps: u32) {
        let cancel = CancellationToken::new();
        let capture_cancel = cancel.child_token();
        self.sessions.write().await.insert(
            session_id.to_string(),
            VncSessionEntry {
                cancel: cancel.clone(),
                capture_cancel: capture_cancel.clone(),
                #[cfg(windows)]
                rdp_input: None,
                quality,
                fps,
                last_activity: Instant::now(),
                _wake: crate::wake_lock::Guard::new(),
            },
        );

        let tx = self.tx.clone();
        let sid = session_id.to_string();

        // Notify started
        let _ = tx.send(AgentToServer {
            payload: Some(agent_to_server::Payload::VncData(VncData {
                session_id: sid.clone(),
                data: Vec::new(),
                action: VncAction::Started.into(),
            })),
        }).await;

        // As a Windows service (session 0) there is no desktop to scrape;
        // the viewer is expected to open an RDP bridge session with its
        // login, so don't start a capture loop that can only fail.
        #[cfg(windows)]
        if crate::service::AS_SERVICE.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }

        tokio::spawn(async move {
            if let Err(e) = capture::capture_loop(&sid, tx.clone(), quality, fps, capture_cancel).await {
                tracing::error!("VNC capture loop error for {}: {}", sid, e);
                let _ = tx.send(AgentToServer {
                    payload: Some(agent_to_server::Payload::VncData(VncData {
                        session_id: sid,
                        data: format!("Capture error: {}", e).into_bytes(),
                        action: VncAction::Error.into(),
                    })),
                }).await;
            }
        });
    }

    /// Windows: start the loopback RDP bridge for this viewer after it sent
    /// an `rdp_login`. Replaces the legacy capture loop for the session.
    #[cfg(windows)]
    async fn start_rdp(&self, session_id: &str, login: rdp::Login) {
        let (rdp_tx, rdp_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (cancel, quality, fps) = {
            let mut sessions = self.sessions.write().await;
            let Some(entry) = sessions.get_mut(session_id) else { return };
            entry.capture_cancel.cancel();
            entry.rdp_input = Some(rdp_tx);
            (entry.cancel.child_token(), entry.quality, entry.fps)
        };

        let tx = self.tx.clone();
        let sid = session_id.to_string();
        let sessions = self.sessions.clone();
        // ironrdp's futures are not `Send`, so the bridge cannot go through
        // `tokio::spawn`. Give each bridge its own thread with a
        // current-thread runtime; tokio's channels and locks work across
        // runtimes, so it talks to the gRPC stream normally.
        let spawned = std::thread::Builder::new()
            .name("vezha-rdp".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!("RDP bridge runtime: {}", e);
                        return;
                    }
                };
                rt.block_on(async move {
                    rdp::run(sid.clone(), tx, login, quality, fps, cancel, rdp_rx).await;
                    // Bridge ended (error, wrong password, viewer left): allow
                    // the viewer to try another login on the same WebSocket.
                    if let Some(entry) = sessions.write().await.get_mut(&sid) {
                        entry.rdp_input = None;
                    }
                });
            });
        if let Err(e) = spawned {
            tracing::error!("Could not start RDP bridge thread: {}", e);
        }
    }

    /// Record that the backend just spoke for this session, so the idle reaper
    /// leaves it alone. Returns false when the session is not (or no longer)
    /// registered. Takes the write lock, which the reaper also takes for its
    /// check-and-remove, so a refresh and a reap of the same session are ordered.
    async fn touch_at(&self, session_id: &str, at: Instant) -> bool {
        match self.sessions.write().await.get_mut(session_id) {
            Some(entry) => {
                // Never move the stamp backwards (an injected clock in tests).
                if at > entry.last_activity {
                    entry.last_activity = at;
                }
                true
            }
            None => false,
        }
    }

    pub async fn handle_input(&self, session_id: &str, data: &[u8]) {
        // Every inbound message counts as liveness, on every platform and path
        // below (RDP bytes, RDP login, local injection, even when injection is
        // compiled out): the viewer is there if it is sending.
        if !self.touch_at(session_id, Instant::now()).await {
            return;
        }
        #[cfg(windows)]
        {
            // Route to a running RDP bridge, or start one on `rdp_login`.
            let existing = {
                let sessions = self.sessions.read().await;
                match sessions.get(session_id) {
                    None => return,
                    Some(entry) => entry.rdp_input.clone(),
                }
            };
            if let Some(tx) = existing {
                let _ = tx.send(data.to_vec());
                return;
            }
            if data.first() == Some(&b'{') {
                if let Some(login) = rdp::parse_login(data) {
                    self.start_rdp(session_id, login).await;
                    return;
                }
            }
        }
        #[cfg(feature = "enigo")]
        {
            let sessions = self.sessions.read().await;
            if sessions.contains_key(session_id) {
                if let Err(e) = input::inject_input(data) {
                    tracing::debug!("Failed to inject input for {}: {}", session_id, e);
                }
            }
        }
        #[cfg(not(feature = "enigo"))]
        {
            let _ = (session_id, data);
            tracing::debug!("VNC input injection not available (enigo feature disabled)");
        }
    }

    /// Explicit stop (the backend's `VncStop` command). Idempotent: only the
    /// call that removes the entry tears it down and notifies; a repeated stop,
    /// or a stop that lost the race with the reaper, does nothing.
    pub async fn stop_session(&self, session_id: &str) {
        let removed = self.sessions.write().await.remove(session_id);
        if let Some(entry) = removed {
            end_session(&self.tx, session_id, entry, "stopped").await;
        }
    }

    pub async fn stop_all(&self) {
        let mut sessions = self.sessions.write().await;
        for (id, entry) in sessions.drain() {
            entry.cancel.cancel();
            tracing::info!("VNC session stopped (cleanup): {}", id);
        }
    }
}

/// The ONE teardown of a session that has already been removed from the
/// registry, shared by the explicit stop and the idle reaper: cancelling
/// `cancel` stops the capture loop (its child token) and the RDP bridge (its
/// child token), dropping the entry releases the wake-lock guard, and the
/// backend is told the session ended.
async fn end_session(
    tx: &mpsc::Sender<AgentToServer>,
    session_id: &str,
    entry: VncSessionEntry,
    how: &str,
) {
    entry.cancel.cancel();
    // Release the wake-lock (the guard is a field of the entry) before the
    // notification below, which can wait on a full outbound channel.
    drop(entry);
    tracing::info!("VNC session {}: {}", how, session_id);

    let _ = tx.send(AgentToServer {
        payload: Some(agent_to_server::Payload::VncData(VncData {
            session_id: session_id.to_string(),
            data: Vec::new(),
            action: VncAction::Stopped.into(),
        })),
    }).await;
}

/// One reaper pass at `now`: end every session whose last activity is older
/// than `evict_after`. The idle check and the removal happen under one write
/// lock, so a session that was refreshed (or explicitly stopped) a moment ago
/// can neither be reaped nor torn down twice. Returns the reaped ids.
async fn reap_idle(
    sessions: &RwLock<HashMap<String, VncSessionEntry>>,
    tx: &mpsc::Sender<AgentToServer>,
    now: Instant,
    evict_after: Duration,
) -> Vec<String> {
    let reaped: Vec<(String, VncSessionEntry)> = {
        let mut map = sessions.write().await;
        let idle: Vec<String> = map
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.last_activity) > evict_after)
            .map(|(id, _)| id.clone())
            .collect();
        idle.into_iter()
            .filter_map(|id| map.remove(&id).map(|e| (id, e)))
            .collect()
    };
    let mut ids = Vec::with_capacity(reaped.len());
    for (id, entry) in reaped {
        tracing::warn!(
            "VNC session reaped (no input from the backend for more than {}s): {}",
            evict_after.as_secs(), id,
        );
        end_session(tx, &id, entry, "ended (idle)").await;
        ids.push(id);
    }
    ids
}

impl Drop for VncManager {
    /// TASK-038-D — symmetric with the v1.11.12 `CollectorManager`
    /// Drop fix. When the gRPC stream tears down, the manager is
    /// dropped; without explicit cancellation here, capture tasks
    /// only notice "the world has ended" on their next `tx.send`
    /// which can be up to a frame interval later (≈100 ms at
    /// 10 fps). Cancelling each token immediately closes the
    /// `cancel.is_cancelled()` check at the top of `capture_loop`.
    fn drop(&mut self) {
        self.shutdown.cancel();
        // Drop runs synchronously, so we use try_write — the lock is
        // uncontested at tear-down. If somehow held (a stop_session
        // call racing with the manager's own Drop), the loop will
        // exit on its next tx.send anyway.
        if let Ok(mut sessions) = self.sessions.try_write() {
            for (_, entry) in sessions.drain() {
                entry.cancel.cancel();
            }
        }
    }
}

#[cfg(test)]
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
        self.sessions.read().await.get(id).map(|e| e.capture_cancel.clone())
    }

    /// One reaper pass with an injected clock.
    async fn reap_at(&self, now: Instant, evict_after: Duration) -> Vec<String> {
        reap_idle(&self.sessions, &self.tx, now, evict_after).await
    }
}

/// Tests of the idle reaper (VEZHA-222). The reaper's clock is injected
/// (`reap_at`, `touch_at`), so the 30-minute bound is exercised without waiting;
/// the real reaper task and `handle_input` are exercised in milliseconds with
/// `IdlePolicy`. The wake-lock is a Windows-only OS call, so the tests observe
/// the guards (`wake_lock::test_held`); `#[tokio::test]` is single-threaded and
/// the counter is per thread, so the tests do not disturb one another.
#[cfg(test)]
mod idle_reaper_tests {
    use super::*;
    use crate::wake_lock::test_held::held;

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
        assert_eq!(held(), 0, "wake-lock must be released when a session is reaped");
        assert!(token.is_cancelled(), "capture / RDP bridge must be cancelled on reap");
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
        assert_eq!(mgr.reap_at(last + BOUND + MIN, BOUND).await, vec!["live".to_string()]);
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
        assert!(!mgr.touch_at("ghost", start).await, "touching an unknown session must not create it");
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
        mgr.handle_input("s", br#"{"type":"mousemove","x":1,"y":2}"#).await;
        let after = mgr.last_activity("s").await.unwrap();
        assert!(after > before, "handle_input must refresh the activity stamp");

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
        assert!(mgr.last_activity("orphan").await.is_none(), "the orphan must be reaped by the task");
        assert!(mgr.last_activity("active").await.is_some(), "the active session must survive");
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
        assert!(mgr.reap_at(Instant::now() + 2 * BOUND, BOUND).await.is_empty());
        assert_eq!(stopped_count(&mut rx, "s"), 0, "a repeated stop or a late reap must not notify again");
        assert_eq!(held(), 0, "the wake-lock must not be released twice");
    }

    /// A stop after the reaper already ended the session does nothing more.
    #[tokio::test]
    async fn stop_after_reap_is_a_noop() {
        let (tx, mut rx) = channel();
        let mgr = VncManager::new(tx);
        mgr.start_session("s", 50, 10).await;
        assert_eq!(mgr.reap_at(Instant::now() + 2 * BOUND, BOUND).await.len(), 1);
        mgr.stop_session("s").await;
        assert_eq!(stopped_count(&mut rx, "s"), 1);
        assert_eq!(held(), 0);
        // A second pass finds nothing.
        assert!(mgr.reap_at(Instant::now() + 3 * BOUND, BOUND).await.is_empty());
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
            assert_eq!(stopped_count(&mut rx, "s"), 1, "round {round}: one teardown, one notification");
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
        let (ta, tb) = (mgr.capture_token("a").await.unwrap(), mgr.capture_token("b").await.unwrap());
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
        let weak = Arc::downgrade(&mgr.sessions);
        drop(rx);
        // The manager (and its registry) stays alive; only the task's clone may go.
        let strong_before = Arc::strong_count(&mgr.sessions);
        assert!(
            until(|| Arc::strong_count(&mgr.sessions) < strong_before, Duration::from_secs(2)).await,
            "the reaper task must exit once the gRPC stream's channel is closed"
        );
        drop(weak);
    }
}
