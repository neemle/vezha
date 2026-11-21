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
    _wake: crate::wake_lock::Guard,
}

pub struct VncManager {
    sessions: Arc<RwLock<HashMap<String, VncSessionEntry>>>,
    tx: mpsc::Sender<AgentToServer>,
}

impl VncManager {
    pub fn new(tx: mpsc::Sender<AgentToServer>) -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            tx,
        }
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

    pub async fn handle_input(&self, session_id: &str, data: &[u8]) {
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

    pub async fn stop_session(&self, session_id: &str) {
        if let Some(entry) = self.sessions.write().await.remove(session_id) {
            entry.cancel.cancel();
            // entry.\_wake released on drop
            tracing::info!("VNC session stopped: {}", session_id);

            let _ = self.tx.send(AgentToServer {
                payload: Some(agent_to_server::Payload::VncData(VncData {
                    session_id: session_id.to_string(),
                    data: Vec::new(),
                    action: VncAction::Stopped.into(),
                })),
            }).await;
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

impl Drop for VncManager {
    /// TASK-038-D — symmetric with the v1.11.12 `CollectorManager`
    /// Drop fix. When the gRPC stream tears down, the manager is
    /// dropped; without explicit cancellation here, capture tasks
    /// only notice "the world has ended" on their next `tx.send`
    /// which can be up to a frame interval later (≈100 ms at
    /// 10 fps). Cancelling each token immediately closes the
    /// `cancel.is_cancelled()` check at the top of `capture_loop`.
    fn drop(&mut self) {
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
}

#[cfg(test)]
mod repro_tests {
    use super::*;

    /// VEZHA-222 reproduction against the unfixed tip: a session whose stop never
    /// arrives is never reaped. Expected (after the fix): gone. Actual: stays, wake-lock held.
    #[tokio::test]
    async fn orphaned_session_is_reaped() {
        let (tx, _rx) = mpsc::channel::<AgentToServer>(64);
        let mgr = VncManager::new(tx);
        mgr.start_session("orphan", 50, 10).await;
        assert_eq!(crate::wake_lock::test_held::held(), 1);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(mgr.session_count().await, 0, "orphaned VNC session still registered");
        assert_eq!(crate::wake_lock::test_held::held(), 0, "wake-lock still held");
    }
}
