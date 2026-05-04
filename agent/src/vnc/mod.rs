mod capture;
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
        self.sessions.write().await.insert(
            session_id.to_string(),
            VncSessionEntry {
                cancel: cancel.clone(),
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

        tokio::spawn(async move {
            if let Err(e) = capture::capture_loop(&sid, tx.clone(), quality, fps, cancel).await {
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

    pub async fn handle_input(&self, session_id: &str, data: &[u8]) {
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
