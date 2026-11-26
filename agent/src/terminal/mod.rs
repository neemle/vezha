mod echo_mode;
mod exec_guard;
mod pty_session;
#[cfg(test)]
mod qa8_tests;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, RwLock};

use crate::grpc::proto::{agent_to_server, AgentToServer, TerminalData, TerminalAction};
use pty_session::PtySession;

/// A session entry tracks the PtySession plus the last time the server
/// sent input. An idle-eviction loop reaps entries that have seen no
/// input for `IDLE_EVICT_AFTER`. Without this, a backend network drop
/// (WebSocket → business-api → gRPC path broken between stop_session
/// being intended and being delivered) would leak the entry forever:
/// the keepalive thread breaks once `tx.send` errors, but nothing
/// removes the session from the map or kills its child shell.
struct SessionEntry {
    session: PtySession,
    last_input_at: Instant,
    /// Held for the lifetime of this entry. Drop releases the
    /// process-wide wake-lock count by 1; the system can sleep again
    /// once all guards are dropped.
    _wake: crate::wake_lock::Guard,
}

/// A terminal session is considered "abandoned" if the server hasn't
/// sent any input for this long. 30 minutes is comfortably longer
/// than any realistic backend reconnect window (we typically recover
/// in seconds) but short enough that an orphaned shell can't run
/// forever billing CPU.
const IDLE_EVICT_AFTER: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// How often the eviction sweeper runs.
const IDLE_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

pub struct TerminalManager {
    sessions: Arc<RwLock<HashMap<String, SessionEntry>>>,
    tx: mpsc::Sender<AgentToServer>,
}

impl TerminalManager {
    pub fn new(tx: mpsc::Sender<AgentToServer>) -> Self {
        let mgr = Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            tx,
        };
        mgr.spawn_idle_sweeper();
        mgr
    }

    /// Spawn a background task that periodically reaps sessions whose
    /// last server-side input is older than `IDLE_EVICT_AFTER`. The
    /// task exits when `tx` closes (i.e. when this manager's gRPC
    /// stream tears down), so we don't leak tasks across reconnects.
    fn spawn_idle_sweeper(&self) {
        let sessions = self.sessions.clone();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(IDLE_SWEEP_INTERVAL);
            loop {
                ticker.tick().await;
                if tx.is_closed() { break; }
                let now = Instant::now();
                let mut to_evict: Vec<String> = Vec::new();
                {
                    let s = sessions.read().await;
                    for (id, entry) in s.iter() {
                        if now.duration_since(entry.last_input_at) > IDLE_EVICT_AFTER {
                            to_evict.push(id.clone());
                        }
                    }
                }
                if to_evict.is_empty() { continue; }
                let mut s = sessions.write().await;
                for id in to_evict {
                    if let Some(entry) = s.remove(&id) {
                        entry.session.kill();
                        tracing::info!(
                            "Terminal session reaped (idle > {}m): {}",
                            IDLE_EVICT_AFTER.as_secs() / 60, id,
                        );
                    }
                }
            }
        });
    }

    pub async fn start_session(&self, session_id: &str) {
        let tx = self.tx.clone();
        let sid = session_id.to_string();

        match PtySession::new(&sid, tx) {
            Ok(session) => {
                self.sessions.write().await.insert(sid.clone(), SessionEntry {
                    session,
                    last_input_at: Instant::now(),
                    _wake: crate::wake_lock::Guard::new(),
                });
                tracing::info!("Terminal session started: {}", sid);
            }
            Err(e) => {
                tracing::error!("Failed to start terminal session {}: {}", sid, e);
                let _ = self
                    .tx
                    .send(exited_frame(sid, format!("Failed to start terminal: {}\r\n", e)))
                    .await;
            }
        }
    }

    pub async fn write_input(&self, session_id: &str, data: &[u8]) {
        let mut sessions = self.sessions.write().await;
        if let Some(entry) = sessions.get_mut(session_id) {
            entry.last_input_at = Instant::now();
            if let Err(e) = entry.session.write(data) {
                tracing::error!("Failed to write to terminal {}: {}", session_id, e);
            }
        }
    }

    pub async fn resize(&self, session_id: &str, rows: u16, cols: u16) {
        let mut sessions = self.sessions.write().await;
        if let Some(entry) = sessions.get_mut(session_id) {
            // Resize counts as activity for idle-eviction purposes —
            // a user actively framing the terminal isn't abandoned.
            entry.last_input_at = Instant::now();
            if let Err(e) = entry.session.resize(rows, cols) {
                tracing::error!("Failed to resize terminal {}: {}", session_id, e);
            }
        }
    }

    pub async fn start_docker_exec_session(&self, session_id: &str, container_id: &str) {
        let tx = self.tx.clone();
        let sid = session_id.to_string();

        match PtySession::new_docker_exec(&sid, container_id, tx) {
            Ok(session) => {
                self.sessions.write().await.insert(sid.clone(), SessionEntry {
                    session,
                    last_input_at: Instant::now(),
                    _wake: crate::wake_lock::Guard::new(),
                });
                tracing::info!("Docker exec session started: {} container={}", sid, container_id);
            }
            Err(e) => {
                tracing::error!("Failed to start docker exec session {}: {}", sid, e);
                let _ = self
                    .tx
                    .send(exited_frame(sid, format!("Failed to start docker exec: {}\r\n", e)))
                    .await;
            }
        }
    }

    pub async fn stop_session(&self, session_id: &str) {
        if let Some(entry) = self.sessions.write().await.remove(session_id) {
            entry.session.kill();
            tracing::info!("Terminal session stopped: {}", session_id);
        }
    }

    pub async fn stop_all(&self) {
        let mut sessions = self.sessions.write().await;
        for (id, entry) in sessions.drain() {
            entry.session.kill();
            tracing::info!("Terminal session stopped (cleanup): {}", id);
        }
    }
}

/// The frame that tells the server a terminal session could not start (the text is shown in the
/// browser's terminal) and is over. It reports no echo mode: `input_mode` stays unspecified
/// (VEZHA-205 slice 1: the agent only compiles against the new field; slice 2 reports the mode).
fn exited_frame(session_id: String, text: String) -> AgentToServer {
    AgentToServer {
        payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
            session_id,
            data: text.into_bytes(),
            action: TerminalAction::Exited.into(),
            ..Default::default()
        })),
    }
}
