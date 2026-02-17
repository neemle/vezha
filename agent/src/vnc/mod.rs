mod capture;
mod input;

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tokio_util::sync::CancellationToken;

use crate::grpc::proto::{agent_to_server, AgentToServer, VncData, VncAction};

pub struct VncManager {
    sessions: Arc<RwLock<HashMap<String, CancellationToken>>>,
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
        self.sessions.write().await.insert(session_id.to_string(), cancel.clone());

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
        let sessions = self.sessions.read().await;
        if sessions.contains_key(session_id) {
            if let Err(e) = input::inject_input(data) {
                tracing::debug!("Failed to inject input for {}: {}", session_id, e);
            }
        }
    }

    pub async fn stop_session(&self, session_id: &str) {
        if let Some(cancel) = self.sessions.write().await.remove(session_id) {
            cancel.cancel();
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
        for (id, cancel) in sessions.drain() {
            cancel.cancel();
            tracing::info!("VNC session stopped (cleanup): {}", id);
        }
    }
}
