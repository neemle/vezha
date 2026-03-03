mod pty_session;

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};

use crate::grpc::proto::{agent_to_server, AgentToServer, TerminalData, TerminalAction};
use pty_session::PtySession;

pub struct TerminalManager {
    sessions: Arc<RwLock<HashMap<String, PtySession>>>,
    tx: mpsc::Sender<AgentToServer>,
}

impl TerminalManager {
    pub fn new(tx: mpsc::Sender<AgentToServer>) -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            tx,
        }
    }

    pub async fn start_session(&self, session_id: &str) {
        let tx = self.tx.clone();
        let sid = session_id.to_string();

        match PtySession::new(&sid, tx) {
            Ok(session) => {
                self.sessions.write().await.insert(sid.clone(), session);
                tracing::info!("Terminal session started: {}", sid);
            }
            Err(e) => {
                tracing::error!("Failed to start terminal session {}: {}", sid, e);
                let _ = self.tx.send(AgentToServer {
                    payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                        session_id: sid,
                        data: format!("Failed to start terminal: {}\r\n", e).into_bytes(),
                        action: TerminalAction::Exited.into(),
                    })),
                }).await;
            }
        }
    }

    pub async fn write_input(&self, session_id: &str, data: &[u8]) {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(session_id) {
            if let Err(e) = session.write(data) {
                tracing::error!("Failed to write to terminal {}: {}", session_id, e);
            }
        }
    }

    pub async fn resize(&self, session_id: &str, rows: u16, cols: u16) {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(session_id) {
            if let Err(e) = session.resize(rows, cols) {
                tracing::error!("Failed to resize terminal {}: {}", session_id, e);
            }
        }
    }

    pub async fn start_docker_exec_session(&self, session_id: &str, container_id: &str) {
        let tx = self.tx.clone();
        let sid = session_id.to_string();

        match PtySession::new_docker_exec(&sid, container_id, tx) {
            Ok(session) => {
                self.sessions.write().await.insert(sid.clone(), session);
                tracing::info!("Docker exec session started: {} container={}", sid, container_id);
            }
            Err(e) => {
                tracing::error!("Failed to start docker exec session {}: {}", sid, e);
                let _ = self.tx.send(AgentToServer {
                    payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                        session_id: sid,
                        data: format!("Failed to start docker exec: {}\r\n", e).into_bytes(),
                        action: TerminalAction::Exited.into(),
                    })),
                }).await;
            }
        }
    }

    pub async fn stop_session(&self, session_id: &str) {
        if let Some(session) = self.sessions.write().await.remove(session_id) {
            session.kill();
            tracing::info!("Terminal session stopped: {}", session_id);
        }
    }

    pub async fn stop_all(&self) {
        let mut sessions = self.sessions.write().await;
        for (id, session) in sessions.drain() {
            session.kill();
            tracing::info!("Terminal session stopped (cleanup): {}", id);
        }
    }
}
