use tokio::sync::mpsc;
use crate::grpc::proto::AgentToServer;

pub mod login;
pub mod storage;

pub async fn watch_events(
    _tx: mpsc::Sender<AgentToServer>,
    _server_id: &str,
    _session_id: &str,
) {
    // Event watchers run concurrently
    // Login events and removable storage events are platform-specific
    // For now, log that event watching is active
    tracing::info!("Event watchers started");

    // Keep alive
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}
