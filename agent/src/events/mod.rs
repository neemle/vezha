use tokio::sync::mpsc;
use crate::grpc::proto::{AgentToServer, agent_to_server};

pub mod login;
pub mod storage;

pub async fn watch_events(
    tx: mpsc::Sender<AgentToServer>,
    server_id: &str,
    session_id: &str,
) {
    tracing::info!("Event watchers started");
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        interval.tick().await;

        let login_events = login::detect_login_events();
        for event in login_events {
            let mut event = event;
            event.server_id = server_id.to_string();
            event.session_id = session_id.to_string();
            if event.timestamp.is_none() {
                event.timestamp = Some(prost_types::Timestamp::from(
                    std::time::SystemTime::now(),
                ));
            }
            let _ = tx.send(AgentToServer {
                payload: Some(agent_to_server::Payload::UserSessionEvent(event)),
            }).await;
        }

        let storage_events = storage::detect_removable_storage();
        for event in storage_events {
            let mut event = event;
            event.server_id = server_id.to_string();
            event.session_id = session_id.to_string();
            if event.timestamp.is_none() {
                event.timestamp = Some(prost_types::Timestamp::from(
                    std::time::SystemTime::now(),
                ));
            }
            let _ = tx.send(AgentToServer {
                payload: Some(agent_to_server::Payload::RemovableStorageEvent(event)),
            }).await;
        }
    }
}
