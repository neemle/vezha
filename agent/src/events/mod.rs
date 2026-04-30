use tokio::sync::mpsc;
use crate::grpc::proto::{AgentToServer, agent_to_server};

pub mod login;
pub mod storage;

/// Long-lived watcher that polls login + removable-storage events
/// and forwards them on the agent's outbound `tx`.
///
/// Returns when the receiver side of `tx` is dropped — i.e. when the
/// gRPC stream this watcher belongs to has ended. **This must be the
/// case**: the gRPC `run_stream` outer loop spawns a fresh watcher on
/// every reconnect, so a watcher that ignores `tx.send` errors leaks
/// one tokio task per reconnect cycle. With a 5 s reconnect cadence
/// and the cloud unreachable for a few days, that's tens of thousands
/// of zombie tasks polling /var/log + udev every 5 s. We've seen
/// 4 893 leaked tasks, ~3 cores of CPU, and 1 GB of RSS in the wild —
/// hence the explicit `is_err() → break` checks below.
pub async fn watch_events(
    tx: mpsc::Sender<AgentToServer>,
    server_id: &str,
    session_id: &str,
) {
    tracing::info!("Event watchers started");
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        interval.tick().await;

        // Cheap pre-flight: if the channel has already been closed,
        // skip the poll work entirely so a torn-down stream doesn't
        // pay for one final filesystem scan.
        if tx.is_closed() {
            tracing::debug!("Event watcher: tx closed, exiting");
            return;
        }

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
            if tx.send(AgentToServer {
                payload: Some(agent_to_server::Payload::UserSessionEvent(event)),
            }).await.is_err() {
                tracing::debug!("Event watcher: tx send failed, exiting");
                return;
            }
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
            if tx.send(AgentToServer {
                payload: Some(agent_to_server::Payload::RemovableStorageEvent(event)),
            }).await.is_err() {
                tracing::debug!("Event watcher: tx send failed, exiting");
                return;
            }
        }
    }
}
