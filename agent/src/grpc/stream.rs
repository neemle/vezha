use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use uuid::Uuid;

use super::proto::{
    agent_control_client::AgentControlClient,
    agent_to_server, server_to_agent,
    AgentToServer, Hello, HeartbeatEvent,
    CommandType, TerminalAction,
};
use crate::config::AgentConfig;
use crate::metrics;
use crate::events;
use crate::terminal::TerminalManager;
use crate::vnc::VncManager;

pub async fn run_agent_loop(config: AgentConfig) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        match run_stream(&config).await {
            Ok(()) => {
                tracing::info!("Stream ended, reconnecting in 5 seconds...");
            }
            Err(e) => {
                tracing::error!("Stream error: {}, reconnecting in 5 seconds...", e);
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn run_stream(config: &AgentConfig) -> Result<(), Box<dyn std::error::Error>> {
    let ingress_url = if config.ingress_endpoint.is_empty() {
        &config.endpoint
    } else {
        &config.ingress_endpoint
    };
    let channel = Channel::from_shared(ingress_url.clone())?
        .connect()
        .await?;

    let mut client = AgentControlClient::new(channel);
    let session_id = Uuid::new_v4().to_string();

    let (tx, rx) = mpsc::channel::<AgentToServer>(256);
    let request_stream = ReceiverStream::new(rx);

    // Send Hello as first message
    let local_ips = get_local_ips();
    let agent_public_ip = discover_public_ip().await.unwrap_or_default();

    tx.send(AgentToServer {
        payload: Some(agent_to_server::Payload::Hello(Hello {
            server_id: config.server_id.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            hostname: hostname::get()
                .map(|h| h.to_string_lossy().to_string())
                .unwrap_or_default(),
            os: std::env::consts::OS.to_string(),
            os_version: sysinfo::System::long_os_version().unwrap_or_default(),
            arch: std::env::consts::ARCH.to_string(),
            proxy_in_use: config.proxy.enabled,
            proxy_type: config.proxy.proxy_type.clone(),
            agent_public_ip,
            local_ips,
            session_id: session_id.clone(),
        })),
    })
    .await?;

    let response = client.agent_stream(request_stream).await?;
    let mut stream = response.into_inner();

    // Read Welcome
    let welcome_msg = stream.message().await?;
    let welcome = match welcome_msg {
        Some(msg) => match msg.payload {
            Some(server_to_agent::Payload::Welcome(w)) => w,
            _ => return Err("First server message is not Welcome".into()),
        },
        None => return Err("Stream closed before Welcome".into()),
    };

    let admission = welcome.admission();
    if admission == super::proto::AdmissionStatus::Rejected {
        tracing::error!(
            "Connection rejected: {:?} - {}",
            welcome.rejection_reason(),
            welcome.rejection_message
        );
        return Err("Connection rejected".into());
    }

    let ingest_mode = welcome.ingest_mode();
    tracing::info!(
        "Connected: ingest_mode={:?}, license={:?}",
        ingest_mode,
        welcome.effective_license()
    );

    // Create terminal and VNC managers
    let terminal_mgr = TerminalManager::new(tx.clone());
    let vnc_mgr = VncManager::new(tx.clone());

    // Spawn telemetry/heartbeat sender
    let tx_clone = tx.clone();
    let server_id = config.server_id.clone();
    let sid = session_id.clone();

    tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(1));

        loop {
            interval.tick().await;
            seq += 1;

            if ingest_mode == super::proto::IngestMode::Active {
                let sample = metrics::collect_telemetry_sample(
                    &server_id, &sid, seq,
                );

                if tx_clone
                    .send(AgentToServer {
                        payload: Some(agent_to_server::Payload::Telemetry(sample)),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            } else if seq % 10 == 0 {
                // Heartbeat every 10 seconds in IGNORE mode
                if tx_clone
                    .send(AgentToServer {
                        payload: Some(agent_to_server::Payload::Heartbeat(HeartbeatEvent {
                            server_id: server_id.clone(),
                            session_id: sid.clone(),
                            seq,
                            timestamp: Some(prost_types::Timestamp::from(std::time::SystemTime::now())),
                        })),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    });

    // Spawn event watcher
    let tx_events = tx.clone();
    let server_id_events = config.server_id.clone();
    let sid_events = session_id.clone();
    tokio::spawn(async move {
        events::watch_events(tx_events, &server_id_events, &sid_events).await;
    });

    // Process server-to-agent messages
    while let Some(msg) = stream.message().await? {
        match msg.payload {
            Some(server_to_agent::Payload::PolicyUpdate(update)) => {
                tracing::info!("Policy update: ingest_mode={:?}", update.ingest_mode());
            }
            Some(server_to_agent::Payload::ConfigUpdate(update)) => {
                tracing::info!("Config update received");
                if let Some(cfg) = update.metric_config {
                    tracing::info!("New TOPN size: {}", cfg.topn_size);
                }
            }
            Some(server_to_agent::Payload::Command(cmd)) => {
                tracing::info!("Command received: {:?} id={}", cmd.command_type(), cmd.command_id);
                match cmd.command_type() {
                    CommandType::TerminalStart => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        terminal_mgr.start_session(sess_id).await;
                    }
                    CommandType::TerminalStop => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        terminal_mgr.stop_session(sess_id).await;
                    }
                    CommandType::VncStart => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        let quality: u8 = cmd.params.get("quality")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(50);
                        let fps: u32 = cmd.params.get("fps")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(10);
                        vnc_mgr.start_session(sess_id, quality, fps).await;
                    }
                    CommandType::VncStop => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        vnc_mgr.stop_session(sess_id).await;
                    }
                    _ => {}
                }
            }
            Some(server_to_agent::Payload::TerminalData(term_data)) => {
                match TerminalAction::try_from(term_data.action) {
                    Ok(TerminalAction::Data) => {
                        terminal_mgr.write_input(&term_data.session_id, &term_data.data).await;
                    }
                    Ok(TerminalAction::Resize) => {
                        // Parse resize JSON from data
                        if let Ok(resize) = serde_json::from_slice::<serde_json::Value>(&term_data.data) {
                            let rows = resize.get("rows").and_then(|v| v.as_u64()).unwrap_or(24) as u16;
                            let cols = resize.get("cols").and_then(|v| v.as_u64()).unwrap_or(80) as u16;
                            terminal_mgr.resize(&term_data.session_id, rows, cols).await;
                        }
                    }
                    _ => {}
                }
            }
            Some(server_to_agent::Payload::VncData(vnc_data)) => {
                if super::proto::VncAction::try_from(vnc_data.action) == Ok(super::proto::VncAction::Input) {
                    vnc_mgr.handle_input(&vnc_data.session_id, &vnc_data.data).await;
                }
            }
            Some(server_to_agent::Payload::SessionEvicted(evicted)) => {
                tracing::warn!("Session evicted: {}", evicted.reason);
                terminal_mgr.stop_all().await;
                vnc_mgr.stop_all().await;
                return Ok(());
            }
            _ => {}
        }
    }

    // Cleanup on disconnect
    terminal_mgr.stop_all().await;
    vnc_mgr.stop_all().await;

    Ok(())
}

fn get_local_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(addrs) = local_ip_address::list_afinet_netifas() {
        for (_, ip) in addrs {
            ips.push(ip.to_string());
        }
    }
    ips
}

async fn discover_public_ip() -> Option<String> {
    match reqwest::get("https://api.ipify.org").await {
        Ok(resp) => resp.text().await.ok(),
        Err(_) => None,
    }
}
