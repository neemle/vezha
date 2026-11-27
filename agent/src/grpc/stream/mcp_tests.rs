//! The file commands through the real message loop (VEZHA-25 A1): `serve_messages` is fed
//! `ServerToAgent` commands and the results are read from the outbound channel, exactly what the
//! backend would see. A command the agent does not answer makes the backend wait 30 s, so every
//! command here must produce a result, and quickly.

use super::super::proto::{
    agent_to_server, server_to_agent, AgentToServer, Command, CommandResult, CommandType,
    ServerToAgent,
};
use super::{serve_messages, StreamSession};
use crate::mcp::McpFsConfig;
use crate::metrics::CollectorManager;
use crate::terminal::TerminalManager;
use crate::vnc::VncManager;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, AtomicU32};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn command(command_type: i32, id: &str) -> Result<ServerToAgent, tonic::Status> {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::Command(Command {
            command_id: id.to_string(),
            command_type,
            params: HashMap::from([("req".to_string(), String::new())]),
        })),
    })
}

/// Serves `items` with the given policy and returns every command result the loop sent.
async fn results_of(
    mcp_fs: McpFsConfig,
    items: Vec<Result<ServerToAgent, tonic::Status>>,
) -> Vec<CommandResult> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<AgentToServer>(64);
    let session = StreamSession {
        tx: tx.clone(),
        terminal_mgr: TerminalManager::new(tx.clone()),
        vnc_mgr: VncManager::new(tx),
        shared_topn: Arc::new(AtomicU32::new(10)),
        shared_entry_limit: Arc::new(AtomicU32::new(200)),
        shared_ingest: Arc::new(AtomicI32::new(0)),
        shared_watches: Arc::new(Mutex::new(Vec::new())),
        shared_favorites: Arc::new(Mutex::new(Vec::new())),
        shared_active_features: Arc::new(Mutex::new(Vec::new())),
        collector_mgr: Arc::new(CollectorManager::new()),
        mcp_fs,
    };
    let mut stream = tokio_stream::iter(items);
    tokio::time::timeout(Duration::from_secs(1), serve_messages(&mut stream, session))
        .await
        .expect("the loop answered within a second")
        .expect("the loop ended cleanly");
    let mut out = Vec::new();
    while let Ok(message) = rx.try_recv() {
        if let Some(agent_to_server::Payload::CommandResult(result)) = message.payload {
            out.push(result);
        }
    }
    out
}

const FS_TYPES: [CommandType; 4] = [
    CommandType::FsList,
    CommandType::FsStat,
    CommandType::FsRead,
    CommandType::McpProbe,
];

fn all_four() -> Vec<Result<ServerToAgent, tonic::Status>> {
    FS_TYPES
        .iter()
        .map(|t| command(*t as i32, &format!("c{}", *t as i32)))
        .collect()
}

/// A default configuration (the agent of every fielded config file): all four commands come back
/// as `mcp_fs_disabled` with their own command id, nothing is silent. Planted failure: remove the
/// arm from the loop (the commands fall into `_ => {}`): no results, red.
#[tokio::test]
async fn with_the_default_config_every_file_command_is_answered_disabled() {
    let results = results_of(McpFsConfig::default(), all_four()).await;
    assert_eq!(results.len(), 4, "every command is answered: {results:?}");
    for (result, t) in results.iter().zip(FS_TYPES) {
        assert_eq!(result.command_id, format!("c{}", t as i32));
        assert!(!result.success, "{t:?}");
        assert_eq!(result.error, "mcp_fs_disabled", "{t:?}");
        assert!(result.output.is_empty(), "{t:?}");
    }
}

/// `enabled = false` with roots, and `enabled = true` with none, are both disabled in the loop.
#[tokio::test]
async fn enabled_false_and_enabled_without_roots_are_answered_disabled() {
    let off_with_root = McpFsConfig {
        enabled: false,
        roots: vec!["/srv/fixture".to_string()],
        ..McpFsConfig::default()
    };
    let on_without_root = McpFsConfig {
        enabled: true,
        ..McpFsConfig::default()
    };
    for cfg in [off_with_root, on_without_root] {
        let results = results_of(cfg, all_four()).await;
        assert_eq!(results.len(), 4);
        assert!(results
            .iter()
            .all(|r| !r.success && r.error == "mcp_fs_disabled"));
    }
}

/// A command of a type this agent does not know is skipped like before, and the loop goes on.
#[tokio::test]
async fn an_unknown_command_type_is_still_skipped() {
    let results = results_of(
        McpFsConfig::default(),
        vec![command(99, "x"), command(CommandType::FsRead as i32, "y")],
    )
    .await;
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0].command_id, "y");
}

#[cfg(unix)]
#[tokio::test]
async fn an_active_agent_answers_through_the_loop() {
    let active = McpFsConfig {
        enabled: true,
        roots: vec!["/srv/fixture".to_string()],
        ..McpFsConfig::default()
    };
    let results = results_of(active, all_four()).await;
    assert_eq!(results.len(), 4);
    for result in &results[..3] {
        assert_eq!(result.error, "mcp_fs_not_implemented");
    }
    assert!(results[3].success && results[3].error.is_empty() && !results[3].output.is_empty());
}
