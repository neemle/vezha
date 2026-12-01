//! What the test modules of `stream` share: a `StreamSession` built over a given executor, or over
//! the real handlers of `adapters::commands`.

use super::super::proto::AgentToServer;
use super::StreamSession;
use crate::mcp::McpFsConfig;
use crate::metrics::CollectorManager;
use crate::ports::command::CommandExecutor;
use std::sync::atomic::{AtomicI32, AtomicU32};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// A session over `commands`, the ingest mode starting at `Active`; returns it with the shared mode
/// cell.
pub(super) fn session_with(
    tx: mpsc::Sender<AgentToServer>,
    commands: Arc<dyn CommandExecutor>,
) -> (StreamSession, Arc<AtomicI32>) {
    let ingest = Arc::new(AtomicI32::new(
        super::super::proto::IngestMode::Active as i32,
    ));
    let session = StreamSession {
        tx,
        commands,
        shared_topn: Arc::new(AtomicU32::new(10)),
        shared_entry_limit: Arc::new(AtomicU32::new(200)),
        shared_ingest: ingest.clone(),
        shared_watches: Arc::new(Mutex::new(Vec::new())),
        shared_favorites: Arc::new(Mutex::new(Vec::new())),
        shared_active_features: Arc::new(Mutex::new(Vec::new())),
        collector_mgr: Arc::new(CollectorManager::new()),
    };
    (session, ingest)
}

/// A session over the real handlers, with the given `[mcp_fs]` policy.
pub(super) fn real_session(
    tx: mpsc::Sender<AgentToServer>,
    mcp_fs: McpFsConfig,
) -> (StreamSession, Arc<AtomicI32>) {
    let commands = crate::adapters::commands::build(tx.clone(), mcp_fs);
    session_with(tx, commands)
}
