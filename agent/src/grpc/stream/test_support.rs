//! What the test modules of `stream` share: a `StreamSession` built over a given executor, or over
//! the real handlers of `adapters::commands`.

use super::super::proto::AgentToServer;
use super::StreamSession;
use crate::mcp::McpFsConfig;
use crate::ports::collector::Platform;
use crate::ports::command::CommandExecutor;
use crate::ports::registry::CollectorRegistry;
use crate::sampling::LoopKnobs;
use std::sync::atomic::{AtomicI32, AtomicU32};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// A session over `commands`, the ingest mode starting at `Active`; returns it with the shared mode
/// cell. Its collector registry is empty (no collector runs in these tests).
pub(super) fn session_with(
    tx: mpsc::Sender<AgentToServer>,
    commands: Arc<dyn CommandExecutor>,
) -> (StreamSession, Arc<AtomicI32>) {
    session_with_collectors(
        tx,
        commands,
        Arc::new(CollectorRegistry::new(Platform::current())),
    )
}

/// The same over a registry of the test's own.
pub(super) fn session_with_collectors(
    tx: mpsc::Sender<AgentToServer>,
    commands: Arc<dyn CommandExecutor>,
    collectors: Arc<CollectorRegistry>,
) -> (StreamSession, Arc<AtomicI32>) {
    let ingest = Arc::new(AtomicI32::new(
        super::super::proto::IngestMode::Active as i32,
    ));
    let session = StreamSession {
        tx,
        commands,
        knobs: LoopKnobs {
            topn: Arc::new(AtomicU32::new(10)),
            ingest: ingest.clone(),
            watches: Arc::new(Mutex::new(Vec::new())),
            entry_limit: Arc::new(AtomicU32::new(200)),
            favorites: Arc::new(Mutex::new(Vec::new())),
        },
        collectors,
        welcome_notice: None,
    };
    (session, ingest)
}

/// A session over the real handlers, with the given `[mcp_fs]` policy.
pub(super) fn real_session(
    tx: mpsc::Sender<AgentToServer>,
    mcp_fs: McpFsConfig,
) -> (StreamSession, Arc<AtomicI32>) {
    let commands =
        crate::adapters::commands::build_on(tx.clone(), mcp_fs, crate::vnc::testing::platform().0);
    session_with(tx, commands)
}
