//! The read-only file commands (VEZHA-25 wave A): `FsList`, `FsStat`, `FsRead` and `McpProbe`.
//! Always answered (a silent agent makes the backend wait out its command budget):
//! `mcp_fs_disabled` unless the operator enabled the feature in `agent.toml`.

use crate::mcp::McpFsConfig;
use crate::ports::command::{CommandHandler, LocalBoxFuture, Outcome};
use crate::wire::{Command, CommandType};

pub struct FsHandler {
    /// The `[mcp_fs]` policy this agent started with: the commands follow it (narrowed by the live
    /// file, see `mcp::live`).
    startup: McpFsConfig,
}

impl FsHandler {
    pub fn new(startup: McpFsConfig) -> Self {
        Self { startup }
    }
}

/// What the agent does for the file commands when its stream starts: narrowing is live (VEZHA-25 A2,
/// R3: the commands follow `agent.toml` as it is now, never wider than the configuration this agent
/// started with) and the host roots are pinned (a root that is replaced later is refused, VEZHA-25
/// QA-F1).
pub fn arm(startup: &McpFsConfig, config_path: std::path::PathBuf) {
    crate::mcp::live::follow(Some(config_path));
    crate::mcp::pin_startup(startup);
}

impl CommandHandler for FsHandler {
    fn family(&self) -> &'static str {
        "fs"
    }

    fn handles(&self, command_type: CommandType) -> bool {
        matches!(
            command_type,
            CommandType::FsList | CommandType::FsStat | CommandType::FsRead | CommandType::McpProbe
        )
    }

    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        // The file work never runs in the message loop (a hung read of an NFS mount or a
        // FIFO would stop the heartbeats, the terminals and every other command):
        // a task per command, the work on the blocking pool under the limits of
        // `mcp::runner` (VEZHA-25 A2, R1).
        let startup = self.startup.clone();
        Box::pin(async move {
            Outcome::Deferred(Box::pin(async move {
                crate::mcp::handle_command_async(&startup, command).await
            }))
        })
    }
}
