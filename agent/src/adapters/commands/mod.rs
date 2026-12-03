//! The command handlers behind the `CommandExecutor` port (VEZHA-208 S0): the dispatch that was one
//! `match CommandType` in `grpc/stream.rs`, one module per family of commands.
//!
//! | module | command types | how it answers |
//! |---|---|---|
//! | [`session`] | `TerminalStart/Stop`, `VncStart/Stop`, `DockerExecStart/Stop`, and the terminal / VNC data frames | in line, no `CommandResult` (the session managers stream their own frames) |
//! | [`docker`] | `DockerContainerStart/Stop/Restart/Logs`, `DockerImagePrune` | deferred |
//! | [`upgrade`] | `UpgradeAgent` | deferred |
//! | [`forensics`] | `WebForensicStart/Status/Fetch/Delete` | deferred |
//! | [`dirwatch`] | `DirWatch*`, `DirSnapshot*`, `DirDiff*` | in line for the cheap ones, deferred for the three that scan |
//! | [`fs`] | `FsList/Stat/Read`, `McpProbe` | deferred |
//!
//! The types no handler claims (`RestartService`, `ExecShell`, `SshKeyAdd/Remove`, `CertRenew`,
//! `StartService/StopService`, the unspecified one, and any a newer backend sends) are skipped
//! without an answer, as the message loop always did. [`build`] assembles the registry a stream
//! uses.

use std::str::FromStr;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::mcp::McpFsConfig;
use crate::ports::command::{
    CommandExecutor, CommandHandler, LocalBoxFuture, Outcome, SessionFrame,
};
use crate::vnc::VncPlatform;
use crate::wire::{AgentToServer, Command, CommandResult};

pub mod dirwatch;
pub mod docker;
pub mod forensics;
pub mod fs;
pub mod session;
pub mod upgrade;

#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod tests;

/// The handlers of every family, behind the port. `tx` is the outbound channel of the stream: only
/// the terminal and VNC session managers keep it, for the frames they stream on their own.
///
/// This is the ONE place the agent chooses the real machine for the VNC manager
/// (`VncPlatform::production()`: the live screen capture and, on Windows, the real Remote Desktop
/// setting). Everything that is not the running agent builds the registry with [`build_on`] and the
/// doubles of `vnc::testing` (VEZHA-26 R4a).
pub fn build(tx: mpsc::Sender<AgentToServer>, mcp_fs: McpFsConfig) -> Arc<dyn CommandExecutor> {
    build_on(tx, mcp_fs, VncPlatform::production())
}

/// [`build`] on an explicit VNC platform.
pub(crate) fn build_on(
    tx: mpsc::Sender<AgentToServer>,
    mcp_fs: McpFsConfig,
    vnc: VncPlatform,
) -> Arc<dyn CommandExecutor> {
    Arc::new(HandlerRegistry::new(handlers(tx, mcp_fs, vnc)))
}

/// One handler per family. Must be called inside a tokio runtime (the session managers spawn their
/// idle reapers).
fn handlers(
    tx: mpsc::Sender<AgentToServer>,
    mcp_fs: McpFsConfig,
    vnc: VncPlatform,
) -> Vec<Box<dyn CommandHandler>> {
    vec![
        Box::new(session::SessionHandler::with_platform(tx, vnc)),
        Box::new(docker::DockerHandler),
        Box::new(upgrade::UpgradeHandler),
        Box::new(forensics::ForensicsHandler),
        Box::new(dirwatch::DirWatchHandler),
        Box::new(fs::FsHandler::new(mcp_fs)),
    ]
}

/// The `CommandExecutor` of the agent: asks each handler whether it claims the type of the
/// command, and runs the one that does.
pub struct HandlerRegistry {
    handlers: Vec<Box<dyn CommandHandler>>,
}

impl HandlerRegistry {
    pub fn new(handlers: Vec<Box<dyn CommandHandler>>) -> Self {
        Self { handlers }
    }

    fn handler_of(&self, command: &Command) -> Option<&dyn CommandHandler> {
        let command_type = command.command_type();
        self.handlers
            .iter()
            .map(|h| h.as_ref())
            .find(|h| h.handles(command_type))
    }
}

impl CommandExecutor for HandlerRegistry {
    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        match self.handler_of(&command) {
            Some(handler) => {
                tracing::debug!(family = handler.family(), id = %command.command_id, "command routed");
                handler.handle(command)
            }
            None => Box::pin(async { Outcome::Unhandled }),
        }
    }

    fn session_frame(&self, frame: SessionFrame) -> LocalBoxFuture<'_, ()> {
        Box::pin(async move {
            for handler in &self.handlers {
                handler.session_frame(&frame).await;
            }
        })
    }

    fn stop_all(&self) -> LocalBoxFuture<'_, ()> {
        Box::pin(async move {
            for handler in &self.handlers {
                handler.stop_all().await;
            }
        })
    }
}

// ── what the handlers share: reading parameters, building results ─────────────────────────────────

/// A string parameter, empty when the command does not carry it.
pub(crate) fn param(command: &Command, name: &str) -> String {
    command.params.get(name).cloned().unwrap_or_default()
}

/// A parameter parsed as `T`, `default` when it is absent or does not parse.
pub(crate) fn param_or<T: FromStr>(command: &Command, name: &str, default: T) -> T {
    command
        .params
        .get(name)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The session id of a terminal or VNC command: its `session_id` parameter, the command id when
/// the parameter is absent.
pub(crate) fn session_id_of(command: &Command) -> String {
    command
        .params
        .get("session_id")
        .cloned()
        .unwrap_or_else(|| command.command_id.clone())
}

/// A successful result carrying `output`.
pub(crate) fn succeeded(command_id: String, output: String) -> CommandResult {
    CommandResult {
        command_id,
        success: true,
        output,
        ..Default::default()
    }
}

/// A failed result carrying the error text.
pub(crate) fn failed(command_id: String, error: String) -> CommandResult {
    CommandResult {
        command_id,
        success: false,
        error,
        ..Default::default()
    }
}

/// A successful result whose output is the text of a JSON document (the integrity and forensic
/// families answer `success = true` and put their own `{"error": ...}` inside the output).
pub(crate) fn json_result(command_id: String, json: serde_json::Value) -> CommandResult {
    succeeded(command_id, json.to_string())
}

/// The JSON a blocking task answers when it did not finish (the task panicked or was cancelled).
pub(crate) fn join_error(e: tokio::task::JoinError) -> serde_json::Value {
    serde_json::json!({"error": e.to_string()})
}
