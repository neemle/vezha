//! MCP read-only file access, agent side (VEZHA-25 wave A).
//!
//! Slice A1 (this one) is the scaffolding only: the command entry point, the configuration gate and
//! the capability the agent advertises. The read engine (path resolution, the sandbox, listing,
//! reading) is slice A2 and replaces [`not_implemented`]; nothing here opens, lists or reads a path.
//!
//! The rule of the whole module: DEFAULT DENY. Every command of the family is answered, never left
//! silent (a silent agent makes the backend wait its 30 s command budget), and while the feature is
//! not active (`[mcp_fs] enabled = true` and at least one valid root, see [`config::McpFsConfig`]) the
//! answer is the stable `mcp_fs_disabled`, whatever the cloud sends. Wave A is Linux only (architect D4,
//! TL review F4): on any other OS (Windows, macOS, the BSDs) an ENABLED agent answers
//! `mcp_fs_unsupported_platform` to the three file
//! commands and its probe says `platform_supported = false`; it never advertises the capability.

use base64::Engine as _;
use prost::Message as _;

use crate::grpc::proto::{
    Command, CommandResult, CommandType, FsErrorCode, FsListRequest, FsReadRequest, FsStatRequest,
    McpProbeRequest, McpProbeResponse,
};

pub mod config;

pub use config::{Gate, McpFsConfig};

/// The capability the agent puts in `Hello.capabilities` while the file commands answer with content.
pub const CAPABILITY_FS_V1: &str = "mcp_fs_v1";

/// The stable `CommandResult.error` of a command refused because the feature is off.
pub const ERROR_DISABLED: &str = "mcp_fs_disabled";

/// The answer of an active agent to a file command until slice A2 lands the engine.
pub const ERROR_NOT_IMPLEMENTED: &str = "mcp_fs_not_implemented";

/// The capability list of a `Hello`: `["mcp_fs_v1"]` only while the feature is active, else empty
/// (an agent with no `[mcp_fs]` table sends exactly what a release before contract 1.1.0 sent).
pub fn capabilities(cfg: &McpFsConfig) -> Vec<String> {
    capabilities_on(cfg, config::OS)
}

/// [`capabilities`] on the given operating system (pure, for the tests of every platform).
pub fn capabilities_on(cfg: &McpFsConfig, os: &str) -> Vec<String> {
    if cfg.gate_on(os) == Gate::Active {
        vec![CAPABILITY_FS_V1.to_string()]
    } else {
        Vec::new()
    }
}

/// The `CommandResult.error` text of a typed code: `mcp_fs_` plus the lower-case name without the
/// `FS_ERROR_CODE_` prefix (the table is in `proto/vezha/v1/agent_control.proto`).
pub fn error_text(code: FsErrorCode) -> String {
    let name = code.as_str_name();
    let short = name.strip_prefix("FS_ERROR_CODE_").unwrap_or(name);
    format!("mcp_fs_{}", short.to_ascii_lowercase())
}

/// True for the command types this module answers.
pub fn is_mcp_command(command_type: CommandType) -> bool {
    matches!(
        command_type,
        CommandType::FsList | CommandType::FsStat | CommandType::FsRead | CommandType::McpProbe
    )
}

/// The answer to `cmd`, or `None` when it is not one of the four file commands. Pure and
/// synchronous: the stream loop sends the result. Never inspects `params` while the feature is off.
pub fn handle_command(cfg: &McpFsConfig, cmd: &Command) -> Option<CommandResult> {
    handle_command_on(cfg, cmd, config::OS)
}

/// [`handle_command`] on the given operating system (pure, for the tests of every platform).
pub fn handle_command_on(
    cfg: &McpFsConfig,
    cmd: &Command,
    os: &str,
) -> Option<CommandResult> {
    let command_type = cmd.command_type();
    if !is_mcp_command(command_type) {
        return None;
    }
    let command_id = cmd.command_id.clone();
    match cfg.gate_on(os) {
        Gate::Disabled => return Some(refusal(command_id, ERROR_DISABLED)),
        // like `Disabled`, `params` is never looked at; the probe tells what this host can do
        Gate::UnsupportedPlatform if command_type == CommandType::McpProbe => {
            return Some(probe(cfg, command_id, os));
        }
        Gate::UnsupportedPlatform => {
            let code = FsErrorCode::UnsupportedPlatform;
            return Some(refusal(command_id, &error_text(code)));
        }
        Gate::Active => {}
    }
    // The envelope is checked before anything else: a request that is missing, over the cap or not
    // the message of the command is refused with its own code (slice A2 uses the decoded request).
    if let Err(code) = check_request(command_type, &cmd.params) {
        return Some(refusal(command_id, &error_text(code)));
    }
    Some(match command_type {
        CommandType::McpProbe => probe(cfg, command_id, os),
        _ => not_implemented(command_id),
    })
}

/// The base64 text of a request may be at most this long. The largest request the proto allows (a path
/// of 4096 bytes, a cursor of 1024, 64 roots of 4096 bytes: 267 462 protobuf bytes) is 356 616
/// characters of base64, so 384 KiB; it still bounds the work of a bad sender.
const MAX_REQUEST_TEXT: usize = 384 * 1024;

/// `params["req"]` of `command_type` is a well-formed request of the matching message. `MCP_PROBE`
/// may come without one (it has nothing to say); the three file commands need it.
fn check_request(
    command_type: CommandType,
    params: &std::collections::HashMap<String, String>,
) -> Result<(), FsErrorCode> {
    let Some(text) = params.get("req") else {
        return match command_type {
            CommandType::McpProbe => Ok(()),
            _ => Err(FsErrorCode::BadRequest),
        };
    };
    if text.len() > MAX_REQUEST_TEXT {
        return Err(FsErrorCode::TooLarge);
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| FsErrorCode::BadRequest)?;
    let decoded = match command_type {
        CommandType::FsList => FsListRequest::decode(bytes.as_slice()).is_ok(),
        CommandType::FsStat => FsStatRequest::decode(bytes.as_slice()).is_ok(),
        CommandType::FsRead => FsReadRequest::decode(bytes.as_slice()).is_ok(),
        _ => McpProbeRequest::decode(bytes.as_slice()).is_ok(),
    };
    if decoded {
        Ok(())
    } else {
        Err(FsErrorCode::BadRequest)
    }
}

fn refusal(command_id: String, error: &str) -> CommandResult {
    CommandResult {
        command_id,
        success: false,
        output: String::new(),
        error: error.to_string(),
        exit_code: 0,
    }
}

/// Slice A2 replaces this with the engine for `FS_LIST`, `FS_STAT` and `FS_READ`.
fn not_implemented(command_id: String) -> CommandResult {
    refusal(command_id, ERROR_NOT_IMPLEMENTED)
}

/// `MCP_PROBE`: what the host allows. Reports counts and limits only, never a path.
fn probe(cfg: &McpFsConfig, command_id: String, os: &str) -> CommandResult {
    let response = McpProbeResponse {
        error: FsErrorCode::Unspecified as i32,
        root_count: u32::try_from(cfg.roots.len()).unwrap_or(u32::MAX),
        max_read_bytes: cfg.max_read_bytes,
        max_list_entries: cfg.max_list_entries,
        platform_supported: config::platform_supported_on(os),
        capabilities: capabilities_on(cfg, os),
    };
    CommandResult {
        command_id,
        success: true,
        output: base64::engine::general_purpose::STANDARD.encode(response.encode_to_vec()),
        error: String::new(),
        exit_code: 0,
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod wire_tests;
