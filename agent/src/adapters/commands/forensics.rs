//! The web forensic report (Total plan): START returns a report id and scans in the background,
//! STATUS polls it, FETCH reads the finished JSON in chunks, DELETE drops it. Every command is
//! answered from a task of its own, as `CommandResult.success = true` with the subsystem's JSON
//! document as the output (an unknown report is `{"error": ...}` inside it).

use crate::ports::command::{CommandHandler, LocalBoxFuture, Outcome};
use crate::wire::{Command, CommandType};

use super::{join_error, json_result, param, param_or};

pub struct ForensicsHandler;

impl CommandHandler for ForensicsHandler {
    fn family(&self) -> &'static str {
        "forensics"
    }

    fn handles(&self, command_type: CommandType) -> bool {
        matches!(
            command_type,
            CommandType::WebForensicStart
                | CommandType::WebForensicStatus
                | CommandType::WebForensicFetch
                | CommandType::WebForensicDelete
        )
    }

    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        Box::pin(async move {
            let command_id = command.command_id.clone();
            match command.command_type() {
                CommandType::WebForensicStart => {
                    let days: u32 = param_or(&command, "days", 7);
                    // Returns immediately with a report_id; scan runs in
                    // a background OS thread so the command-budget is not
                    // tied to log volume.
                    Outcome::Deferred(Box::pin(async move {
                        let json = tokio::task::spawn_blocking(move || {
                            crate::metrics::webstats::start_forensic_scan(days)
                        })
                        .await
                        .unwrap_or_else(join_error);
                        Some(json_result(command_id, json))
                    }))
                }
                CommandType::WebForensicStatus => {
                    let report_id = param(&command, "report_id");
                    Outcome::Deferred(Box::pin(async move {
                        let json = crate::metrics::webstats::forensic_status(&report_id);
                        Some(json_result(command_id, json))
                    }))
                }
                CommandType::WebForensicFetch => {
                    let report_id = param(&command, "report_id");
                    let offset: u64 = param_or(&command, "offset", 0);
                    let max_bytes: usize = param_or(&command, "max_bytes", 256 * 1024);
                    Outcome::Deferred(Box::pin(async move {
                        let json = tokio::task::spawn_blocking(move || {
                            crate::metrics::webstats::forensic_fetch(&report_id, offset, max_bytes)
                        })
                        .await
                        .unwrap_or_else(join_error);
                        Some(json_result(command_id, json))
                    }))
                }
                CommandType::WebForensicDelete => {
                    let report_id = param(&command, "report_id");
                    Outcome::Deferred(Box::pin(async move {
                        let json = crate::metrics::webstats::forensic_delete(&report_id);
                        Some(json_result(command_id, json))
                    }))
                }
                _ => Outcome::Unhandled,
            }
        })
    }
}
