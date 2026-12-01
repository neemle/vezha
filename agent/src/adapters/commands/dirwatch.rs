//! Directory integrity (Total plan, multi-watch): the watch and snapshot commands and the diff
//! reports. The cheap ones answer in line, the three that walk a tree (`DirWatchSet`,
//! `DirDiffStart`, `DirDiffFetch`) from a task of their own on the blocking pool. Every answer is
//! `success = true` with the subsystem's JSON document as the output.

use crate::ports::command::{CommandHandler, LocalBoxFuture, Outcome};
use crate::wire::{Command, CommandType};

use super::{join_error, json_result, param, param_or};

pub struct DirWatchHandler;

impl CommandHandler for DirWatchHandler {
    fn family(&self) -> &'static str {
        "dirwatch"
    }

    fn handles(&self, command_type: CommandType) -> bool {
        matches!(
            command_type,
            CommandType::DirWatchList
                | CommandType::DirWatchGet
                | CommandType::DirWatchSet
                | CommandType::DirWatchDelete
                | CommandType::DirWatchResetBaseline
                | CommandType::DirSnapshotList
                | CommandType::DirSnapshotRunNow
                | CommandType::DirDiffStart
                | CommandType::DirDiffStatus
                | CommandType::DirDiffFetch
                | CommandType::DirDiffDelete
        )
    }

    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        Box::pin(async move {
            let command_id = command.command_id.clone();
            match command.command_type() {
                CommandType::DirWatchList => {
                    Outcome::Reply(json_result(command_id, crate::integrity::cmd_watch_list()))
                }
                CommandType::DirWatchGet => {
                    let watch_id = param(&command, "watch_id");
                    Outcome::Reply(json_result(
                        command_id,
                        crate::integrity::cmd_watch_get(&watch_id),
                    ))
                }
                CommandType::DirWatchSet => {
                    let watch_id = param(&command, "watch_id");
                    let path = param(&command, "path");
                    let name = param(&command, "name");
                    let includes = param(&command, "includes");
                    let excludes = param(&command, "excludes");
                    Outcome::Deferred(Box::pin(async move {
                        let json = tokio::task::spawn_blocking(move || {
                            crate::integrity::cmd_watch_set(
                                &watch_id, &path, &name, &includes, &excludes,
                            )
                        })
                        .await
                        .unwrap_or_else(join_error);
                        Some(json_result(command_id, json))
                    }))
                }
                CommandType::DirWatchDelete => {
                    let watch_id = param(&command, "watch_id");
                    Outcome::Reply(json_result(
                        command_id,
                        crate::integrity::cmd_watch_delete(&watch_id),
                    ))
                }
                CommandType::DirWatchResetBaseline => {
                    let watch_id = param(&command, "watch_id");
                    Outcome::Reply(json_result(
                        command_id,
                        crate::integrity::cmd_watch_reset_baseline(&watch_id),
                    ))
                }
                CommandType::DirSnapshotList => {
                    let watch_id = param(&command, "watch_id");
                    Outcome::Reply(json_result(
                        command_id,
                        crate::integrity::cmd_snapshot_list(&watch_id),
                    ))
                }
                CommandType::DirSnapshotRunNow => {
                    let watch_id = param(&command, "watch_id");
                    Outcome::Reply(json_result(
                        command_id,
                        crate::integrity::cmd_snapshot_run_now(&watch_id),
                    ))
                }
                CommandType::DirDiffStart => {
                    let watch_id = param(&command, "watch_id");
                    let from_ts = param(&command, "from_ts");
                    let to_ts = param(&command, "to_ts");
                    Outcome::Deferred(Box::pin(async move {
                        let json = tokio::task::spawn_blocking(move || {
                            crate::integrity::cmd_diff_start(&watch_id, &from_ts, &to_ts)
                        })
                        .await
                        .unwrap_or_else(join_error);
                        Some(json_result(command_id, json))
                    }))
                }
                CommandType::DirDiffStatus => {
                    let report_id = param(&command, "report_id");
                    Outcome::Reply(json_result(
                        command_id,
                        crate::integrity::cmd_diff_status(&report_id),
                    ))
                }
                CommandType::DirDiffFetch => {
                    let report_id = param(&command, "report_id");
                    let offset: u64 = param_or(&command, "offset", 0);
                    let max_bytes: usize = param_or(&command, "max_bytes", 256 * 1024);
                    Outcome::Deferred(Box::pin(async move {
                        let json = tokio::task::spawn_blocking(move || {
                            crate::integrity::cmd_diff_fetch(&report_id, offset, max_bytes)
                        })
                        .await
                        .unwrap_or_else(join_error);
                        Some(json_result(command_id, json))
                    }))
                }
                CommandType::DirDiffDelete => {
                    let report_id = param(&command, "report_id");
                    Outcome::Reply(json_result(
                        command_id,
                        crate::integrity::cmd_diff_delete(&report_id),
                    ))
                }
                _ => Outcome::Unhandled,
            }
        })
    }
}
