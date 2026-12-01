//! Docker commands: start / stop / restart / logs of a container and the image prune. Each one
//! answers from a task of its own (a hung Docker socket must not stop the message loop).

use crate::ports::command::{CommandHandler, LocalBoxFuture, Outcome};
use crate::wire::{Command, CommandType};

use super::{failed, param, param_or, succeeded};

pub struct DockerHandler;

/// The Docker Engine action a start / stop / restart command asks for (a function of its own so
/// that a test can pin the three words: the engine cannot be asked without a daemon, and a Stop
/// that ran as a start answered as before in every S0 test, QA F-2).
pub(super) fn container_action(command_type: CommandType) -> &'static str {
    match command_type {
        CommandType::DockerContainerStart => "start",
        CommandType::DockerContainerStop => "stop",
        _ => "restart",
    }
}

impl CommandHandler for DockerHandler {
    fn family(&self) -> &'static str {
        "docker"
    }

    fn handles(&self, command_type: CommandType) -> bool {
        matches!(
            command_type,
            CommandType::DockerContainerStart
                | CommandType::DockerContainerStop
                | CommandType::DockerContainerRestart
                | CommandType::DockerContainerLogs
                | CommandType::DockerImagePrune
        )
    }

    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        Box::pin(async move {
            let command_id = command.command_id.clone();
            match command.command_type() {
                kind @ (CommandType::DockerContainerStart
                | CommandType::DockerContainerStop
                | CommandType::DockerContainerRestart) => {
                    let action = container_action(kind);
                    let container_id = param(&command, "container_id");
                    Outcome::Deferred(Box::pin(async move {
                        Some(
                            match crate::process::docker::docker_action(&container_id, action).await
                            {
                                Ok(_) => succeeded(
                                    command_id,
                                    format!("Container {} successful", action),
                                ),
                                Err(e) => failed(command_id, e.to_string()),
                            },
                        )
                    }))
                }
                CommandType::DockerContainerLogs => {
                    let container_id = param(&command, "container_id");
                    let tail: u32 = param_or(&command, "tail", 1000);
                    Outcome::Deferred(Box::pin(async move {
                        Some(
                            match crate::process::docker::docker_logs(&container_id, tail).await {
                                Ok(logs) => succeeded(command_id, logs),
                                Err(e) => failed(command_id, e.to_string()),
                            },
                        )
                    }))
                }
                CommandType::DockerImagePrune => Outcome::Deferred(Box::pin(async move {
                    Some(match crate::process::docker::docker_image_prune().await {
                        Ok(output) => succeeded(command_id, output),
                        Err(e) => failed(command_id, e.to_string()),
                    })
                })),
                _ => Outcome::Unhandled,
            }
        })
    }
}
