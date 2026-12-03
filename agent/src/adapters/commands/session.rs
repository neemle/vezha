//! Interactive sessions: the terminal (PTY) and the remote desktop (VNC), and the terminal of a
//! `docker exec`. The managers keep the outbound channel of the stream and send the frames of
//! their sessions themselves, so these commands have no `CommandResult`; they run in line (the
//! loop does not read the next frame before the session is registered, as before).

use crate::ports::command::{CommandHandler, LocalBoxFuture, Outcome, SessionFrame};
use crate::terminal::TerminalManager;
use crate::vnc::{VncManager, VncPlatform};
use crate::wire::{AgentToServer, Command, CommandType, TerminalAction, VncAction};
use tokio::sync::mpsc;

use super::{param, param_or, session_id_of};

pub struct SessionHandler {
    terminal: TerminalManager,
    vnc: VncManager,
}

impl SessionHandler {
    /// The handler over the platform the VNC manager runs on: the real machine
    /// (`VncPlatform::production()`, passed by `build`) or the doubles of `vnc::testing`. Must be
    /// called inside a tokio runtime (the managers spawn their idle reapers).
    pub(crate) fn with_platform(tx: mpsc::Sender<AgentToServer>, platform: VncPlatform) -> Self {
        Self {
            terminal: TerminalManager::new(tx.clone()),
            vnc: VncManager::on_platform(tx, platform),
        }
    }
}

impl CommandHandler for SessionHandler {
    fn family(&self) -> &'static str {
        "session"
    }

    fn handles(&self, command_type: CommandType) -> bool {
        matches!(
            command_type,
            CommandType::TerminalStart
                | CommandType::TerminalStop
                | CommandType::VncStart
                | CommandType::VncStop
                | CommandType::DockerExecStart
                | CommandType::DockerExecStop
        )
    }

    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        Box::pin(async move {
            match command.command_type() {
                CommandType::TerminalStart => {
                    self.terminal.start_session(&session_id_of(&command)).await;
                }
                CommandType::TerminalStop => {
                    self.terminal.stop_session(&session_id_of(&command)).await;
                }
                CommandType::VncStart => {
                    let quality: u8 = param_or(&command, "quality", 50);
                    let fps: u32 = param_or(&command, "fps", 10);
                    self.vnc
                        .start_session(&session_id_of(&command), quality, fps)
                        .await;
                }
                CommandType::VncStop => {
                    self.vnc.stop_session(&session_id_of(&command)).await;
                }
                CommandType::DockerExecStart => {
                    let container_id = param(&command, "container_id");
                    self.terminal
                        .start_docker_exec_session(&session_id_of(&command), &container_id)
                        .await;
                }
                CommandType::DockerExecStop => {
                    self.terminal.stop_session(&session_id_of(&command)).await;
                }
                _ => return Outcome::Unhandled,
            }
            Outcome::Done
        })
    }

    fn session_frame<'a>(&'a self, frame: &'a SessionFrame) -> LocalBoxFuture<'a, ()> {
        Box::pin(async move {
            match frame {
                SessionFrame::Terminal(term_data) => {
                    match TerminalAction::try_from(term_data.action) {
                        Ok(TerminalAction::Data) => {
                            self.terminal
                                .write_input(&term_data.session_id, &term_data.data)
                                .await;
                        }
                        Ok(TerminalAction::Resize) => {
                            // Parse resize JSON from data
                            if let Ok(resize) =
                                serde_json::from_slice::<serde_json::Value>(&term_data.data)
                            {
                                let rows = resize.get("rows").and_then(|v| v.as_u64()).unwrap_or(24)
                                    as u16;
                                let cols = resize.get("cols").and_then(|v| v.as_u64()).unwrap_or(80)
                                    as u16;
                                self.terminal
                                    .resize(&term_data.session_id, rows, cols)
                                    .await;
                            }
                        }
                        _ => {}
                    }
                }
                SessionFrame::Vnc(vnc_data) => {
                    if VncAction::try_from(vnc_data.action) == Ok(VncAction::Input) {
                        self.vnc
                            .handle_input(&vnc_data.session_id, &vnc_data.data)
                            .await;
                    }
                }
            }
        })
    }

    fn stop_all(&self) -> LocalBoxFuture<'_, ()> {
        Box::pin(async move {
            self.terminal.stop_all().await;
            self.vnc.stop_all().await;
        })
    }
}
