use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use portable_pty::{native_pty_system, CommandBuilder, PtySize, MasterPty, Child};
use tokio::sync::mpsc;

use crate::grpc::proto::{agent_to_server, AgentToServer, TerminalData, TerminalAction};

pub struct PtySession {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    _read_handle: std::thread::JoinHandle<()>,
}

impl PtySession {
    pub fn new(session_id: &str, tx: mpsc::Sender<AgentToServer>) -> Result<Self, Box<dyn std::error::Error>> {
        let pty_system = native_pty_system();

        let pair = pty_system.openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })?;

        // Determine shell
        let shell = if cfg!(windows) {
            std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string())
        } else {
            std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
        };

        let mut cmd = CommandBuilder::new(&shell);
        if !cfg!(windows) {
            cmd.arg("-l"); // login shell
            apply_unix_terminal_env(&mut cmd);
        }

        let child = pair.slave.spawn_command(cmd)?;
        drop(pair.slave); // Close slave after spawning

        let writer = pair.master.take_writer()?;
        let mut reader = pair.master.try_clone_reader()?;

        let sid = session_id.to_string();
        let tx_read = tx.clone();
        // Capture Tokio handle BEFORE spawning the thread — Handle::current()
        // panics if called from a plain std::thread (no Tokio context).
        let rt = tokio::runtime::Handle::current();
        let read_handle = std::thread::spawn(move || {
            let tx = tx_read;
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        // PTY closed
                        let _ = rt.block_on(tx.send(AgentToServer {
                            payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                                session_id: sid.clone(),
                                data: Vec::new(),
                                action: TerminalAction::Exited.into(),
                            })),
                        }));
                        break;
                    }
                    Ok(n) => {
                        let data = buf[..n].to_vec();
                        let _ = rt.block_on(tx.send(AgentToServer {
                            payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                                session_id: sid.clone(),
                                data,
                                action: TerminalAction::Data.into(),
                            })),
                        }));
                    }
                    Err(e) => {
                        tracing::debug!("PTY read error for {}: {}", sid, e);
                        let _ = rt.block_on(tx.send(AgentToServer {
                            payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                                session_id: sid.clone(),
                                data: Vec::new(),
                                action: TerminalAction::Exited.into(),
                            })),
                        }));
                        break;
                    }
                }
            }
        });

        // Notify session started
        let start_sid = session_id.to_string();
        let tx_start = tx.clone();
        tokio::spawn(async move {
            let _ = tx_start.send(AgentToServer {
                payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                    session_id: start_sid,
                    data: Vec::new(),
                    action: TerminalAction::Started.into(),
                })),
            }).await;
        });

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            master: Arc::new(Mutex::new(pair.master)),
            child: Arc::new(Mutex::new(child)),
            _read_handle: read_handle,
        })
    }

    pub fn new_docker_exec(
        session_id: &str,
        container_id: &str,
        tx: mpsc::Sender<AgentToServer>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let pty_system = native_pty_system();

        let pair = pty_system.openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })?;

        // Determine docker/podman executable
        let docker_cmd = if which_exists("podman") { "podman" } else { "docker" };

        let mut cmd = CommandBuilder::new(docker_cmd);
        // `-e` env flags hand TERM/LC_ALL through to the exec'd shell
        // inside the container. docker(1) doesn't forward the outer
        // env unless asked; without TERM, xterm-256color escape codes
        // render as garbage.
        cmd.args([
            "exec", "-it",
            "-e", "TERM=xterm-256color",
            "-e", "LC_ALL=en_US.UTF-8",
            "-e", "TMOUT=0",
            container_id, "/bin/sh",
        ]);
        if !cfg!(windows) {
            apply_unix_terminal_env(&mut cmd);
        }

        let child = pair.slave.spawn_command(cmd)?;
        drop(pair.slave);

        let writer = pair.master.take_writer()?;
        let mut reader = pair.master.try_clone_reader()?;

        let sid = session_id.to_string();
        let tx_read = tx.clone();
        let rt = tokio::runtime::Handle::current();
        let read_handle = std::thread::spawn(move || {
            let tx = tx_read;
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        let _ = rt.block_on(tx.send(AgentToServer {
                            payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                                session_id: sid.clone(),
                                data: Vec::new(),
                                action: TerminalAction::Exited.into(),
                            })),
                        }));
                        break;
                    }
                    Ok(n) => {
                        let data = buf[..n].to_vec();
                        let _ = rt.block_on(tx.send(AgentToServer {
                            payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                                session_id: sid.clone(),
                                data,
                                action: TerminalAction::Data.into(),
                            })),
                        }));
                    }
                    Err(e) => {
                        tracing::debug!("Docker exec PTY read error for {}: {}", sid, e);
                        let _ = rt.block_on(tx.send(AgentToServer {
                            payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                                session_id: sid.clone(),
                                data: Vec::new(),
                                action: TerminalAction::Exited.into(),
                            })),
                        }));
                        break;
                    }
                }
            }
        });

        let start_sid = session_id.to_string();
        let tx_start = tx.clone();
        tokio::spawn(async move {
            let _ = tx_start.send(AgentToServer {
                payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                    session_id: start_sid,
                    data: Vec::new(),
                    action: TerminalAction::Started.into(),
                })),
            }).await;
        });

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            master: Arc::new(Mutex::new(pair.master)),
            child: Arc::new(Mutex::new(child)),
            _read_handle: read_handle,
        })
    }

    pub fn write(&self, data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        let mut writer = self.writer.lock().map_err(|e| format!("Lock error: {}", e))?;
        writer.write_all(data)?;
        writer.flush()?;
        Ok(())
    }

    pub fn resize(&self, rows: u16, cols: u16) -> Result<(), Box<dyn std::error::Error>> {
        let master = self.master.lock().map_err(|e| format!("Lock error: {}", e))?;
        master.resize(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })?;
        Ok(())
    }

    pub fn kill(self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

/// Apply the env overrides we always want for a browser-terminal
/// session on a Unix host:
///
///  * `TERM=xterm-256color` — the xterm.js front-end speaks the
///    256-colour escape set; without this, prompts and `ls --color`
///    render as literal escape sequences or fall back to 16 colours.
///  * `LC_ALL=en_US.UTF-8` — box-drawing characters and non-ASCII
///    output (commit messages, log lines) render correctly regardless
///    of what the login shell inherited.
///  * `TMOUT=0` — neutralises the bash idle-session timeout that
///    some distros bake into `/etc/profile.d/tmout.sh`. Readonly
///    declarations in profile will still win, but most installs are
///    not readonly and this stops the shell from auto-exiting after
///    ~60 s of inactivity.
///
/// These are inherited by the child; the login shell can still
/// override them via `.bashrc` / `/etc/profile` — that's intentional.
fn apply_unix_terminal_env(cmd: &mut CommandBuilder) {
    cmd.env("TERM", "xterm-256color");
    cmd.env("LC_ALL", "en_US.UTF-8");
    cmd.env("TMOUT", "0");
}

fn which_exists(name: &str) -> bool {
    std::process::Command::new("which")
        .arg(name)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
