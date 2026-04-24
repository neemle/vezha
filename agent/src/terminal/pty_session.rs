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
            // Advertise xterm-256color so xterm.js escape sequences
            // render correctly.
            cmd.env("TERM", "xterm-256color");
        }

        let child = pair.slave.spawn_command(cmd)?;
        drop(pair.slave); // Close slave after spawning

        let mut writer = pair.master.take_writer()?;
        let mut reader = pair.master.try_clone_reader()?;

        // On Linux, many distros ship `/etc/profile.d/tmout.sh` with
        // `readonly TMOUT=60`, which logs the shell out after a
        // minute of idle input and makes the terminal appear to
        // freeze. Pre-setting `TMOUT=0` via env doesn't help because
        // the profile override is readonly — by the time the shell
        // sources it, our value is overwritten and locked. Instead
        // we push a couple of lines into the PTY stdin right after
        // spawn: Ctrl-U clears any stray characters, `unset TMOUT`
        // tries to free it (noop if truly readonly — bash just warns
        // to stderr), `TMOUT=0` then sets it. `clear` wipes the
        // visual echo so the operator sees a fresh prompt.
        if !cfg!(windows) {
            // `{ ... } 2>/dev/null` groups the two commands so the
            // redirect hides bash's "readonly variable" warning when
            // TMOUT actually *is* locked by profile. `clear` wipes
            // the echo of this init line so the operator sees a
            // fresh prompt.
            let init = b"{ unset TMOUT; TMOUT=0; } 2>/dev/null; clear\n";
            let _ = writer.write_all(init);
            let _ = writer.flush();
        }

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
        // `-e` env flags hand TERM through to the exec'd shell inside
        // the container. docker(1) doesn't forward the outer env
        // unless asked; without TERM, xterm-256color escape codes
        // render as garbage on the operator's side.
        cmd.args([
            "exec", "-it",
            "-e", "TERM=xterm-256color",
            container_id, "/bin/sh",
        ]);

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

fn which_exists(name: &str) -> bool {
    std::process::Command::new("which")
        .arg(name)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
