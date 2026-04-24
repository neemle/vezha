use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use portable_pty::{native_pty_system, CommandBuilder, PtySize, MasterPty, Child};
use tokio::sync::mpsc;

use crate::grpc::proto::{agent_to_server, AgentToServer, TerminalData, TerminalAction};

/// Interval at which the host-PTY session pushes a no-op byte into
/// stdin to keep the session alive. Bash's `readline` loop silently
/// absorbs NUL (0x00), but the underlying `read()` syscall returns —
/// which cancels the pending SIGALRM that powers `TMOUT`. The net
/// effect: distros that ship `readonly TMOUT=60` in
/// `/etc/profile.d/tmout.sh` stop auto-logging-out the operator.
///
/// 30 s keeps us comfortably under a 60 s TMOUT without flooding the
/// tty. Subprocesses that happen to be reading stdin (cat / vim /
/// less / mysql etc.) tolerate stray NULs — no printable output,
/// no state change.
const KEEPALIVE_INTERVAL_SECS: u64 = 30;

pub struct PtySession {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    alive: Arc<AtomicBool>,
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

        let writer = Arc::new(Mutex::new(writer));
        let alive = Arc::new(AtomicBool::new(true));

        // Keepalive thread — see comment on KEEPALIVE_INTERVAL_SECS.
        // Spawned last so that if anything above fails we don't leave
        // a thread writing to a dead PTY. Uses std::thread (not tokio)
        // to stay consistent with the read loop and to avoid creating
        // a tokio runtime dependency at keepalive tick time.
        let ka_writer = writer.clone();
        let ka_alive = alive.clone();
        std::thread::spawn(move || {
            let interval = std::time::Duration::from_secs(KEEPALIVE_INTERVAL_SECS);
            while ka_alive.load(Ordering::Relaxed) {
                std::thread::sleep(interval);
                if !ka_alive.load(Ordering::Relaxed) { break; }
                let Ok(mut w) = ka_writer.lock() else { break };
                if w.write_all(&[0x00]).is_err() { break; }
                let _ = w.flush();
            }
        });

        Ok(Self {
            writer,
            master: Arc::new(Mutex::new(pair.master)),
            child: Arc::new(Mutex::new(child)),
            alive,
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
        cmd.args(["exec", "-it", container_id, "/bin/sh"]);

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
            // Docker exec sessions don't need TMOUT keepalive: /bin/sh
            // inside a container rarely has the /etc/profile.d/tmout
            // file, and if they do the user can fix it inside the
            // container. Keep `alive` around for struct uniformity but
            // no keepalive thread is spawned.
            alive: Arc::new(AtomicBool::new(true)),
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
        // Signal the keepalive thread to stop before we kill the
        // child. The thread wakes on its next poll and exits.
        self.alive.store(false, Ordering::Relaxed);
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

impl Drop for PtySession {
    /// Best-effort stop of the keepalive thread when the session is
    /// dropped without an explicit `kill()` (e.g. on agent shutdown).
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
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
