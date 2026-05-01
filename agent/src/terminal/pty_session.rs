use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use portable_pty::{native_pty_system, CommandBuilder, PtySize, MasterPty, Child};
use tokio::sync::mpsc;

use crate::grpc::proto::{agent_to_server, AgentToServer, TerminalData, TerminalAction};

/// Interval at which an idle terminal session emits an empty
/// `TerminalData` frame on the gRPC stream to the ingress. The frame
/// carries no bytes (xterm.js writes `Uint8Array(0)` → no-op) but
/// forces traffic along the full pipeline:
///
///     agent → ingress (gRPC) → NATS `vezha.tunnel-out.{sess}` →
///     business-api → WebSocket → browser
///
/// We tick every 15 s — two beats comfortably under the browser's
/// 45 s stale watchdog. 30 s used to cut it too close: a single
/// dropped beat (GC pause, NATS hiccup) left the browser thinking
/// the pipeline was dead and forced a reconnect. Two-beat margin
/// means one lost frame is absorbed.
///
/// Also: the first 15 s after a new PTY session starts used to be
/// the highest-risk window — one initial prompt byte, then 30 s of
/// silence. Shortening to 15 s means idle middleboxes see traffic
/// at 15, 30, 45 s regardless of operator input.
const KEEPALIVE_INTERVAL_SECS: u64 = 15;

pub struct PtySession {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    alive: Arc<AtomicBool>,
    /// Paired with `alive` for the keepalive thread's cancellable wait
    /// (TASK-038-A). When `alive` flips false, anyone holding a clone
    /// of this Condvar can wake the keepalive thread immediately
    /// instead of waiting up to `KEEPALIVE_INTERVAL_SECS` for the
    /// next sleep tick. Negligible CPU cost (one notify_all call on
    /// session shutdown), real benefit when many sessions tear down
    /// at once on a gRPC stream reconnect.
    alive_cv: Arc<(Mutex<()>, Condvar)>,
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
        let alive_cv = Arc::new((Mutex::new(()), Condvar::new()));

        // Keepalive — see comment on KEEPALIVE_INTERVAL_SECS. We emit
        // empty `TerminalData` frames via the existing outbound tx
        // instead of writing to the PTY, because the real risk is a
        // stale NATS subscription / idle ingress hop, not TMOUT. An
        // empty Binary frame is a no-op for xterm.js but IS traffic
        // on every hop of the tunnel-out pipeline.
        let ka_tx = tx.clone();
        let ka_sid = session_id.to_string();
        let ka_alive = alive.clone();
        let ka_alive_cv = alive_cv.clone();
        let ka_rt = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let interval = std::time::Duration::from_secs(KEEPALIVE_INTERVAL_SECS);
            while ka_alive.load(Ordering::Relaxed) {
                // Cancellable wait — Drop signals notify_all to wake
                // us immediately instead of waiting up to 15 s for the
                // next sleep tick. wait_timeout returns when either
                // the timeout elapses OR notify_all fires.
                {
                    let (lock, cvar) = &*ka_alive_cv;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = cvar.wait_timeout(guard, interval).unwrap_or_else(|e| e.into_inner());
                }
                if !ka_alive.load(Ordering::Relaxed) { break; }
                let heartbeat = AgentToServer {
                    payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                        session_id: ka_sid.clone(),
                        data: Vec::new(),
                        action: TerminalAction::Data.into(),
                    })),
                };
                if ka_rt.block_on(ka_tx.send(heartbeat)).is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            writer,
            master: Arc::new(Mutex::new(pair.master)),
            child: Arc::new(Mutex::new(child)),
            alive,
            alive_cv,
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
            alive_cv: Arc::new((Mutex::new(()), Condvar::new())),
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
        // child. notify_all wakes the thread immediately so it
        // doesn't spend up to KEEPALIVE_INTERVAL_SECS sleeping
        // before noticing alive=false.
        self.alive.store(false, Ordering::Relaxed);
        self.alive_cv.1.notify_all();
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

impl Drop for PtySession {
    /// Best-effort stop of the keepalive thread AND the child process
    /// when the session is dropped without an explicit `kill()` —
    /// happens whenever the parent `TerminalManager` is dropped (gRPC
    /// stream tore down) or the sessions map otherwise removes the
    /// entry. Without this the shell child process leaked: every
    /// browser-side terminal that was open during a backend network
    /// drop would orphan one shell on the host until it exited
    /// naturally.
    ///
    /// Sequence:
    /// 1. Flip `alive=false` and notify_all the keepalive condvar
    ///    (TASK-038-A) — keepalive thread wakes immediately rather
    ///    than waiting up to 15 s.
    /// 2. Kill the child process (TASK-038-B) — the read thread
    ///    blocks in `reader.read(&mut buf)`; killing the child
    ///    causes the PTY master to see EOF and the read returns 0,
    ///    letting the detached read thread exit cleanly.
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        self.alive_cv.1.notify_all();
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
