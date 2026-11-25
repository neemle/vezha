use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use portable_pty::{native_pty_system, CommandBuilder, PtySize, MasterPty, Child};
use tokio::sync::mpsc;

use crate::grpc::proto::{agent_to_server, AgentToServer, TerminalData, TerminalAction};
use crate::process::docker_input::{docker_exec_args, validate_container_id};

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
    /// Captured at construction so kill() / Drop don't need to re-read
    /// config. Drives the optional process-group kill (TASK-038-C):
    /// when true, on shutdown we send SIGKILL to the negative PID,
    /// killing every process in the PTY's foreground group instead
    /// of just the shell.
    kill_pgroup: bool,
    /// Cached child PID for the pgroup kill. Captured at construction
    /// because Child::process_id can return None after the child has
    /// reaped; we want to remember it for as long as the session
    /// handle lives.
    child_pid: Option<u32>,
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
        let child_pid = child.process_id();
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
            kill_pgroup: kill_pgroup_from_config(),
            child_pid,
            _read_handle: read_handle,
        })
    }

    pub fn new_docker_exec(
        session_id: &str,
        container_id: &str,
        tx: mpsc::Sender<AgentToServer>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // VEZHA-196 — the id is an argument of `docker exec`: build the argument list first,
        // which refuses anything that is not a container id or name (a leading `-` would be an
        // option of the CLI) and puts the id behind `--`. Nothing else runs for a bad id: not
        // the `docker inspect` below, not the PTY.
        let exec_args = docker_exec_args(container_id)?;

        // TASK-040-G — refuse exec into containers that would let the
        // session trivially escape to the host (--privileged, host
        // PID/network/IPC/UTS namespaces, host-mounted filesystem).
        // Combined with the agent running as root, an exec into such a
        // container is functionally equivalent to a root shell on the
        // host; if the cloud is compromised, this is the cheapest pivot.
        if container_runs_with_dangerous_privs(container_id) {
            return Err(
                "exec into privileged / host-namespace container refused by agent policy".into(),
            );
        }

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
        cmd.args(&exec_args);

        let child = pair.slave.spawn_command(cmd)?;
        let child_pid = child.process_id();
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
            kill_pgroup: kill_pgroup_from_config(),
            child_pid,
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
        if self.kill_pgroup {
            kill_process_group(self.child_pid);
        }
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

/// Read the operator config flag without bubbling errors. Best-effort:
/// any I/O or parse failure is treated as "off" so the legacy
/// behaviour is preserved on first install or during rollout.
fn kill_pgroup_from_config() -> bool {
    crate::config::AgentConfig::load_default()
        .map(|c| c.kill_terminal_process_group)
        .unwrap_or(false)
}

/// Send SIGKILL to the negative PID, killing every process in the
/// PTY's foreground group. portable-pty makes the spawned shell a
/// session leader by virtue of allocating a pty, so its PID is also
/// the process-group ID. No-op on non-Unix targets and when
/// `child_pid` is None (already reaped).
#[cfg(unix)]
fn kill_process_group(child_pid: Option<u32>) {
    let Some(pid) = child_pid else { return };
    let Ok(pid) = i32::try_from(pid) else { return };
    let pgid = nix::unistd::Pid::from_raw(-pid);
    if let Err(e) = nix::sys::signal::kill(pgid, nix::sys::signal::Signal::SIGKILL) {
        // ESRCH is expected: the group is already empty (children
        // exited cleanly). Anything else is worth a debug log.
        if e != nix::errno::Errno::ESRCH {
            tracing::debug!(%pid, error=?e, "process-group kill failed");
        }
    }
}

#[cfg(not(unix))]
fn kill_process_group(_child_pid: Option<u32>) {
    // Windows already handles tree teardown via the existing exit
    // chain; we don't try to emulate the unix process-group concept.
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
        if self.kill_pgroup {
            kill_process_group(self.child_pid);
        }
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

/// Returns true if the container is configured in a way that makes
/// `docker exec` into it equivalent to a root shell on the host.
/// Conservative — anything we can't inspect (docker daemon
/// unreachable, container ID rejected, malformed JSON) is treated as
/// dangerous and refused. Better to fail closed than to let the cloud
/// pivot through a malformed query.
///
/// The check parses `docker inspect` output and looks at:
///   * `HostConfig.Privileged` — full privilege escalation
///   * `HostConfig.PidMode` == "host"
///   * `HostConfig.NetworkMode` == "host"
///   * `HostConfig.IpcMode` == "host"
///   * `HostConfig.UTSMode` == "host"
///   * `HostConfig.Binds` containing `/:` or `/etc:` style host-fs mounts
///   * `HostConfig.CapAdd` containing CAP_SYS_ADMIN / CAP_SYS_PTRACE
fn container_runs_with_dangerous_privs(container_id: &str) -> bool {
    // VEZHA-196: an id that is not a container id (a leading `-` would be an option of
    // `docker inspect`) is never handed to the CLI; it is refused like an unreadable one.
    if validate_container_id(container_id).is_err() {
        tracing::warn!("container id rejected before docker inspect; refusing exec");
        return true;
    }
    // Use the same docker/podman selection as the exec spawn site so
    // mixed-runtime hosts work consistently.
    let docker_cmd = if which_exists("podman") { "podman" } else { "docker" };
    let output = match std::process::Command::new(docker_cmd)
        .args(["inspect", "--format", "{{json .HostConfig}}", container_id])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => {
            tracing::warn!(
                container_id,
                "docker inspect failed; refusing exec (fail-closed)",
            );
            return true;
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let host_config: serde_json::Value = match serde_json::from_str(stdout.trim()) {
        Ok(v) => v,
        Err(_) => {
            tracing::warn!(container_id, "docker inspect output unparseable; refusing exec");
            return true;
        }
    };
    host_config_is_dangerous(&host_config)
}

/// The predicate half of [`container_runs_with_dangerous_privs`]: takes the `HostConfig` object
/// of `docker inspect` and answers "is `docker exec` into this container a host shell". Moved out
/// of the function above unchanged (VEZHA-23 fix batch, F8) so that it can be fed fixture JSON
/// without a Docker daemon.
fn host_config_is_dangerous(host_config: &serde_json::Value) -> bool {
    if host_config.get("Privileged").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    for k in ["PidMode", "NetworkMode", "IpcMode", "UTSMode"] {
        if host_config.get(k).and_then(|v| v.as_str()) == Some("host") {
            return true;
        }
    }
    if let Some(arr) = host_config.get("Binds").and_then(|v| v.as_array()) {
        for bind in arr {
            let s = bind.as_str().unwrap_or("");
            // Hard host-root or any system-critical mount.
            if s.starts_with("/:") || s.starts_with("/etc:") || s.starts_with("/root:")
                || s.starts_with("/var/run/docker.sock:")
                || s.starts_with("/proc:")
            {
                return true;
            }
        }
    }
    if let Some(arr) = host_config.get("CapAdd").and_then(|v| v.as_array()) {
        for cap in arr {
            let s = cap.as_str().unwrap_or("").to_ascii_uppercase();
            if s == "CAP_SYS_ADMIN" || s == "SYS_ADMIN" || s == "CAP_SYS_PTRACE"
                || s == "SYS_PTRACE" || s == "ALL"
            {
                return true;
            }
        }
    }
    false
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::docker_input::CASES;

    /// The bad ids of the shared table never get as far as a child process: no `docker
    /// inspect`, no PTY, no `docker exec` (all of those need a host with Docker; the refusal
    /// happens before any of them, so these tests run anywhere and start nothing).
    #[test]
    fn a_docker_exec_session_for_a_bad_container_id_is_refused_before_anything_is_started() {
        for (what, id, valid) in CASES.iter().filter(|c| !c.2) {
            let (tx, _rx) = mpsc::channel(1);
            let refused = match PtySession::new_docker_exec("session", id, tx) {
                Ok(_) => panic!("{what}: {id:?} opened a session ({valid})"),
                Err(e) => e.to_string(),
            };
            assert!(
                refused.starts_with("refused: invalid container id"),
                "{what}: {refused}"
            );
        }
    }

    /// The privilege check fails closed on an id that is not a container id, without running
    /// `docker inspect` (a leading `-` would be an option of that command).
    #[test]
    fn the_privilege_check_refuses_a_bad_container_id_without_running_docker() {
        for (what, id, _) in CASES.iter().filter(|c| !c.2) {
            assert!(container_runs_with_dangerous_privs(id), "{what}: {id:?}");
        }
    }

    // ---- the predicate on fixture `HostConfig` JSON (VEZHA-23 fix batch, F8; no Docker needed) ----
    //
    // The tests named `pinned_defect_*` pin what the guard does TODAY with configurations that are
    // as dangerous as the ones it refuses: it matches `Binds` by string prefix (`/etc:`) and looks
    // at nothing but the fields listed in its doc comment. They PASS today and fail the day the
    // guard is fixed (a production change that is an owner decision, see TESTING.md `## VEZHA-23
    // owner decisions`): then flip each `assert!(!...)` to `assert!(...)` and drop the prefix.

    fn dangerous(host_config: serde_json::Value) -> bool {
        host_config_is_dangerous(&host_config)
    }

    /// What the guard says it refuses, it refuses (the cases of its doc comment, and the bind
    /// prefixes it names). Planted failure: remove `/proc:` from the prefix list, or drop `ALL`.
    #[test]
    fn the_guard_refuses_what_it_names() {
        use serde_json::json;
        assert!(dangerous(json!({ "Privileged": true })));
        for k in ["PidMode", "NetworkMode", "IpcMode", "UTSMode"] {
            assert!(dangerous(json!({ k: "host" })), "{k}");
        }
        for bind in [
            "/:/host",
            "/:/host:ro",
            "/etc:/x",
            "/etc:/x:ro",
            "/root:/x",
            "/proc:/x",
            "/var/run/docker.sock:/var/run/docker.sock",
        ] {
            assert!(dangerous(json!({ "Binds": [bind] })), "{bind}");
        }
        for cap in [
            "SYS_ADMIN",
            "CAP_SYS_ADMIN",
            "sys_admin",
            "SYS_PTRACE",
            "CAP_SYS_PTRACE",
            "ALL",
        ] {
            assert!(dangerous(json!({ "CapAdd": [cap] })), "{cap}");
        }
        // one dangerous entry among harmless ones
        assert!(dangerous(
            json!({ "Binds": ["/data:/data", "/etc:/x"], "CapAdd": ["NET_BIND_SERVICE"] })
        ));
    }

    /// An ordinary container is allowed (and docker's `null` for "no binds" does not trip it).
    #[test]
    fn the_guard_allows_an_ordinary_container() {
        use serde_json::json;
        assert!(!dangerous(json!({})));
        assert!(!dangerous(json!({
            "Privileged": false,
            "NetworkMode": "bridge",
            "PidMode": "",
            "IpcMode": "private",
            "UTSMode": "",
            "Binds": null,
            "CapAdd": null,
        })));
        assert!(!dangerous(json!({
            "Binds": ["/srv/app/data:/data", "vezha-vol:/var/lib/app:ro"],
            "CapAdd": ["NET_BIND_SERVICE", "CHOWN"],
        })));
    }

    /// DEFECT (LOW, behind the PTY running as root): the prefix is `/etc:`, so a bind of anything
    /// UNDER a critical directory, or of the same directory spelled with a trailing slash, is not
    /// refused. `/etc/ssh`, `/etc/shadow`, `/root/.ssh`, `/var/lib/docker` and `/run/docker.sock`
    /// (the same socket as `/var/run/docker.sock`) all give a host shell or host secrets.
    #[test]
    fn pinned_defect_a_bind_of_a_path_under_a_critical_directory_is_not_refused() {
        use serde_json::json;
        for bind in [
            "/etc/ssh:/x",
            "/etc/shadow:/x",
            "/etc/:/x",
            "/root/.ssh:/x",
            "/root/:/x",
            "/var/lib/docker:/x",
            "/run/docker.sock:/var/run/docker.sock",
            "/var/run/:/x",
            "//:/x",
            "/boot:/x",
            "/sys:/x",
            "/dev:/x",
        ] {
            assert!(
                !dangerous(json!({ "Binds": [bind] })),
                "DEFECT: {bind} is not refused today (flip when the guard is fixed)"
            );
        }
    }

    /// DEFECT: the structured `Mounts` of the HostConfig (what `--mount type=bind,source=/` creates)
    /// are not looked at, only the legacy `Binds` strings.
    #[test]
    fn pinned_defect_structured_bind_mounts_are_not_inspected() {
        use serde_json::json;
        assert!(
            !dangerous(json!({
                "Mounts": [{ "Type": "bind", "Source": "/", "Target": "/host", "ReadOnly": false }]
            })),
            "DEFECT: a --mount of / is not refused today (flip when the guard is fixed)"
        );
        assert!(
            !dangerous(json!({
                "Mounts": [{ "Type": "bind", "Source": "/var/run/docker.sock", "Target": "/s" }]
            })),
            "DEFECT: a --mount of the Docker socket is not refused today"
        );
    }

    /// DEFECT: `SecurityOpt` is not looked at: a container started without its seccomp profile,
    /// AppArmor or SELinux confinement passes.
    #[test]
    fn pinned_defect_disabled_security_options_are_not_inspected() {
        use serde_json::json;
        for opt in [
            "seccomp=unconfined",
            "apparmor=unconfined",
            "label=disable",
            "no-new-privileges=false",
        ] {
            assert!(
                !dangerous(json!({ "SecurityOpt": [opt] })),
                "DEFECT: SecurityOpt {opt} is not refused today (flip when the guard is fixed)"
            );
        }
    }

    /// DEFECT: only `SYS_ADMIN`, `SYS_PTRACE` and `ALL` are refused as added capabilities (and
    /// device access, user-namespace and cgroup modes are not looked at): `SYS_MODULE` (load a
    /// kernel module), `SYS_RAWIO`, `DAC_READ_SEARCH` (read any file), `NET_ADMIN`, `BPF` and
    /// `SYS_BOOT` pass, and so do `--device /dev/sda` and `--userns host`.
    #[test]
    fn pinned_defect_other_dangerous_capabilities_and_devices_are_not_refused() {
        use serde_json::json;
        for cap in [
            "SYS_MODULE",
            "CAP_SYS_MODULE",
            "SYS_RAWIO",
            "DAC_READ_SEARCH",
            "DAC_OVERRIDE",
            "NET_ADMIN",
            "BPF",
            "SYS_BOOT",
            "SYS_CHROOT",
            "MKNOD",
        ] {
            assert!(
                !dangerous(json!({ "CapAdd": [cap] })),
                "DEFECT: CapAdd {cap} is not refused today (flip when the guard is fixed)"
            );
        }
        assert!(
            !dangerous(json!({
                "Devices": [{ "PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda", "CgroupPermissions": "rwm" }]
            })),
            "DEFECT: a raw disk device is not refused today"
        );
        assert!(
            !dangerous(json!({ "UsernsMode": "host" })),
            "DEFECT: --userns host is not refused today"
        );
        assert!(
            !dangerous(json!({ "PidMode": "container:abcdef" })),
            "DEFECT: joining another container's PID namespace is not refused today"
        );
    }
}
