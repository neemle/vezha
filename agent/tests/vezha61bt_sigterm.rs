//! VEZHA-61 slices B and F, tech-lead review: `SIGTERM` must stop `vezha-agent run`.
//!
//! A PRE-EXISTING defect of main (not slice B): `run_agent` installs a SIGTERM / SIGINT handler that
//! replaces the default action of the signal and only asks the integrity scheduler to stop, while
//! nothing ends `grpc::stream::run_agent_loop`. So `systemctl stop` / `restart`, a reboot and
//! `docker stop` wait for the stop timeout and end in SIGKILL, and Ctrl-C does not stop a foreground
//! `run`. The test was `#[ignore]`d while it was red on the tree (it documented the repro); the
//! integration commit of VEZHA-61 round 1 fixed the handler (a `CancellationToken` that `run_agent`
//! selects on, a 5 s watchdog thread) and removed the attribute.
//!
//! Robustness: the signal is sent only once the agent has installed its SIGTERM handler (read from
//! `/proc/<pid>/status`, `SigCgt`, on Linux; elsewhere a fixed 4 s wait), because a SIGTERM that
//! arrives before it kills the process by the default action (no exit code) on a starved host. All
//! waits are bounded (30 s for the handler, 12 s for the exit).
//!
//! The agent is pointed at a closed loopback port with an `https://` endpoint, so no key and no
//! plaintext policy is involved: it sits in its reconnect loop, as a real agent whose server is
//! down does.
#![cfg(unix)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// True once the process has a handler for SIGTERM (bit 14 of `SigCgt` in `/proc/<pid>/status`).
#[cfg(target_os = "linux")]
fn sigterm_handler_installed(pid: u32) -> bool {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    status
        .lines()
        .find_map(|l| l.strip_prefix("SigCgt:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .is_some_and(|mask| mask & (1 << 14) != 0)
}

#[test]
fn sigterm_stops_a_running_agent_within_seconds_with_exit_code_zero() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    std::fs::write(
        &path,
        "server_id = \"srv-1\"\nendpoint = \"https://127.0.0.1:1\"\n\
         allow_insecure_transport = false\n",
    )
    .unwrap();
    let d = dir.path().to_string_lossy().to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_vezha-agent"))
        .args(["run", "--config", &path.to_string_lossy()])
        .env_remove("VEZHA_OTP")
        .env("HOME", &d)
        .env("XDG_DATA_HOME", format!("{d}/data"))
        .env("XDG_CONFIG_HOME", format!("{d}/config"))
        .env("XDG_RUNTIME_DIR", &d)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the agent binary starts");
    // let it reach the reconnect loop (the handler is installed before the loop starts)
    std::thread::sleep(Duration::from_secs(4));
    #[cfg(target_os = "linux")]
    {
        let ready_by = Instant::now() + Duration::from_secs(30);
        while !sigterm_handler_installed(child.id()) {
            if child.try_wait().unwrap().is_some() || Instant::now() > ready_by {
                break; // the assertions below report an agent that is gone
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "the agent exited by itself"
    );
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(sent.success());
    let deadline = Instant::now() + Duration::from_secs(12);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break Some(s);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let status = status.expect("SIGTERM did not stop the agent within 12 s (only SIGKILL did)");
    assert_eq!(
        status.code(),
        Some(0),
        "a stop by SIGTERM exits 0: {status:?}"
    );
}
