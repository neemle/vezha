//! VEZHA-61 slices B and F, tech-lead review: `SIGTERM` must stop `vezha-agent run`.
//!
//! A PRE-EXISTING defect of main (not slice B): `run_agent` installs a SIGTERM / SIGINT handler that
//! replaces the default action of the signal and only asks the integrity scheduler to stop, while
//! nothing ends `grpc::stream::run_agent_loop`. So `systemctl stop` / `restart`, a reboot and
//! `docker stop` wait for the stop timeout and end in SIGKILL, and Ctrl-C does not stop a foreground
//! `run`. The test is `#[ignore]`d because it is RED on this tree (it documents the repro and is the
//! acceptance test of the fix; run it with `cargo test --test vezha61bt_sigterm -- --ignored`).
//! Remove the attribute in the commit that fixes the handler.
//!
//! The agent is pointed at a closed loopback port with an `https://` endpoint, so no key and no
//! plaintext policy is involved: it sits in its reconnect loop, as a real agent whose server is
//! down does.
#![cfg(unix)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
#[ignore = "pre-existing defect: the SIGTERM handler does not end the agent; un-ignore with the fix"]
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
