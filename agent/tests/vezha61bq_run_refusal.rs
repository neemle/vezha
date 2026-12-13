//! VEZHA-61 slice B, independent QA (run8-v61b-qa): the REAL `vezha-agent` binary refuses a plaintext
//! `http://` configuration at `run`. The unit tests call `run_agent` / the gate as functions; this
//! one starts the executable, so it also pins what an operator and a service manager see: a
//! non-zero exit code, a message on the console that names the key, no secret from the URL in the
//! output, and no connection attempt (a listener nobody serves stays untouched).
//!
//! The refusal happens before the data directory, the log file or any background loop is touched,
//! so nothing here writes outside the temp directory.
#![allow(clippy::disallowed_methods)] // raw test threads (E-VIEW-7: the thread guard of clippy.toml is for the agent)
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Outcome {
    code: Option<i32>,
    output: String,
    timed_out: bool,
}

fn run_bin(args: &[&str], env: &[(&str, &str)]) -> Outcome {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vezha-agent"));
    cmd.args(args)
        .env_remove("VEZHA_OTP")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("the agent binary starts");
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = format!(
        "{}{}",
        out_thread.join().unwrap(),
        err_thread.join().unwrap()
    );
    Outcome {
        code: status.and_then(|s| s.code()),
        output,
        timed_out,
    }
}

fn quiet_listener() -> (std::net::TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn nobody_connected(listener: &std::net::TcpListener) -> bool {
    matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

fn write_config(dir: &std::path::Path, body: &str) -> String {
    let path = dir.join("agent.toml");
    std::fs::write(&path, body).unwrap();
    path.to_string_lossy().to_string()
}

#[test]
fn run_exits_non_zero_with_a_clear_message_on_plain_http_and_connects_nowhere() {
    let (listener, port) = quiet_listener();
    let dir = tempfile::tempdir().unwrap();
    let configs = [
        // (an agent installed before the key existed is NOT refused any more: the legacy grace,
        // see `a_legacy_http_config_without_the_key_keeps_running_with_a_loud_warn`)
        // the opt-in explicitly off
        format!(
            "server_id = \"srv-1\"\nendpoint = \"http://127.0.0.1:{port}\"\nallow_insecure_transport = false\n"
        ),
        // plaintext only on the ingress, scheme in another case
        format!(
            "server_id = \"srv-1\"\nendpoint = \"https://e.example\"\ningress_endpoint = \"HTTP://127.0.0.1:{port}\"\nallow_insecure_transport = false\n"
        ),
    ];
    for body in configs {
        let path = write_config(dir.path(), &body);
        let out = run_bin(&["run", "--config", &path], &[]);
        assert!(
            !out.timed_out,
            "the agent did not refuse, it kept running: {body}"
        );
        assert!(
            matches!(out.code, Some(c) if c != 0),
            "exit code {:?} for {body}\n{}",
            out.code,
            out.output
        );
        assert!(out.output.contains("refusing to start"), "{}", out.output);
        assert!(
            out.output.contains("allow_insecure_transport"),
            "{}",
            out.output
        );
        assert!(out.output.contains("Nothing was sent"), "{}", out.output);
        assert!(
            out.output.contains("BEFORE the first [section] header"),
            "{}",
            out.output
        );
    }
    assert!(nobody_connected(&listener), "the refused agent connected");
}

/// A malformed endpoint is refused at `run` with the flag set as well, and the output never
/// carries the user information of the URL.
#[test]
fn run_refuses_a_malformed_endpoint_even_with_the_flag_and_does_not_echo_the_url() {
    let dir = tempfile::tempdir().unwrap();
    for endpoint in [
        // (user information is the enrolment parser's business now: at `run` the scheme decides)
        "ws://tok3n-secret@very-distinct-host-4711.example",
        "ws://very-distinct-host-4711.example",
        "very-distinct-host-4711.example:50051",
    ] {
        let body = format!(
            "server_id = \"srv-1\"\nendpoint = \"{endpoint}\"\nallow_insecure_transport = true\n"
        );
        let path = write_config(dir.path(), &body);
        let out = run_bin(&["run", "--config", &path], &[]);
        assert!(!out.timed_out, "{endpoint}: kept running");
        assert!(
            matches!(out.code, Some(c) if c != 0),
            "{endpoint}: {:?}",
            out.code
        );
        for leak in ["tok3n-secret", "very-distinct-host-4711"] {
            assert!(!out.output.contains(leak), "{endpoint}: {}", out.output);
        }
    }
}

/// There is no CLI route around the persisted opt-in at `run`: no flag, no endpoint override.
#[test]
fn run_has_no_flag_that_overrides_the_endpoint_or_the_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(
        dir.path(),
        "server_id = \"s\"\nendpoint = \"https://e.example\"\n",
    );
    for extra in [
        ["--allow-insecure-transport", ""],
        ["--insecure-http", ""],
        ["--endpoint", "http://127.0.0.1:1"],
        ["--ingress-endpoint", "http://127.0.0.1:1"],
    ] {
        let mut args = vec!["run", "--config", path.as_str(), extra[0]];
        if !extra[1].is_empty() {
            args.push(extra[1]);
        }
        let out = run_bin(&args, &[]);
        assert!(!out.timed_out, "{extra:?}: ran");
        assert_eq!(out.code, Some(2), "{extra:?}: {}", out.output);
        assert!(out.output.contains("unexpected argument"), "{}", out.output);
    }
}

/// `join` over plain http to a host that is not loopback stops before any connection unless the
/// flag is given, and the message names the flag and its old name. (A TEST-NET address: if the
/// refusal were missing the process would try to connect and hit the 30 s bound.)
#[test]
fn join_refuses_a_non_loopback_http_endpoint_without_the_flag_and_names_the_flag() {
    let out = run_bin(
        &[
            "join",
            "--cluster-id",
            "c1",
            "--endpoint",
            "http://203.0.113.9:50051",
            "--ingress-endpoint",
            "http://203.0.113.9:50051",
        ],
        &[("VEZHA_OTP", "123456")],
    );
    assert!(!out.timed_out, "join did not refuse, it tried to connect");
    assert!(matches!(out.code, Some(c) if c != 0), "{:?}", out.code);
    assert!(
        out.output.contains("--allow-insecure-transport"),
        "{}",
        out.output
    );
    assert!(out.output.contains("--insecure-http"), "{}", out.output);
    assert!(!out.output.contains("123456"), "the OTP is in the output");
}

// -- QA-fix batch (VEZHA-61 slices B and F), findings 1 and 3 ------------------------------------

/// Starts the real agent and returns once `needle` is in its output, the process exits, or `max`
/// passes; the process is killed at the end. Output of both streams, and the exit status if the
/// process ended by itself.
#[cfg(unix)]
fn run_bin_until(
    args: &[&str],
    env: &[(&str, &str)],
    needle: &str,
    max: Duration,
    mut extra: impl FnMut(),
) -> (String, Option<std::process::ExitStatus>) {
    use std::sync::{Arc, Mutex};
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vezha-agent"));
    cmd.args(args)
        .env_remove("VEZHA_OTP")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("the agent binary starts");
    let buf = Arc::new(Mutex::new(String::new()));
    let mut readers = Vec::new();
    for mut stream in [
        Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
        Box::new(child.stderr.take().unwrap()) as Box<dyn Read + Send>,
    ] {
        let buf = Arc::clone(&buf);
        readers.push(std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stream.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }));
    }
    let deadline = Instant::now() + max;
    let mut status = None;
    loop {
        extra();
        if buf.lock().unwrap().contains(needle) {
            // let the agent run a moment longer: a refusal or a crash right after the line shows
            std::thread::sleep(Duration::from_millis(1500));
            status = child.try_wait().unwrap();
            break;
        }
        if let Some(s) = child.try_wait().unwrap() {
            status = Some(s);
            break;
        }
        if Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    for r in readers {
        let _ = r.join();
    }
    let out = buf.lock().unwrap().clone();
    (out, status)
}

/// Environment that keeps a started agent inside the temp directory (non-root Unix paths).
#[cfg(unix)]
fn home_env(dir: &std::path::Path) -> Vec<(&'static str, String)> {
    let d = dir.to_string_lossy().to_string();
    vec![
        ("HOME", d.clone()),
        ("XDG_DATA_HOME", format!("{d}/data")),
        ("XDG_CONFIG_HOME", format!("{d}/config")),
        ("XDG_RUNTIME_DIR", d),
    ]
}

/// Finding 1, on the real binary: an agent installed before the key existed (http:// endpoint, NO
/// `allow_insecure_transport`) must keep running after an upgrade: it starts, logs the loud legacy
/// WARN (marker, what will be refused, how to keep it, where the key goes) and does not exit. The
/// same file with the key explicitly `false` is refused (the refusal test above).
#[cfg(unix)]
#[test]
fn a_legacy_http_config_without_the_key_keeps_running_with_a_loud_warn() {
    let (_listener, port) = quiet_listener();
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(
        dir.path(),
        &format!("server_id = \"srv-1\"\nendpoint = \"http://127.0.0.1:{port}\"\n"),
    );
    let env = home_env(dir.path());
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (out, status) = run_bin_until(
        &["run", "--config", &path],
        &env,
        "legacy_http_transport_grace",
        Duration::from_secs(20),
        || {},
    );
    assert!(out.contains("legacy_http_transport_grace"), "{out}");
    assert!(out.contains("WARN"), "{out}");
    assert!(out.contains("refused in a future release"), "{out}");
    assert!(
        out.contains("set allow_insecure_transport = true to keep it, or move to https"),
        "{out}"
    );
    assert!(out.contains("BEFORE the first [section] header"), "{out}");
    assert!(!out.contains("refusing to start"), "{out}");
    assert!(status.is_none(), "the agent exited: {status:?}\n{out}");
}

/// Finding 3, on the real binary: a `join` file has the key (false) at the top; a `true` appended
/// at the end lands inside `[tls]` and is ignored. The agent keeps refusing (the top level
/// wins), the refusal says where the key goes, and the loader WARNs about the misplaced key.
#[test]
fn a_key_appended_inside_a_table_is_reported_by_the_real_binary() {
    let (_listener, port) = quiet_listener();
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(
        dir.path(),
        &format!(
            "server_id = \"srv-1\"\nendpoint = \"http://127.0.0.1:{port}\"\n\
             allow_insecure_transport = false\n\n[tls]\ncustom_ca_path = \"\"\n\
             allow_insecure_transport = true\n"
        ),
    );
    let out = run_bin(&["run", "--config", &path], &[]);
    assert!(!out.timed_out, "the agent kept running: {}", out.output);
    assert!(
        matches!(out.code, Some(c) if c != 0),
        "{:?}\n{}",
        out.code,
        out.output
    );
    assert!(out.output.contains("refusing to start"), "{}", out.output);
    assert!(
        out.output.contains("BEFORE the first [section] header"),
        "{}",
        out.output
    );
    assert!(out.output.contains("IGNORED"), "{}", out.output);
}
