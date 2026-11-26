//! VEZHA-61 slice B, independent QA (run8-v61b-qa): the REAL `vezha-agent` binary refuses a plaintext
//! `http://` configuration at `run`. The unit tests call `run_agent` / the gate as functions; this
//! one starts the executable, so it also pins what an operator and a service manager see: a
//! non-zero exit code, a message on the console that names the key, no secret from the URL in the
//! output, and no connection attempt (a listener nobody serves stays untouched).
//!
//! The refusal happens before the data directory, the log file or any background loop is touched,
//! so nothing here writes outside the temp directory.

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
        // an agent installed before the key existed
        format!("server_id = \"srv-1\"\nendpoint = \"http://127.0.0.1:{port}\"\n"),
        // the opt-in explicitly off
        format!(
            "server_id = \"srv-1\"\nendpoint = \"http://127.0.0.1:{port}\"\nallow_insecure_transport = false\n"
        ),
        // plaintext only on the ingress, scheme in another case
        format!(
            "server_id = \"srv-1\"\nendpoint = \"https://e.example\"\ningress_endpoint = \"HTTP://127.0.0.1:{port}\"\n"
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
    }
    assert!(nobody_connected(&listener), "the refused agent connected");
}

/// A malformed endpoint is refused at `run` with the flag set as well, and the output never
/// carries the user information of the URL.
#[test]
fn run_refuses_a_malformed_endpoint_even_with_the_flag_and_does_not_echo_the_url() {
    let dir = tempfile::tempdir().unwrap();
    for endpoint in [
        "http://tok3n-secret@very-distinct-host-4711.example",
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
