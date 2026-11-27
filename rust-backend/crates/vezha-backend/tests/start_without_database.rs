//! VEZHA-33 wave C, slice F2: the real binary refuses to start without a business database
//! connection string. There is no in-memory mode to fall back to, so `MODE=business-api` with the
//! variable absent or blank must END with a non-zero exit code and one clear message, and must
//! never listen (a probe that said "ok" while nothing worked is what the in-memory start was).
//!
//! The process is started with an empty environment of its own (only what the test sets), so
//! nothing of the developer's or the runner's environment reaches it. No Postgres is needed:
//! the check is the first thing the start does.

use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A fake secret that is set in the environment of the process; the refusal must not print it.
const FAKE_SECRET: &str = "fake-oidc-secret-value-that-must-not-be-printed";

fn free_port() -> u16 {
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a probe port");
    probe.local_addr().expect("probe address").port()
}

/// Starts the binary as business-api with `extra` environment entries, waits for it to end
/// (bounded) and returns `(success, stdout + stderr, the port it was told to bind)`.
fn run_business_api(extra: &[(&str, &str)]) -> (bool, String, u16) {
    let port = free_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vezha-backend"));
    command
        .env_clear()
        .env("MODE", "business-api")
        .env("OIDC_ISSUER_URL", "http://127.0.0.1:9/realms/vezha")
        .env("OIDC_CLIENT_ID", "vezha")
        .env("KEYCLOAK_ADMIN", "admin")
        .env("KEYCLOAK_ADMIN_PASSWORD", FAKE_SECRET)
        .env("ASPNETCORE_URLS", format!("http://127.0.0.1:{port}"))
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in extra {
        command.env(key, value);
    }
    let mut child = command.spawn().expect("start the backend binary");
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        match child.try_wait().expect("poll the process") {
            Some(status) => break Some(status),
            None if Instant::now() >= deadline => break None,
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    let Some(status) = status else {
        // it did not end: it is serving, or hanging; either way the refusal did not happen
        let listening = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_millis(500),
        )
        .is_ok();
        child.kill().ok();
        child.wait().ok();
        panic!("the process did not end within 60 s (listening: {listening})");
    };
    let mut output = String::new();
    child
        .stdout
        .take()
        .expect("stdout")
        .read_to_string(&mut output)
        .ok();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut output)
        .ok();
    (status.success(), output, port)
}

fn assert_refused(label: &str, extra: &[(&str, &str)]) {
    let (success, output, port) = run_business_api(extra);
    assert!(
        !success,
        "{label}: the start must fail, it exited 0:\n{output}"
    );
    assert!(
        output.contains("ConnectionStrings__BusinessDb")
            && output.contains("BUSINESS_DB_CONNECTION"),
        "{label}: the message names both variables:\n{output}"
    );
    assert!(
        !output.contains(FAKE_SECRET),
        "{label}: no secret is printed:\n{output}"
    );
    // no listener: nothing accepts on the port the process was told to bind
    assert!(
        TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_millis(500)
        )
        .is_err(),
        "{label}: something listens on the port of a refused start"
    );
}

#[test]
fn business_api_without_the_database_string_exits_non_zero_and_never_listens() {
    assert_refused("absent", &[]);
}

#[test]
fn business_api_with_a_blank_database_string_exits_non_zero_and_never_listens() {
    assert_refused("blank", &[("ConnectionStrings__BusinessDb", "   ")]);
    assert_refused("empty (second name)", &[("BUSINESS_DB_CONNECTION", "")]);
}
