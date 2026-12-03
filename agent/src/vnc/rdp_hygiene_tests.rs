//! VEZHA-26 R4a (G3): what happens to the credentials of an RDP login. A planted canary login goes
//! through the real failure reporting and the real `Debug` of a login, and the agent's log (every
//! crate, every level) and the viewer's frame must not contain it. The log capture is the one of
//! the R1 canary tests (`wire_tests::capture_logs`); its positive control is there too.

use super::wire_tests::{
    self, assert_no_login, capture_logs, planted_login, PLANTED_DOMAIN, PLANTED_PASSWORD,
    PLANTED_USER,
};
use super::*;

fn everything() -> [&'static str; 3] {
    [PLANTED_PASSWORD, PLANTED_USER, PLANTED_DOMAIN]
}

/// The kind of text a failed NLA / CredSSP connect carries: the library's words, with the account
/// the server was given quoted back (the thing a server or a library can do).
fn echoing_failure() -> String {
    format!(
        "Login failed: CredSSP: logon failure for {PLANTED_DOMAIN}\\{PLANTED_USER} \
         (password {PLANTED_PASSWORD} rejected)"
    )
}

#[test]
fn a_failure_that_echoes_the_login_reaches_neither_the_log_nor_the_viewer() {
    let (logs, _guard) = capture_logs();
    let frame = report_connect_failure("sess-9", &echoing_failure(), &planted_login());

    let viewer = String::from_utf8_lossy(&frame).into_owned();
    assert_no_login("viewer frame", &viewer, &everything());
    for (view, sink) in [
        ("all", &logs.all),
        ("agent", &logs.agent),
        ("default", &logs.default),
    ] {
        assert_no_login(view, &sink.text(), &everything());
    }
    // the log line and the frame still say what failed
    let all = logs.all.text();
    assert!(all.contains("RDP bridge sess-9"), "{all}");
    assert!(
        all.contains("Login failed: CredSSP: logon failure for"),
        "{all}"
    );
    assert!(
        viewer.contains("Login failed: CredSSP: logon failure for"),
        "{viewer}"
    );
    assert!(viewer.contains(REDACTED), "{viewer}");
    assert_eq!(frame[0], TAG_STATUS);
    let json: serde_json::Value = serde_json::from_slice(&frame[1..]).expect("status JSON");
    assert_eq!(json["type"], "rdp_error");
}

#[test]
fn the_unscrubbed_log_would_have_leaked_the_canary() {
    // The control of the test above: the same text logged WITHOUT the scrub is found by the capture.
    let (logs, _guard) = capture_logs();
    tracing::warn!("RDP bridge sess-9: {}", echoing_failure());
    for secret in everything() {
        assert!(logs.agent.text().contains(secret), "{secret} not captured");
    }
}

#[test]
fn a_failure_that_names_no_credential_is_passed_on_unchanged() {
    for text in [
        "Timed out connecting to the Remote Desktop service",
        "Remote Desktop service is not reachable on this host (os error 10061)",
        "RDP negotiation failed: the server closed the connection",
    ] {
        assert_eq!(scrub_credentials(text, &planted_login()), text);
    }
}

#[test]
fn every_value_of_the_login_is_taken_out_wherever_it_occurs() {
    let text = format!(
        "{PLANTED_USER} {PLANTED_PASSWORD} {PLANTED_USER}@{PLANTED_DOMAIN} {PLANTED_PASSWORD}"
    );
    let clean = scrub_credentials(&text, &planted_login());
    assert_eq!(
        clean,
        format!("{REDACTED} {REDACTED} {REDACTED}@{REDACTED} {REDACTED}")
    );
}

#[test]
fn short_names_are_kept_but_a_password_is_taken_out_at_any_length() {
    let login = Login {
        username: "ab".to_owned(),
        password: Secret::new("x".to_owned()),
        domain: Some("d".to_owned()),
        width: 1280,
        height: 720,
    };
    // a 1- or 2-letter name would wreck every message that contains the letter; the password never
    assert_eq!(
        scrub_credentials("ab d x", &login),
        format!("ab d {REDACTED}")
    );
    let three = Login {
        username: "abc".to_owned(),
        ..login
    };
    assert_eq!(
        scrub_credentials("abc ab", &three),
        format!("{REDACTED} ab"),
        "three letters is the bound"
    );
}

#[test]
fn an_empty_password_and_no_domain_are_not_needles() {
    // `replace("")` would put the marker between every character
    let login = Login {
        username: "alice".to_owned(),
        password: Secret::new(String::new()),
        domain: None,
        width: 1280,
        height: 720,
    };
    assert_eq!(
        scrub_credentials("no secrets here", &login),
        "no secrets here"
    );
    assert_eq!(
        scrub_credentials("alice here", &login),
        format!("{REDACTED} here")
    );
}

#[test]
fn a_login_prints_no_credential_with_debug_in_a_format_or_in_a_log() {
    let login = planted_login();
    let text = format!("{login:?} {:#?} {:?}", login, login.password);
    assert_no_login("Debug", &text, &everything());
    assert!(text.contains("Login"), "{text}");
    assert!(text.contains("redacted"), "{text}");

    let (logs, _guard) = capture_logs();
    tracing::warn!(?login, "a careless log of the login");
    tracing::info!("{:?}", login.password);
    assert!(
        logs.all.text().contains("a careless log"),
        "the capture saw it"
    );
    assert_no_login("log of Debug", &logs.all.text(), &everything());
}

#[test]
fn a_parsed_login_keeps_the_password_out_of_debug_too() {
    let login = parse_login(
        format!(r#"{{"type":"rdp_login","username":"{PLANTED_USER}","password":"{PLANTED_PASSWORD}","domain":"{PLANTED_DOMAIN}"}}"#)
            .as_bytes(),
    )
    .expect("login");
    assert_no_login(
        "Debug of a parsed login",
        &format!("{login:?}"),
        &everything(),
    );
    assert_eq!(
        login.password.as_str(),
        PLANTED_PASSWORD,
        "and it is still the password"
    );
}

#[tokio::test]
async fn a_session_that_fails_to_connect_reports_through_the_scrub() {
    // The wiring of a REAL `run_with_host` (nothing listens on the port): its failure text is
    // fixed ("Remote Desktop service is not reachable on this host (...)"), so the canary login is
    // chosen to be IN that text. If the session logged or sent the raw failure, the account name
    // would show; reported through `report_connect_failure` it is taken out, in the frame and in
    // the log alike.
    const ACCOUNT: &str = "Remote Desktop service";
    let (logs, _guard) = capture_logs();
    let (_held, port) = wire_tests::closed_port();
    let login = Login {
        username: ACCOUNT.to_owned(),
        password: Secret::new(PLANTED_PASSWORD.to_owned()),
        domain: None,
        width: 1280,
        height: 720,
    };
    let mut s = wire_tests::session_with(port, login);
    wire_tests::within(10, &mut s.done).await;
    let frames = wire_tests::drain(&mut s.rx);
    let error = frames.last().expect("an error frame");
    assert_eq!(error[0], TAG_STATUS);
    let json: serde_json::Value = serde_json::from_slice(&error[1..]).expect("JSON");
    assert_eq!(json["type"], "rdp_error");
    let message = json["message"].as_str().expect("message");
    assert!(
        message.starts_with(&format!("{REDACTED} is not reachable on this host")),
        "the viewer's text must be the scrubbed one: {message}"
    );
    let all = logs.agent.text();
    assert!(all.contains("RDP bridge sess-9"), "{all}");
    assert!(
        all.contains(&format!("{REDACTED} is not reachable")),
        "the log line must be the scrubbed one: {all}"
    );
    assert!(
        !all.contains(ACCOUNT),
        "the account name reached the log: {all}"
    );
}
