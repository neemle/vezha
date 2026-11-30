//! The settings: what the `SMTP_*` values mean (the rule of `AppConfig::from_lookup`), that no secret shows in `Debug`, and the TLS mode switches.

use crate::config::{DEFAULT_PORT, SmtpSettings, Tls, is_loopback_host};

fn values(
    host: Option<&str>,
    from: Option<&str>,
    port: Option<&str>,
    user: Option<&str>,
    pass: Option<&str>,
) -> Option<SmtpSettings> {
    SmtpSettings::from_values(
        host.map(str::to_string),
        from.map(str::to_string),
        port.map(str::to_string),
        user.map(str::to_string),
        pass.map(str::to_string),
    )
}

#[test]
fn no_host_or_no_sender_means_no_mail() {
    assert!(values(None, Some("a@b.test"), None, None, None).is_none());
    assert!(values(Some("smtp.b.test"), None, None, None, None).is_none());
    assert!(values(None, None, Some("25"), Some("u"), Some("p")).is_none());
}

#[test]
fn the_port_is_587_unless_it_is_a_port_number() {
    for (given, want) in [
        (None, 587),
        (Some("2525"), 2525),
        (Some("25"), 25),
        (Some("65535"), 65535),
        (Some("0"), 0),
        (Some("65536"), 587),
        (Some("-1"), 587),
        (Some("smtp"), 587),
        (Some(""), 587),
        (Some(" 25"), 587),
        (Some("25 "), 587),
        (Some("+25"), 25),
    ] {
        let s = values(Some("h"), Some("a@b.test"), given, None, None).expect("configured");
        assert_eq!(s.port(), want, "{given:?}");
    }
    assert_eq!(DEFAULT_PORT, 587);
}

#[test]
fn the_user_and_the_password_are_empty_when_unset_and_the_sender_loses_its_quotes() {
    let s = values(
        Some("smtp.b.test"),
        Some("\"Vezha <a@b.test>\""),
        None,
        None,
        None,
    )
    .expect("configured");
    assert_eq!((s.user.as_str(), s.pass.as_str()), ("", ""));
    assert_eq!(s.from, "Vezha <a@b.test>");
    assert_eq!(s.host(), "smtp.b.test");
    // only quotes at the two ends go: the rule is `trim_matches('"')`
    let s = values(Some("h"), Some("\"\"x\"\""), None, Some("u"), Some("p")).expect("configured");
    assert_eq!(s.from, "x");
    let s = values(
        Some("h"),
        Some("Vezha \"the\" <a@b.test>"),
        None,
        None,
        None,
    )
    .expect("configured");
    assert_eq!(s.from, "Vezha \"the\" <a@b.test>");
}

/// VEZHA-36 O4b (QA-F5; the test of O4 `an_empty_host_is_still_a_configured_relay_as_today` is FLIPPED): `stack.yml` passes
/// `SMTP_HOST: ${VEZHA_SMTP_HOST}`, so a deployment without mail has `SMTP_HOST` SET AND EMPTY. That is no relay (the mailer is the
/// disabled one: `send-otp` answers `0x00060009`, the worker drops the mail), not a relay with no name that fails every send.
#[test]
fn a_blank_host_or_sender_is_no_relay() {
    for blank in ["", " ", "\t", "  \t "] {
        assert!(
            values(Some(blank), Some("a@b.test"), None, None, None).is_none(),
            "host {blank:?}"
        );
        assert!(
            values(Some("mail.test"), Some(blank), None, None, None).is_none(),
            "sender {blank:?}"
        );
    }
    // the quotes of an env file are dropped before the blank test: a sender that is only quotes is blank too
    for quoted in ["\"\"", "\" \"", "\""] {
        assert!(
            values(Some("mail.test"), Some(quoted), None, None, None).is_none(),
            "sender {quoted:?}"
        );
    }
    // everything else is still a relay, the text kept as it was written
    let s = values(Some("mail.test"), Some("\"a@b.test\""), None, None, None).expect("configured");
    assert_eq!(s.host(), "mail.test");
    let s = values(Some(" mail.test "), Some("a@b.test"), None, None, None).expect("configured");
    assert_eq!(
        s.host(),
        " mail.test ",
        "a host with blanks round it is not rewritten here"
    );
}

#[test]
fn a_new_relay_requires_starttls_and_trusts_no_extra_root() {
    let s = SmtpSettings::new("h", 587, "u", "p", "a@b.test");
    assert!(matches!(&s.tls, Tls::StartTlsRequired { extra_roots } if extra_roots.is_empty()));
}

#[test]
fn an_extra_root_is_added_and_the_plaintext_switch_replaces_the_mode() {
    let s = SmtpSettings::new("h", 587, "u", "p", "a@b.test")
        .with_extra_root_der(vec![1, 2])
        .with_extra_root_der(vec![3]);
    assert!(
        matches!(&s.tls, Tls::StartTlsRequired { extra_roots } if extra_roots == &[vec![1, 2], vec![3]])
    );
    let s = s.plaintext_loopback_for_tests();
    assert_eq!(s.tls, Tls::PlaintextLoopback);
    // an extra root on a plaintext relay is not a way back to TLS
    let s = s.with_extra_root_der(vec![9]);
    assert_eq!(s.tls, Tls::PlaintextLoopback);
}

#[test]
fn debug_shows_the_relay_and_never_a_credential_or_an_address() {
    let s = SmtpSettings::new(
        "smtp.example.test",
        465,
        "the-user",
        "the-S3cret",
        "Vezha <noreply@vezha.test>",
    )
    .with_extra_root_der(vec![1, 2, 3]);
    let text = format!("{s:?}");
    assert!(
        text.contains("smtp.example.test") && text.contains("465"),
        "{text}"
    );
    for secret in ["the-user", "the-S3cret", "noreply", "vezha.test"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    let pretty = format!("{s:#?}");
    for secret in ["the-user", "the-S3cret", "noreply"] {
        assert!(!pretty.contains(secret), "{secret} in {pretty}");
    }
    let mailer = format!("{:?}", crate::SmtpMailer::new(s));
    for secret in ["the-user", "the-S3cret", "noreply"] {
        assert!(!mailer.contains(secret), "{secret} in {mailer}");
    }
}

#[test]
fn loopback_is_exactly_the_three_spellings_the_test_seam_accepts_today() {
    for host in ["127.0.0.1", "localhost", "::1"] {
        assert!(is_loopback_host(host), "{host}");
    }
    for host in [
        "",
        "127.0.0.2",
        "127.1",
        "0.0.0.0",
        "LOCALHOST",
        "localhost.",
        "[::1]",
        "localhost.example.test",
        "10.0.0.1",
        "::ffff:127.0.0.1",
        "127.0.0.1 ",
        "a@127.0.0.1",
    ] {
        assert!(!is_loopback_host(host), "{host:?}");
    }
}
