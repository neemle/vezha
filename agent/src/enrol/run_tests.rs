//! VEZHA-61 slice B: `run` fails closed on a plaintext `http://` server URL unless the persisted
//! `allow_insecure_transport` flag is set. The pure policy (`check_run_endpoint(s)`, the start-up
//! gate with its WARN, the persisted value and the scheme helper). The dial paths are in
//! `grpc/stream/transport_tests.rs`, the config round trip in `config.rs`, the CLI and the real
//! `run_agent` in `main.rs`.
//!
//! Planted failures (each makes a test below red): accept every `http://` at `run`; ignore the
//! flag (treat it as false, or as always true); skip the WARN; persist the flag for an https
//! enrolment.

use super::*;

#[derive(Clone)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// Captures this thread's log lines until the guard drops.
fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    // the one global subscriber of the test process first (E-CONT-10: see process/docker_econt4_body_tests.rs)
    crate::config::install_global_log_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::subscriber::set_default(subscriber), buf)
}

/// Every plain `http://` spelling, in every host class: loopback (by name and by address, IPv4 and
/// IPv6), a private address, a public address, a DNS name, an IPv6 literal, with and without a
/// port and a path, and the scheme in other letter cases.
const PLAINTEXT: [&str; 22] = [
    "http://localhost",
    "http://localhost:50051",
    "http://LOCALHOST:50051",
    "http://127.0.0.1",
    "http://127.0.0.1:50051/",
    "http://[::1]",
    "http://[::1]:50051",
    "http://10.0.0.5:50051",
    "http://192.168.1.10",
    "http://172.16.0.1:8080",
    "http://203.0.113.5:50051",
    "http://[2001:db8::1]",
    "http://[2001:DB8::1]:50051/x",
    "http://grpc.app.vezha.io",
    "http://grpc.app.vezha.io:80/path?q=1",
    "http://0.0.0.0:50051",
    "HTTP://grpc.example",
    "HTTP://localhost:50051",
    "hTTp://grpc.example:50051",
    "Http://127.0.0.1:1",
    "http://a",
    "http://xn--e1afmkfd.example",
];

const SECURE: [&str; 9] = [
    "https://grpc.app.vezha.io",
    "https://grpc.app.vezha.io:443",
    "https://grpc.app.vezha.io/",
    "HTTPS://grpc.app.vezha.io",
    "HtTpS://Grpc.App.Vezha.Io:8443/x?y=1",
    "https://[2001:db8::1]:8443",
    "https://10.0.0.5",
    "https://localhost:50051",
    "https://[::1]",
];

/// What is not a usable server URL at all: refused whatever the flag says. At `run` the SCHEME
/// alone decides (QA-fix batch, finding 2): no scheme, a foreign scheme, a scheme with nothing
/// after it, or leading space. The host rules (userinfo, whitespace inside, `%`, ...) are the
/// enrolment parser's and are in [`SCHEME_ONLY`].
const MALFORMED: [&str; 18] = [
    "",
    "grpc.example:50051",
    "grpc.example",
    "//grpc.example",
    "ws://grpc.example",
    "wss://grpc.example",
    "WS://grpc.example",
    "ftp://grpc.example",
    "tcp://grpc.example:50051",
    "grpc://grpc.example",
    "httpx://grpc.example",
    "xhttps://grpc.example",
    "http:/grpc.example",
    "https:grpc.example",
    "http//grpc.example",
    "http://",
    "https://",
    " https://grpc.example",
];

/// What the strict ENROLMENT parser refuses (trailing dot, non-ASCII host, `@` or `#` anywhere,
/// overlong host or label, whitespace, `%` in the host) but `run` judges by the scheme alone: an
/// `https://` one keeps working at `run` (it worked before the slice B check), an `http://` one
/// needs the permission (explicit `true`, or the legacy grace of an absent key).
fn scheme_only() -> Vec<(String, bool)> {
    let mut v: Vec<(String, bool)> = [
        "https://h.example.",
        "https://h.example.:50051",
        "https://пример.example",
        "https://h.example/p@q",
        "https://h.example/#frag",
        "https://h.example\t",
        "https://grpc.example ",
        "https://grpc.exa mple",
        "https://user@grpc.example",
        "https://user:secret@grpc.example",
        "HTTPS://H.EXAMPLE.",
    ]
    .iter()
    .map(|s| (s.to_string(), true))
    .collect();
    v.push((format!("https://{}.example", "a".repeat(64)), true));
    v.push((format!("https://{}", "a".repeat(300)), true));
    for s in [
        "http://h.example.",
        "http://пример.example",
        "http://h.example/p@q",
        "http://grpc.example\n",
        "http://localhost@evil.example",
        "http://evil.example#@localhost",
        r"http://evil.example\@localhost",
        "http://%6c%6fcalhost",
    ] {
        v.push((s.to_string(), false));
    }
    v
}

/// QA-fix finding 2: at `run` the scheme alone decides. The https spellings the enrolment parser
/// refuses are accepted (with either value of the permission), the http ones need it; the same
/// strings are still refused by the enrolment parser (`check_endpoint`).
#[test]
fn at_run_the_scheme_alone_decides_and_the_host_rules_stay_at_enrolment() {
    for (e, https) in scheme_only() {
        for allow in [false, true] {
            let got = check_run_endpoint("endpoint", &e, allow);
            if https {
                assert_eq!(got, Ok(Transport::Secure), "{e:?} allow={allow}");
            } else if allow {
                assert_eq!(got, Ok(Transport::PlaintextByFlag), "{e:?}");
            } else {
                assert!(got.is_err(), "{e:?} must need the permission");
            }
        }
        // enrolment is as strict as it was: the strict parser still refuses every one of them
        // (with the flag, so that only the parse can be the reason)
        assert!(
            check_endpoint("enrolment endpoint", &e, true).is_err(),
            "{e:?} must still be refused at enrolment"
        );
    }
}

#[test]
fn run_refuses_every_plain_http_spelling_without_the_flag() {
    for e in PLAINTEXT {
        let err = check_run_endpoint("endpoint", e, false).expect_err(e);
        assert!(err.contains("refusing to start"), "{e}: {err}");
        assert!(err.contains("allow_insecure_transport"), "{e}: {err}");
        assert!(err.contains("Nothing was sent"), "{e}: {err}");
        // the message never repeats the URL (it may carry user information)
        assert!(!err.contains(e), "{e} echoed: {err}");
    }
}

/// Q7: the flag is an explicit opt-in for ANY host: loopback is not special at `run`.
#[test]
fn the_flag_opts_in_any_host_loopback_included() {
    for e in PLAINTEXT {
        assert_eq!(
            check_run_endpoint("endpoint", e, true),
            Ok(Transport::PlaintextByFlag),
            "{e}"
        );
    }
}

#[test]
fn https_in_any_letter_case_is_unaffected_by_the_flag() {
    for e in SECURE {
        for flag in [false, true] {
            assert_eq!(
                check_run_endpoint("endpoint", e, flag),
                Ok(Transport::Secure),
                "{e} flag={flag}"
            );
        }
    }
}

#[test]
fn malformed_and_foreign_schemes_are_refused_with_and_without_the_flag() {
    for e in MALFORMED {
        for flag in [false, true] {
            let err = check_run_endpoint("endpoint", e, flag)
                .expect_err(&format!("{e:?} flag={flag} must be refused"));
            assert!(err.contains("the endpoint in agent.toml"), "{e:?}: {err}");
            // a malformed URL is not described as "plain http": the message is the parser's
            assert!(!err.contains("Nothing was sent"), "{e:?}: {err}");
            if e.len() > 8 {
                assert!(!err.contains(e), "{e:?} echoed: {err}");
            }
        }
    }
}

#[test]
fn both_endpoints_are_checked_and_named_in_the_refusal() {
    // empty ingress: only `endpoint` counts (the stream then uses it)
    assert_eq!(
        check_run_endpoints("https://e.example", "", false),
        Ok(vec![Transport::Secure])
    );
    assert_eq!(
        check_run_endpoints("https://e.example", "https://i.example", false),
        Ok(vec![Transport::Secure, Transport::Secure])
    );
    // the enrolment endpoint is the renewal's, the ingress is the stream's: either one refuses
    let err = check_run_endpoints("http://e.example", "https://i.example", false).unwrap_err();
    assert!(err.contains("the endpoint in agent.toml"), "{err}");
    let err = check_run_endpoints("https://e.example", "http://i.example", false).unwrap_err();
    assert!(err.contains("the ingress_endpoint in agent.toml"), "{err}");
    let err = check_run_endpoints("", "https://i.example", false).unwrap_err();
    assert!(err.contains("the endpoint in agent.toml"), "{err}");
    // a malformed ingress refuses even with the flag and a good endpoint
    let err = check_run_endpoints("https://e.example", "ws://i.example", true).unwrap_err();
    assert!(err.contains("ingress_endpoint"), "{err}");
    // with the flag both plaintext endpoints pass
    assert_eq!(
        check_run_endpoints("http://e.example", "http://i.example:1", true),
        Ok(vec![Transport::PlaintextByFlag, Transport::PlaintextByFlag])
    );
    // mixed with the flag: https stays Secure
    assert_eq!(
        check_run_endpoints("https://e.example", "http://i.example", true),
        Ok(vec![Transport::Secure, Transport::PlaintextByFlag])
    );
}

/// The WARN at EVERY start: the gate is called once per process start, and each call logs.
#[test]
fn the_gate_logs_the_insecure_warning_at_every_start_when_the_flag_is_set() {
    let (_guard, log) = capture_logs();
    for start in 1..=3 {
        gate_run_transport("http://203.0.113.5:50051", "", Some(true)).unwrap();
        let n = log.text().matches("This transport is INSECURE").count();
        assert_eq!(n, start, "one WARN per start: {}", log.text());
    }
    let text = log.text();
    assert!(text.contains("WARN"), "{text}");
    assert!(text.contains("allow_insecure_transport"), "{text}");
    assert!(text.contains("plain http://"), "{text}");
    assert!(text.contains("in clear"), "{text}");
    // the WARN names the transport, not the URL (it may carry credentials)
    assert!(!text.contains("203.0.113.5"), "{text}");
}

#[test]
fn the_gate_warns_for_a_loopback_http_too() {
    let (_guard, log) = capture_logs();
    gate_run_transport("http://127.0.0.1:50051", "", Some(true)).unwrap();
    assert!(
        log.text().contains("This transport is INSECURE"),
        "{}",
        log.text()
    );
}

#[test]
fn the_gate_warns_about_a_stale_flag_over_https_and_is_silent_without_the_flag() {
    {
        let (_guard, log) = capture_logs();
        gate_run_transport("https://e.example", "https://i.example", Some(true)).unwrap();
        let text = log.text();
        assert!(text.contains("has no effect"), "{text}");
        assert!(!text.contains("INSECURE"), "{text}");
    }
    {
        let (_guard, log) = capture_logs();
        gate_run_transport("https://e.example", "", Some(false)).unwrap();
        assert_eq!(
            log.text(),
            "",
            "an https agent without the flag logs nothing"
        );
    }
}

#[test]
fn a_refusal_logs_no_insecure_warning_and_returns_the_error() {
    let (_guard, log) = capture_logs();
    let err = gate_run_transport("http://203.0.113.5:50051", "", Some(false)).unwrap_err();
    assert!(err.contains("allow_insecure_transport"), "{err}");
    assert!(!log.text().contains("INSECURE"), "{}", log.text());
}

/// QA-fix finding 3: the refusal tells where the key goes (top level, BEFORE the first
/// `[section]`; appended at the end it lands in `[tls]` / `[proxy]` and is ignored).
#[test]
fn the_refusal_says_where_the_key_goes() {
    for e in ["http://203.0.113.5:50051", "HTTP://h.example"] {
        let err = check_run_endpoint("endpoint", e, false).unwrap_err();
        assert!(err.contains("top level of agent.toml"), "{err}");
        assert!(err.contains("BEFORE the first [section] header"), "{err}");
        assert!(err.contains("[tls]"), "{err}");
    }
    let err = gate_run_transport("http://h.example", "", Some(false)).unwrap_err();
    assert!(err.contains("BEFORE the first [section] header"), "{err}");
    // the legacy WARN says it too
    assert!(RUN_LEGACY_HTTP_WARNING.contains("BEFORE the first [section] header"));
}

/// QA-fix finding 1: a legacy config (the key ABSENT) with an `http://` endpoint runs, with the
/// loud WARN at every start; an explicit `false` refuses; `true` runs with its WARN. Whatever the
/// key, a malformed scheme is refused.
#[test]
fn an_absent_key_is_a_one_release_grace_with_a_loud_warn_at_every_start() {
    let (_guard, log) = capture_logs();
    for start in 1..=3 {
        gate_run_transport("http://203.0.113.5:50051", "", None).unwrap();
        let text = log.text();
        assert_eq!(text.matches("WARN").count(), start, "{text}");
        assert_eq!(
            text.matches(LEGACY_HTTP_MARKER).count(),
            2 * start,
            "{text}"
        );
    }
    let text = log.text();
    assert!(text.contains("plain http://"), "{text}");
    assert!(text.contains("in clear"), "{text}");
    assert!(
        text.contains(
            "This will be refused in a future release (the next one); set \
             allow_insecure_transport = true to keep it, or move to https"
        ),
        "{text}"
    );
    // the ingress alone plain is enough for the grace and the WARN
    gate_run_transport("https://e.example", "http://i.example", None).unwrap();
    // never the URL
    assert!(!text.contains("203.0.113.5"), "{text}");
    // the same file with an explicit false is refused, with true it is the ordinary WARN
    assert!(gate_run_transport("http://203.0.113.5:50051", "", Some(false)).is_err());
    assert!(gate_run_transport("http://203.0.113.5:50051", "", Some(true)).is_ok());
    // the grace is for http only
    for bad in ["ws://h.example", "", "h.example", "http://"] {
        assert!(gate_run_transport(bad, "", None).is_err(), "{bad:?}");
    }
    // https with an absent key: silent
    let (_g2, quiet) = capture_logs();
    gate_run_transport("https://e.example", "https://i.example", None).unwrap();
    assert_eq!(quiet.text(), "");
}

#[test]
fn the_flag_is_persisted_only_for_an_explicit_flag_on_a_plaintext_endpoint() {
    // no flag: never
    for (e, i) in [
        ("https://e.example", ""),
        ("http://e.example", ""),
        ("http://localhost:1", "http://localhost:2"),
        ("https://e.example", "http://i.example"),
    ] {
        assert!(!persisted_flag(e, i, false), "{e} {i}");
    }
    // flag on https only: nothing to opt in to, nothing persisted
    assert!(!persisted_flag("https://e.example", "", true));
    assert!(!persisted_flag(
        "HTTPS://e.example",
        "https://i.example",
        true
    ));
    // flag on a plaintext endpoint or ingress: persisted, any host
    assert!(persisted_flag("http://e.example", "", true));
    assert!(persisted_flag("http://127.0.0.1:50051", "", true));
    assert!(persisted_flag(
        "https://e.example",
        "http://i.example",
        true
    ));
    assert!(persisted_flag(
        "HTTP://e.example",
        "https://i.example",
        true
    ));
}

#[test]
fn is_https_is_case_insensitive_and_total() {
    for yes in [
        "https://x",
        "HTTPS://x",
        "HtTpS://x",
        "https://",
        "https://[::1]:1",
    ] {
        assert!(is_https(yes), "{yes}");
    }
    for no in [
        "",
        "http://x",
        "HTTP://x",
        "https:/x",
        "https:x",
        "httpss://x",
        " https://x",
        "xhttps://x",
        "ws://x",
        // multi-byte characters around the 8-byte boundary must not panic
        "ééééé",
        "https:/é",
        "httpé://x",
    ] {
        assert!(!is_https(no), "{no}");
    }
    assert!(is_https("https://é"), "the prefix is all that is tested");
}

/// `join` / `reconnect` keep the loopback acceptance without the flag, and now say that `run` will
/// refuse that endpoint (the flag is not persisted by a loopback acceptance).
#[test]
fn prepare_warns_that_run_will_refuse_a_loopback_http_enrolled_without_the_flag() {
    let (_guard, log) = capture_logs();
    let sources = OtpSources {
        env: Some("123456".to_string()),
        ..Default::default()
    };
    let mut stdin = std::io::Cursor::new(Vec::<u8>::new());
    prepare("http://localhost:50051", "", false, &sources, &mut stdin).unwrap();
    let text = log.text();
    assert!(text.contains("`run` refuses plaintext transport"), "{text}");
    assert!(text.contains("--allow-insecure-transport"), "{text}");
    // https: no such note
    let (_guard2, log2) = capture_logs();
    let mut stdin = std::io::Cursor::new(Vec::<u8>::new());
    prepare("https://e.example", "", false, &sources, &mut stdin).unwrap();
    assert!(
        !log2.text().contains("refuses plaintext"),
        "{}",
        log2.text()
    );
}

/// The existing refusal at `join` / `reconnect` names the one flag (and its alias).
#[test]
fn the_join_refusal_names_the_flag_and_its_alias() {
    let err = check_endpoint("enrolment endpoint", "http://203.0.113.5", false).unwrap_err();
    assert!(err.contains("--allow-insecure-transport"), "{err}");
    assert!(err.contains("--insecure-http"), "{err}");
    assert!(INSECURE_WARNING.contains("--allow-insecure-transport"));
}

/// REMOVAL TRIPWIRE of the one-release legacy grace (VEZHA-61 slice B, tech-lead review). The grace
/// (an `http://` agent.toml WITHOUT `allow_insecure_transport` keeps running with a loud WARN) ships
/// in the first release after 0.8.35, taken to be 0.8.36. This test fails from the release AFTER it,
/// so that the version bump that ships the removal cannot go out with the grace still in: whoever
/// bumps the crate version past `LAST_RELEASE_WITH_GRACE` must, in the same change,
///
/// 1. make `None` mean `false` (delete `!= Some(false)` in `AgentConfig::check_run_transport`
///    (`config.rs`) and in `gate_run_transport` (`enrol.rs`), the `None` arm and
///    `RUN_LEGACY_HTTP_WARNING`),
/// 2. flip the tests named `an_absent_key_is_a_one_release_grace_*`,
///    `the_old_http_config_runs_on_grace_*`, `a_legacy_http_config_without_the_key_keeps_running_*`
///    and `an_absent_key_is_the_legacy_grace_*` to "refused",
/// 3. put "an http:// agent without allow_insecure_transport now stops" in the release notes,
/// 4. and then DELETE this test.
///
/// If the shipping release turns out to carry another number (for example 0.9.0), raise the constant
/// to that number: it is a deliberate decision, not a way to silence the test.
#[test]
fn the_legacy_http_grace_must_be_removed_in_the_release_after_the_one_that_ships_it() {
    const LAST_RELEASE_WITH_GRACE: (u64, u64, u64) = (0, 8, 36);
    let v: Vec<u64> = env!("CARGO_PKG_VERSION")
        .split(['.', '-', '+'])
        .take(3)
        .map(|p| p.parse().expect("a numeric version core"))
        .collect();
    assert!(
        (v[0], v[1], v[2]) <= LAST_RELEASE_WITH_GRACE,
        "crate version {} is past the last release that may carry the legacy http:// grace \
         ({:?}): remove the grace now (see the doc comment of this test) instead of raising the \
         constant",
        env!("CARGO_PKG_VERSION"),
        LAST_RELEASE_WITH_GRACE
    );
}
