//! VEZHA-61 slice B, independent QA (run8-v61b-qa): the policy matrix the ticket asked for, written
//! as a table of EXPECTED results with and without the flag (the developer's tests assert
//! properties; this pins the verdict of every spelling), the `HTTPS://` TLS question, the persisted
//! flag and the config file.
//!
//! The `characterization` rows record behaviour QA considers a note (see TESTING.md, section
//! "VEZHA-61 slices B and F QA"): they pin what the code does today so that a change is visible.

use crate::config::AgentConfig;
use crate::enrol::{check_run_endpoint, check_run_endpoints, is_https, persisted_flag};

/// (endpoint, accepted at `run` WITHOUT the flag, accepted WITH the flag)
fn table() -> Vec<(String, bool, bool)> {
    let long_host = format!("https://{}.example", "a".repeat(300));
    let long_label = format!("https://{}.example", "a".repeat(64));
    let long_path_https = format!("https://h.example/{}", "a".repeat(100_000));
    let long_path_http = format!("http://h.example/{}", "a".repeat(100_000));
    let rows: Vec<(&str, bool, bool)> = vec![
        // scheme letter case
        ("http://h.example", false, true),
        ("HTTP://h.example", false, true),
        ("hTTp://h.example", false, true),
        ("https://h.example", true, true),
        ("HTTPS://h.example", true, true),
        ("HtTpS://h.example", true, true),
        // other schemes and no scheme
        ("ws://h.example", false, false),
        ("wss://h.example", false, false),
        ("ftp://h.example", false, false),
        ("grpc://h.example", false, false),
        ("h.example", false, false),
        ("h.example:443", false, false),
        ("//h.example", false, false),
        ("://h.example", false, false),
        ("https:h.example", false, false),
        ("https:/h.example", false, false),
        ("", false, false),
        ("https://", false, false),
        ("http://", false, false),
        // padding
        (" https://h.example", false, false),
        ("https://h.example ", false, false),
        ("\thttps://h.example", false, false),
        ("https://h.example\n", false, false),
        ("https://h.example\r\n", false, false),
        ("http://h.example\n", false, false),
        (" http://h.example", false, false),
        ("https://h .example", false, false),
        ("https://h.example\u{a0}", false, false),
        // user information
        ("https://a@h.example", false, false),
        ("http://a@h.example", false, false),
        ("https://a:b@h.example", false, false),
        ("http://a:b@h.example", false, false),
        ("https://h.example/p@q", false, false),
        // fragment, query
        ("https://h.example#f", false, false),
        ("https://h.example/?q=1", true, true),
        // IPv6, ports
        ("http://[2001:db8::1]", false, true),
        ("http://[2001:db8::1]:50051", false, true),
        ("https://[2001:db8::1]:443", true, true),
        ("https://[::1]", true, true),
        ("http://[::1]", false, true),
        ("http://[::1", false, false),
        ("https://[::1]x", false, false),
        ("https://[zz]", false, false),
        ("https://h.example:443", true, true),
        ("http://h.example:80", false, true),
        ("https://h.example:0", false, false),
        ("https://h.example:65536", false, false),
        ("https://h.example:", false, false),
        ("https://h.example:-1", false, false),
        // loopback has NO exception at `run`
        ("http://localhost", false, true),
        ("http://127.0.0.1:50051", false, true),
        // lookalikes
        ("\u{4b9}ttp://h.example", false, false),
        ("\u{ff48}ttp://h.example", false, false),
        ("http\u{200b}://h.example", false, false),
        ("https://h\u{ff0e}example", false, false),
        // plain paths
        ("https://h.example/", true, true),
        ("https://h.example/a/b?c=d", true, true),
        ("http://h.example/a/b", false, true),
        // characterization: the strict host parser also judges https hosts at `run`
        ("https://h.example.", false, false),
        ("http://h.example.", false, false),
        ("https://gr\u{fc}n.example", false, false),
        ("https://h_x.example", true, true),
    ];
    let mut out: Vec<(String, bool, bool)> = rows
        .into_iter()
        .map(|(e, a, b)| (e.to_string(), a, b))
        .collect();
    out.push((long_host, false, false));
    out.push((long_label, false, false));
    out.push((long_path_https, true, true));
    out.push((long_path_http, false, true));
    out
}

/// QA-fix finding 2: the rows of [`table`] whose verdict at `run` is NOT the strict host parser's
/// any more (the table is the ENROLMENT verdict; at `run` the scheme alone decides). (endpoint,
/// accepted at `run` without the permission, with it). The 100 000-character and the 300/64
/// character rows are handled in [`run_verdict`].
const RUN_DIFFERS: [(&str, bool, bool); 36] = [
    ("https://h.example ", true, true),
    ("https://h.example\n", true, true),
    ("https://h.example\r\n", true, true),
    ("http://h.example\n", false, true),
    ("https://h .example", true, true),
    ("https://h.example\u{a0}", true, true),
    ("https://a@h.example", true, true),
    ("http://a@h.example", false, true),
    ("https://a:b@h.example", true, true),
    ("http://a:b@h.example", false, true),
    ("https://h.example/p@q", true, true),
    ("https://h.example#f", true, true),
    ("http://[::1", false, true),
    ("https://[::1]x", true, true),
    ("https://[zz]", true, true),
    ("https://h.example:0", true, true),
    ("https://h.example:65536", true, true),
    ("https://h.example:", true, true),
    ("https://h.example:-1", true, true),
    ("https://h\u{ff0e}example", true, true),
    ("https://h.example.", true, true),
    ("http://h.example.", false, true),
    ("https://gr\u{fc}n.example", true, true),
    // the rows that stay the same are listed again on purpose: a scheme mismatch is refused
    (" https://h.example", false, false),
    ("\thttps://h.example", false, false),
    (" http://h.example", false, false),
    ("\u{4b9}ttp://h.example", false, false),
    ("\u{ff48}ttp://h.example", false, false),
    ("http\u{200b}://h.example", false, false),
    ("https://", false, false),
    ("http://", false, false),
    ("", false, false),
    ("ws://h.example", false, false),
    ("h.example", false, false),
    ("//h.example", false, false),
    ("https:h.example", false, false),
];

/// The verdict at `run` of a row of [`table`]: the override if there is one, the table's own
/// otherwise; the over-long hosts are accepted for https now.
fn run_verdict(endpoint: &str, without: bool, with: bool) -> (bool, bool) {
    if let Some((_, a, b)) = RUN_DIFFERS.iter().find(|(e, _, _)| *e == endpoint) {
        return (*a, *b);
    }
    // https://aaaa...a.example (an over-long host or label): enrolment refuses, `run` does not
    let long_host = endpoint
        .strip_prefix("https://")
        .and_then(|r| r.strip_suffix(".example"))
        .is_some_and(|r| r.len() >= 64 && r.bytes().all(|b| b == b'a'));
    if long_host {
        return (true, true);
    }
    (without, with)
}

/// The ENROLMENT verdict (the strict parser plus the loopback rule) of a row of [`table`]: the
/// table's own, except the three loopback hosts, which `join` accepts over `http://` without the
/// flag.
fn enrol_verdict(endpoint: &str, without: bool, with: bool) -> (bool, bool) {
    match endpoint {
        "http://localhost" | "http://127.0.0.1:50051" | "http://[::1]" => (true, with),
        _ => (without, with),
    }
}

/// At `enrol` (join/reconnect) the strict host parser still judges every spelling.
#[test]
fn at_enrolment_the_strict_host_parser_still_decides_every_spelling() {
    use crate::enrol::check_endpoint;
    let mut wrong = Vec::new();
    for (endpoint, without, with) in table() {
        let (without, with) = enrol_verdict(&endpoint, without, with);
        for (flag, want) in [(false, without), (true, with)] {
            let got = check_endpoint("enrolment endpoint", &endpoint, flag).is_ok();
            if got != want {
                let shown: String = endpoint.chars().take(60).collect();
                wrong.push(format!("{shown:?} flag={flag}: got {got}, want {want}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn every_spelling_has_the_expected_run_verdict_with_and_without_the_permission() {
    let mut wrong = Vec::new();
    for (endpoint, without, with) in table() {
        let (without, with) = run_verdict(&endpoint, without, with);
        // the legacy grace (an absent key) is the same verdict as the permission
        {
            let mut cfg = AgentConfig::new_for_join("https://ok.example");
            cfg.ingress_endpoint = endpoint.clone();
            cfg.allow_insecure_transport = None;
            if !endpoint.is_empty() {
                assert_eq!(
                    cfg.check_run_transport().is_ok(),
                    with,
                    "absent key: {endpoint:.60}"
                );
            }
        }
        for (flag, want) in [(false, without), (true, with)] {
            let got = check_run_endpoint("endpoint", &endpoint, flag).is_ok();
            if got != want {
                let shown: String = endpoint.chars().take(60).collect();
                wrong.push(format!("{shown:?} flag={flag}: got {got}, want {want}"));
            }
            // the same verdict as the endpoints pair, whichever of the two it sits in
            let as_endpoint = check_run_endpoints(&endpoint, "", flag).is_ok();
            let as_ingress = check_run_endpoints("https://ok.example", &endpoint, flag).is_ok();
            let in_config = {
                let mut cfg = AgentConfig::new_for_join("https://ok.example");
                cfg.ingress_endpoint = endpoint.clone();
                cfg.allow_insecure_transport = Some(flag);
                cfg.check_run_transport().is_ok()
            };
            assert_eq!(as_endpoint, got, "pair, endpoint slot");
            // an EMPTY ingress endpoint is legal (the stream then uses `endpoint`): not a slot row
            if !endpoint.is_empty() {
                assert_eq!(as_ingress, got, "pair, ingress slot");
                assert_eq!(in_config, got, "config, ingress slot");
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The refusal text names the key and never repeats the endpoint, user information included.
#[test]
fn a_refusal_never_echoes_the_endpoint_or_its_user_information() {
    for endpoint in [
        "http://tok3n-secret@h.example",
        "https://user:p4ss-secret@h.example",
        "http://very-distinct-host-4711.example",
        "ws://very-distinct-host-4711.example/path-secret",
        "very-distinct-host-4711.example/path-secret",
    ] {
        let err = check_run_endpoint("endpoint", endpoint, false)
            .err()
            .unwrap_or_default();
        assert!(
            err.is_empty() == endpoint.starts_with("https://"),
            "{endpoint}: {err}"
        );
        for leak in ["secret", "very-distinct-host-4711", "tok3n"] {
            assert!(!err.contains(leak), "{endpoint}: {err}");
        }
        let err = check_run_endpoint("endpoint", endpoint, true).err();
        if let Some(err) = err {
            for leak in ["secret", "very-distinct-host-4711", "tok3n"] {
                assert!(!err.contains(leak), "{endpoint} (flag): {err}");
            }
        }
    }
}

/// `is_https`: any case yes; near misses and multi-byte text no (and no panic on a char boundary).
#[test]
fn is_https_is_exact_about_the_scheme() {
    for yes in ["https://h", "HTTPS://h", "HtTpS://h", "https://"] {
        assert!(is_https(yes), "{yes}");
    }
    for no in [
        "http://h",
        "https:/h",
        "https//h",
        "xhttps://h",
        " https://h",
        "",
        "https",
        "\u{ff48}ttps://h",
        "https\u{200b}://h",
        "httpsé//",
        "ééééé",
        "\u{1f512}\u{1f512}\u{1f512}",
    ] {
        assert!(!is_https(no), "{no:?}");
    }
}

/// The flag is stored only when the operator gave it AND an endpoint really is plain http.
#[test]
fn the_persisted_flag_follows_the_flag_and_a_really_plain_endpoint() {
    let cases: [(&str, &str, bool, bool); 14] = [
        ("http://h.example", "", true, true),
        ("http://h.example", "", false, false),
        ("https://h.example", "", true, false),
        ("https://h.example", "https://i.example", true, false),
        ("https://h.example", "http://i.example", true, true),
        ("http://h.example", "https://i.example", true, true),
        ("HTTP://h.example", "", true, true),
        ("HTTPS://h.example", "", true, false),
        ("ws://h.example", "", true, false),
        ("h.example", "", true, false),
        ("", "", true, false),
        ("http://localhost", "", true, true),
        ("http://localhost", "", false, false),
        (" http://h.example", "", true, false),
    ];
    for (e, i, flag, want) in cases {
        assert_eq!(persisted_flag(e, i, flag), want, "{e:?} {i:?} {flag}");
    }
}

/// The config file: the key is always written, in the table root (not under a section), an old
/// file has none, a hand edit survives a load/save cycle, and unknown neighbours do not change it.
#[test]
fn the_flag_in_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    let mut cfg = AgentConfig::new_for_join("https://h.example");
    cfg.server_id = "s".to_string();
    cfg.save_to(&path).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("allow_insecure_transport = false"), "{text}");
    // hand edit: flip it, load, save, load again
    let flipped = text.replace(
        "allow_insecure_transport = false",
        "allow_insecure_transport = true",
    );
    std::fs::write(&path, &flipped).unwrap();
    let loaded = AgentConfig::load(path.to_str().unwrap()).unwrap();
    assert_eq!(loaded.allow_insecure_transport, Some(true));
    loaded.save_to(&path).unwrap();
    let again = AgentConfig::load(path.to_str().unwrap()).unwrap();
    assert_eq!(again.allow_insecure_transport, Some(true));
    // The key is written at the root, above the first table header of the file.
    let key_at = text.find("allow_insecure_transport").unwrap();
    let first_table = text.find("\n[").unwrap_or(text.len());
    assert!(key_at < first_table, "the key is inside a table: {text}");
    // QA-fix finding 3: the refusal message tells an operator where the key goes (top level,
    // before the first section); a line APPENDED to the file (`echo ... >> agent.toml`) lands
    // inside the last table and is ignored by serde (the loader WARNs: see the config tests).
    // The agent keeps what the top level says.
    let appended = format!("{text}\nallow_insecure_transport = true\n");
    std::fs::write(&path, &appended).unwrap();
    let c = AgentConfig::load(path.to_str().unwrap()).expect("an appended key is not an error");
    assert!(
        c.allow_insecure_transport == Some(false),
        "an appended key must not opt in"
    );
    // A second root-level key is a parse error, never a silent last-wins opt-in.
    let dup = format!("allow_insecure_transport = true\n{text}");
    std::fs::write(&path, &dup).unwrap();
    assert!(AgentConfig::load(path.to_str().unwrap()).is_err());
}

/// The TLS question of the case-insensitive fix: before it, `HTTPS://host` got NO tls config in
/// the builders. Was that a plaintext downgrade? This is the same channel without a tls config:
/// tonic refuses an https URI that has no TLS config (it does not speak plaintext to it), and the
/// listener never sees an HTTP/2 preface. So the old behaviour failed closed; the fix makes the
/// URL usable, it does not close a hole.
#[tokio::test]
async fn an_uppercase_https_url_without_a_tls_config_is_never_spoken_in_plaintext() {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    for scheme in ["https", "HTTPS", "HtTpS"] {
        let url = format!("{scheme}://127.0.0.1:{port}");
        let channel = tonic::transport::Channel::from_shared(url.clone())
            .unwrap()
            .connect_timeout(std::time::Duration::from_secs(2));
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), channel.connect())
            .await
            .expect("the connect attempt hung");
        assert!(result.is_err(), "{scheme}: connected without TLS");
    }
    // whatever reached the listener must not be a plaintext HTTP/2 preface
    while let Ok((mut s, _)) = listener.accept() {
        s.set_nonblocking(true).ok();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).unwrap_or(0);
        assert!(
            !buf[..n].starts_with(b"PRI * HTTP/2.0"),
            "plaintext HTTP/2 preface was sent"
        );
    }
}

/// Tripwire for the grep the ticket asked for: no production code decides on TLS by a case-sensitive
/// `starts_with("https`. (The three builders live in `grpc/stream.rs`, `grpc/client.rs`, `main.rs`;
/// `upgrade.rs` parses the URL with reqwest::Url, which lower-cases the scheme.)
#[test]
fn no_production_code_tests_the_scheme_by_a_case_sensitive_prefix() {
    for (name, src) in [
        ("grpc/stream.rs", include_str!("grpc/stream.rs")),
        ("grpc/client.rs", include_str!("grpc/client.rs")),
        ("upgrade.rs", include_str!("upgrade.rs")),
        ("config.rs", include_str!("config.rs")),
    ] {
        for needle in ["starts_with(\"https", "starts_with(\"http"] {
            assert!(
                !src.contains(needle),
                "{name}: a case-sensitive scheme prefix test"
            );
        }
    }
}
