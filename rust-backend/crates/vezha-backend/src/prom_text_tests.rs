//! VEZHA-72: Prometheus text exposition escaping.
//!
//! Part 1 is pure (the helpers of `prom_text`, in every `cargo test`). Part 2 drives both
//! scrape routes over a database whose metric key, label keys, label values and server alias hold
//! a backslash, a double quote and a line feed, and checks the body with a small line grammar
//! (`exposition_samples`) instead of a snapshot: every non-comment line is
//! `name{label="value",...} number integer`, no line feed sits inside a quoted value, and the
//! escaped values decode back to what was stored.

use crate::prom_text::{
    escape_help, escape_label_value, exposed_metric_name, gauge_header, label_pair,
    sanitize_label_name, sanitize_metric_name,
};

// ---------------------------------------------------------------------------
// Part 1: the helpers
// ---------------------------------------------------------------------------

#[test]
fn a_label_value_escapes_backslash_quote_and_newline() {
    assert_eq!(escape_label_value(r"a\b"), r"a\\b");
    assert_eq!(escape_label_value(r#"say "hi""#), r#"say \"hi\""#);
    assert_eq!(escape_label_value("one\ntwo"), r"one\ntwo");
    // the order of the three does not matter: a backslash before a quote is two escapes
    assert_eq!(escape_label_value("\\\""), "\\\\\\\"");
    // a literal backslash followed by an `n` is not a newline
    assert_eq!(escape_label_value(r"\n"), r"\\n");
    assert_eq!(escape_label_value("\n"), r"\n");
}

#[test]
fn a_label_value_keeps_carriage_returns_unicode_and_the_empty_string() {
    // only the line feed ends a line in the format; the carriage return is kept as it is
    assert_eq!(escape_label_value("a\r\nb"), "a\r\\nb");
    assert_eq!(escape_label_value("a\rb"), "a\rb");
    assert_eq!(
        escape_label_value("żółć \u{1F980} 日本"),
        "żółć \u{1F980} 日本"
    );
    assert_eq!(escape_label_value(""), "");
    assert_eq!(escape_label_value("plain"), "plain");
    assert!(!escape_label_value("a\nb\r\nc\n").contains('\n'));
}

#[test]
fn help_text_escapes_backslash_and_newline_but_not_the_quote() {
    assert_eq!(escape_help(r"a\b"), r"a\\b");
    assert_eq!(escape_help("one\ntwo"), r"one\ntwo");
    assert_eq!(escape_help(r#"say "hi""#), r#"say "hi""#);
    assert_eq!(escape_help("a\r\nb"), "a\r\\nb");
    assert_eq!(escape_help("żółć"), "żółć");
    assert_eq!(escape_help(""), "");
}

#[test]
fn label_names_are_sanitised_to_the_label_grammar() {
    assert_eq!(sanitize_label_name("mount_point"), "mount_point");
    assert_eq!(sanitize_label_name("mount-point"), "mount_point");
    assert_eq!(sanitize_label_name("net.iface"), "net_iface");
    assert_eq!(sanitize_label_name("with space"), "with_space");
    assert_eq!(sanitize_label_name("9lives"), "_9lives");
    assert_eq!(sanitize_label_name("a9"), "a9");
    assert_eq!(sanitize_label_name("_x"), "_x");
    // no colon in a label name
    assert_eq!(sanitize_label_name("a:b"), "a_b");
    assert_eq!(sanitize_label_name("x\ny\"z\\"), "x_y_z_");
    // one underscore per character, not per byte
    assert_eq!(sanitize_label_name("żółw"), "___w");
    assert_eq!(sanitize_label_name("日本"), "__");
    assert_eq!(sanitize_label_name(""), "_");
    assert_eq!(sanitize_label_name("-"), "_");
}

#[test]
fn metric_names_are_sanitised_to_the_metric_grammar() {
    assert_eq!(sanitize_metric_name("vezha_cpu:total"), "vezha_cpu:total");
    assert_eq!(sanitize_metric_name("cpu.total"), "cpu_total");
    assert_eq!(sanitize_metric_name("disk/used-bytes"), "disk_used_bytes");
    assert_eq!(sanitize_metric_name("0day"), "_0day");
    assert_eq!(sanitize_metric_name(":rule"), ":rule");
    assert_eq!(sanitize_metric_name("a b\nc"), "a_b_c");
    assert_eq!(sanitize_metric_name(""), "_");
}

#[test]
fn an_exposed_metric_name_keeps_the_names_the_routes_always_wrote() {
    // what `replace(['.', '-', '/'], "_")` produced before: unchanged
    assert_eq!(exposed_metric_name("cpu.total"), "vezha_cpu_total");
    assert_eq!(
        exposed_metric_name("mem-used/bytes"),
        "vezha_mem_used_bytes"
    );
    // the prefix makes a digit-leading key a valid name without an extra underscore
    assert_eq!(exposed_metric_name("9"), "vezha_9");
    assert_eq!(exposed_metric_name(""), "vezha_");
    assert_eq!(exposed_metric_name("a b\"c\nd\\e"), "vezha_a_b_c_d_e");
}

#[test]
fn a_label_pair_sanitises_the_name_and_escapes_the_value() {
    assert_eq!(label_pair("server", "web-01"), r#"server="web-01""#);
    assert_eq!(label_pair("net.iface", "eth0"), r#"net_iface="eth0""#);
    assert_eq!(
        label_pair("path", "C:\\temp\n\"x\""),
        r#"path="C:\\temp\n\"x\"""#
    );
    assert_eq!(label_pair("", ""), r#"_="""#);
}

#[test]
fn the_help_line_never_echoes_the_raw_metric_key() {
    let header = gauge_header("vezha_x", "x\nHELP injected \\ \"q\"");
    assert_eq!(
        header,
        "# HELP vezha_x Vezha metric: x\\nHELP injected \\\\ \"q\"\n# TYPE vezha_x gauge\n"
    );
    assert_eq!(header.lines().count(), 2, "the key cannot add a line");
    assert_eq!(
        gauge_header("vezha_cpu_total", "cpu.total"),
        "# HELP vezha_cpu_total Vezha metric: cpu.total\n# TYPE vezha_cpu_total gauge\n"
    );
}

// ---------------------------------------------------------------------------
// Part 2: both routes over a database
// ---------------------------------------------------------------------------

/// One parsed sample line: metric name, `(label name, decoded label value)` in order.
type Sample = (String, Vec<(String, String)>);

fn is_name(text: &str, allow_colon: bool) -> bool {
    let mut chars = text.chars();
    let ok_first = |c: char| c.is_ascii_alphabetic() || c == '_' || (allow_colon && c == ':');
    let ok_rest = |c: char| c.is_ascii_alphanumeric() || c == '_' || (allow_colon && c == ':');
    matches!(chars.next(), Some(c) if ok_first(c)) && chars.all(ok_rest)
}

/// Is `text` (after a `# HELP name `) a well-formed escaped text: a backslash is followed by a
/// backslash or an `n`.
fn is_escaped_help(text: &str) -> bool {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && !matches!(chars.next(), Some('\\') | Some('n')) {
            return false;
        }
    }
    true
}

/// The line grammar of the text format 0.0.4 for the lines these routes write. Returns the
/// samples (labels decoded) or what is wrong with which line.
fn exposition_samples(body: &str) -> Result<Vec<Sample>, String> {
    if !body.ends_with('\n') {
        return Err("the body does not end with a line feed".to_string());
    }
    let mut samples = Vec::new();
    for (number, line) in body[..body.len() - 1].split('\n').enumerate() {
        let at = |what: &str| format!("line {}: {what}: {line:?}", number + 1);
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, text) = rest
                .split_once(' ')
                .ok_or_else(|| at("HELP without text"))?;
            if !is_name(name, true) || !is_escaped_help(text) {
                return Err(at("bad HELP line"));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest
                .split_once(' ')
                .ok_or_else(|| at("TYPE without kind"))?;
            if !is_name(name, true) || kind != "gauge" {
                return Err(at("bad TYPE line"));
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (name, rest) = line.split_once('{').ok_or_else(|| at("no label set"))?;
        if !is_name(name, true) {
            return Err(at("bad metric name"));
        }
        let chars: Vec<char> = rest.chars().collect();
        let mut i = 0;
        let mut labels = Vec::new();
        loop {
            let start = i;
            while i < chars.len() && chars[i] != '=' {
                i += 1;
            }
            let key: String = chars[start..i].iter().collect();
            if !is_name(&key, false) {
                return Err(at(&format!("bad label name {key:?}")));
            }
            if chars.get(i + 1) != Some(&'"') {
                return Err(at("label value is not quoted"));
            }
            i += 2;
            let mut value = String::new();
            loop {
                match chars.get(i) {
                    None => return Err(at("unterminated label value")),
                    Some('"') => {
                        i += 1;
                        break;
                    }
                    Some('\\') => {
                        match chars.get(i + 1) {
                            Some('\\') => value.push('\\'),
                            Some('"') => value.push('"'),
                            Some('n') => value.push('\n'),
                            _ => return Err(at("bad escape in a label value")),
                        }
                        i += 2;
                    }
                    Some(c) => {
                        value.push(*c);
                        i += 1;
                    }
                }
            }
            labels.push((key, value));
            match chars.get(i) {
                Some(',') => i += 1,
                Some('}') => {
                    i += 1;
                    break;
                }
                _ => return Err(at("expected , or } after a label value")),
            }
        }
        let tail: String = chars[i..].iter().collect();
        let mut parts = tail.split(' ');
        let (empty, value, timestamp, none) =
            (parts.next(), parts.next(), parts.next(), parts.next());
        if empty != Some("") || none.is_some() {
            return Err(at("expected ` value timestamp` after the label set"));
        }
        if value.and_then(|v| v.parse::<f64>().ok()).is_none()
            || timestamp.and_then(|t| t.parse::<i64>().ok()).is_none()
        {
            return Err(at("value or timestamp is not a number"));
        }
        samples.push((name.to_string(), labels));
    }
    Ok(samples)
}

#[test]
fn the_grammar_check_accepts_a_good_body_and_rejects_the_old_output() {
    let good = "# HELP vezha_a Vezha metric: a\\nb\n# TYPE vezha_a gauge\n\
                vezha_a{server=\"w\\\\x\\\"y\\nz\"} 1.5 1700000000000\n";
    let samples = exposition_samples(good).expect("valid");
    assert_eq!(samples[0].1[0].1, "w\\x\"y\nz");
    // a raw newline inside a quoted value (what the old output wrote) breaks the grammar
    assert!(exposition_samples("vezha_a{server=\"w\nz\"} 1 2\n").is_err());
    // a raw backslash before a letter is not an escape
    assert!(exposition_samples("vezha_a{server=\"C:\\temp\"} 1 2\n").is_err());
    // a label name outside the grammar
    assert!(exposition_samples("vezha_a{net.iface=\"x\"} 1 2\n").is_err());
    // a raw newline in HELP text is a stray line
    assert!(exposition_samples("# HELP vezha_a Vezha metric: a\nb\n").is_err());
}

mod over_http {
    use super::*;
    use crate::characterization::{Fixture, assert_clean_environment};
    use crate::cluster_fixture;
    use crate::connect_postgres;
    use crate::http_harness::{TestApp, TestRequest, next_client_ip};
    use crate::pg_test_harness::TestDb;
    use axum::http::StatusCode;

    const METRIC_KEY: &str = "evil.key\nwith-newline\\and \"quote\"";
    const LABELS_JSON: &str = r#"{"path":"C:\\temp\nline2","quote":"say \"hi\"","bad-key.1":"dash and dot","9digit":"leading digit","with space":"space"}"#;
    const ALIAS: &str = "primary\\db \"x\"\nline2";

    struct World {
        app: TestApp,
        fixture: Fixture,
        // the databases live as long as the app (TestApp holds them)
    }

    async fn world() -> World {
        assert_clean_environment();
        let business = TestDb::create()
            .await
            .expect("create the business database");
        let fixture = cluster_fixture::seed(&business).await;
        let metrics = TestDb::create_empty()
            .await
            .expect("create the metrics stand-in");
        cluster_fixture::seed_metrics(&metrics, &fixture).await;

        let biz = connect_postgres(business.url(), "vezha72-business")
            .await
            .expect("connect to the business database");
        let db_server = fixture.id("db_server_id");
        biz.execute(
            "UPDATE servers SET alias = $2 WHERE id = $1",
            &[&db_server, &ALIAS],
        )
        .await
        .expect("give the server a hostile alias");

        let met = connect_postgres(metrics.url(), "vezha72-metrics")
            .await
            .expect("connect to the metrics stand-in");
        let sid = db_server.to_string();
        met.execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, labels_json) \
             VALUES ($1, $2, 2.5, $3)",
            &[&sid, &METRIC_KEY, &LABELS_JSON],
        )
        .await
        .expect("plant the hostile sample");

        let app = TestApp::builder()
            .database(business)
            .metrics_database(metrics)
            .build()
            .await;
        World { app, fixture }
    }

    async fn scrape(world: &World, path: &str) -> String {
        let token = world
            .app
            .stub
            .mint(&world.fixture.auth.platform_admin.token_spec().admin());
        let response = world
            .app
            .fetch(
                TestRequest::new("GET", path)
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{path}: {}",
            response.text()
        );
        assert_eq!(
            response.header("content-type"),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        response.text()
    }

    fn label<'a>(labels: &'a [(String, String)], name: &str) -> Option<&'a str> {
        labels
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The assertions both routes share.
    fn check_hostile_sample(body: &str, db_server: &str) {
        let samples = exposition_samples(body).unwrap_or_else(|e| panic!("{e}\n{body}"));

        // HELP: the key is escaped and the exposed name is a valid identifier
        let help = body
            .lines()
            .find(|l| l.starts_with("# HELP vezha_evil_key_with_newline"))
            .unwrap_or_else(|| panic!("no HELP line for the hostile key\n{body}"));
        assert_eq!(
            help,
            "# HELP vezha_evil_key_with_newline_and__quote_ Vezha metric: \
             evil.key\\nwith-newline\\\\and \"quote\""
        );

        let hostile: Vec<&Sample> = samples
            .iter()
            .filter(|(name, _)| name == "vezha_evil_key_with_newline_and__quote_")
            .collect();
        assert_eq!(hostile.len(), 1, "one sample\n{body}");
        let labels = &hostile[0].1;
        assert_eq!(label(labels, "server_id"), Some(db_server));
        assert_eq!(label(labels, "server"), Some(ALIAS));
        assert_eq!(label(labels, "cluster"), Some("fixture-cluster"));
        assert_eq!(label(labels, "path"), Some("C:\\temp\nline2"));
        assert_eq!(label(labels, "quote"), Some("say \"hi\""));
        assert_eq!(label(labels, "bad_key_1"), Some("dash and dot"));
        assert_eq!(label(labels, "_9digit"), Some("leading digit"));
        assert_eq!(label(labels, "with_space"), Some("space"));
        assert_eq!(labels.len(), 8, "{labels:?}");

        // the plain seeded metric is written exactly as before
        let cpu: Vec<&Sample> = samples
            .iter()
            .filter(|(name, _)| name == "vezha_cpu_total")
            .collect();
        assert!(!cpu.is_empty(), "the seeded cpu.total samples\n{body}");
        assert!(
            body.contains(
                "# HELP vezha_cpu_total Vezha metric: cpu.total\n# TYPE vezha_cpu_total gauge\n"
            ),
            "{body}"
        );
        // no line of the body starts with anything but a sample or a comment of ours: the
        // newline in the key and in the label values did not start a line of their own
        for line in body.lines() {
            assert!(
                line.starts_with("# HELP vezha_")
                    || line.starts_with("# TYPE vezha_")
                    || line.starts_with("vezha_"),
                "stray line {line:?}\n{body}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn the_user_route_writes_a_valid_exposition_for_hostile_keys_and_labels() {
        let world = world().await;
        let user = world.fixture.id("user_id");
        let body = scrape(&world, &format!("/api/prometheus/user/{user}")).await;
        check_hostile_sample(&body, &world.fixture.id("db_server_id").to_string());
    }

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn the_server_route_writes_a_valid_exposition_for_hostile_keys_and_labels() {
        let world = world().await;
        let db_server = world.fixture.id("db_server_id");
        let body = scrape(&world, &format!("/api/prometheus/server/{db_server}")).await;
        check_hostile_sample(&body, &db_server.to_string());
    }
}
