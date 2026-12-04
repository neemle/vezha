//! The `openmetrics` source and the HTTP client under it (VEZHA-208 S2): the mapping of an exposition
//! into points, and the behaviour against stub servers on the loopback: timeouts, caps, redirects,
//! credentials, hostile answers.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::scrape::ScrapeSource;
use super::testkit::*;

const BODY: &str = "\
# HELP room_temperature Temperature of a room.
# TYPE room_temperature gauge
room_temperature{room=\"kitchen\",floor=\"1\"} 21.5
room_temperature{room=\"cellar\",floor=\"0\"} 12
# TYPE http_requests_total counter
http_requests_total{code=\"200\",method=\"get\"} 100
http_requests_total{code=\"200\",method=\"post\"} 50
http_requests_total{code=\"500\",method=\"get\"} 3
";

fn source(binding: &str) -> ScrapeSource {
    ScrapeSource::new(&plan(SCRAPE_DEF, binding)).unwrap()
}

fn mapped(src: &ScrapeSource, body: &str, now: Instant) -> Vec<(String, String, f64)> {
    let mut em = Emitter::new("app1", "inst", 50);
    src.map(body.as_bytes(), &mut em, now).unwrap();
    let mut rows: Vec<_> = em.into_points().iter().map(row).collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    rows
}

const T: &str = "target = \"http://127.0.0.1:1/metrics\"";

#[test]
fn a_family_is_mapped_under_the_definitions_key_with_its_allow_listed_labels() {
    let rows = mapped(&source(T), BODY, Instant::now());
    // `floor` is not in the allow-list of `temp`: dropped; the keys are app.<definition>.<metric>
    assert_eq!(value_of(&rows, "app.app1.temp", "room=kitchen"), Some(21.5));
    assert_eq!(value_of(&rows, "app.app1.temp", "room=cellar"), Some(12.0));
    assert!(rows.iter().all(|r| r.1.contains("instance=inst")));
    assert!(rows.iter().all(|r| !r.1.contains("floor=")));
    // the rate has no value at the first reading
    assert!(rows.iter().all(|r| r.0 != "app.app1.reqs_per_s"));
}

#[test]
fn a_rate_is_the_change_of_the_counter_per_second_with_collapsed_series_summed() {
    let src = source(T);
    let t0 = Instant::now();
    mapped(&src, BODY, t0);
    // the post and get series of code=200 fall together (the allow-list is [code]): 150 -> 210
    let later = BODY
        .replace(
            "code=\"200\",method=\"get\"} 100",
            "code=\"200\",method=\"get\"} 130",
        )
        .replace(
            "code=\"200\",method=\"post\"} 50",
            "code=\"200\",method=\"post\"} 80",
        );
    let rows = mapped(&src, &later, t0 + Duration::from_secs(10));
    assert_eq!(
        value_of(&rows, "app.app1.reqs_per_s", "code=200"),
        Some(6.0)
    );
    assert_eq!(
        value_of(&rows, "app.app1.reqs_per_s", "code=500"),
        Some(0.0)
    );
    // the target restarted: the counter fell: no rate for that run, then the rate resumes
    let reset = BODY.replace("} 100", "} 4").replace("} 50", "} 1");
    let rows = mapped(&src, &reset, t0 + Duration::from_secs(20));
    assert_eq!(value_of(&rows, "app.app1.reqs_per_s", "code=200"), None);
    let after = reset.replace("} 4", "} 14").replace("} 1\n", "} 11\n");
    let rows = mapped(&src, &after, t0 + Duration::from_secs(30));
    assert_eq!(
        value_of(&rows, "app.app1.reqs_per_s", "code=200"),
        Some(2.0)
    );
}

#[test]
fn aggregate_counter_and_histogram_parts_are_read_as_defined() {
    let def = r#"
schema = 1
id = "h"
name = "H"
[source]
kind = "openmetrics"
[metrics.lat_count]
kind = "counter"
expr = "lat_seconds::count"
[metrics.lat_sum]
expr = "lat_seconds::sum"
[metrics.lat_buckets]
expr = "lat_seconds::bucket"
[metrics.q]
expr = "rpc_seconds::quantile"
[metrics.only_get]
expr = 'reqs_total{method="get"}'
aggregate = "max"
[metrics.avg_all]
expr = 'reqs_total'
aggregate = "avg"
[metrics.no_hist_value]
expr = "lat_seconds"
"#;
    let body = "\
# TYPE lat_seconds histogram
lat_seconds_bucket{le=\"0.1\"} 4
lat_seconds_bucket{le=\"+Inf\"} 10
lat_seconds_sum 3.5
lat_seconds_count 10
# TYPE rpc_seconds summary
rpc_seconds{quantile=\"0.99\"} 0.9
rpc_seconds_sum 1
rpc_seconds_count 2
# TYPE reqs_total counter
reqs_total{method=\"get\"} 8
reqs_total{method=\"post\"} 2
";
    let src = ScrapeSource::new(&plan(def, T)).unwrap();
    let mut em = Emitter::new("h", "inst", 50);
    src.map(body.as_bytes(), &mut em, Instant::now()).unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.h.lat_count", ""), Some(10.0));
    assert_eq!(value_of(&rows, "app.h.lat_sum", ""), Some(3.5));
    assert_eq!(value_of(&rows, "app.h.lat_buckets", "le=0.1"), Some(4.0));
    assert_eq!(value_of(&rows, "app.h.lat_buckets", "le=+Inf"), Some(10.0));
    assert_eq!(value_of(&rows, "app.h.q", "quantile=0.99"), Some(0.9));
    assert_eq!(value_of(&rows, "app.h.only_get", ""), Some(8.0));
    assert_eq!(value_of(&rows, "app.h.avg_all", ""), Some(5.0));
    assert_eq!(
        value_of(&rows, "app.h.no_hist_value", ""),
        None,
        "a histogram has no plain value"
    );
}

#[test]
fn nan_and_infinite_values_are_dropped_and_the_rest_goes_on() {
    let body = "# TYPE room_temperature gauge\nroom_temperature{room=\"a\"} NaN\nroom_temperature{room=\"b\"} +Inf\nroom_temperature{room=\"c\"} 5\n";
    let src = source(T);
    let mut em = Emitter::new("app1", "inst", 50);
    src.map(body.as_bytes(), &mut em, Instant::now()).unwrap();
    assert_eq!(em.invalid, 2);
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(value_of(&rows, "app.app1.temp", "room=c"), Some(5.0));
}

#[test]
fn escaped_and_unicode_label_values_arrive_sanitised() {
    let body = "room_temperature{room=\"line\\nbreak \\\"q\\\" \\\\ ünï 日本\"} 1\nroom_temperature{room=\"\"} 2\n";
    let rows = mapped(&source(T), body, Instant::now());
    assert!(
        rows.iter()
            .any(|r| r.1.contains("room=line_break \"q\" \\ ünï 日本")),
        "{rows:?}"
    );
    assert_eq!(value_of(&rows, "app.app1.temp", "room="), Some(2.0));
}

#[test]
fn text_that_is_not_an_exposition_is_a_parse_failure_not_zero_points() {
    let src = source(T);
    let mut em = Emitter::new("app1", "inst", 50);
    for body in [
        "<html><body>Not found</body></html>",
        "{\"json\": true}",
        "\u{0}\u{1}\u{2}binary",
    ] {
        assert!(
            src.map(body.as_bytes(), &mut em, Instant::now()).is_err(),
            "{body}"
        );
    }
    // an empty body, comments only, and a body of unknown families are fine: nothing to emit
    for body in [
        "",
        "\n\n",
        "# HELP x y\n# TYPE x gauge\n",
        "other_family 1\n",
    ] {
        assert!(
            src.map(body.as_bytes(), &mut em, Instant::now()).is_ok(),
            "{body:?}"
        );
    }
    assert_eq!(em.len(), 0);
}

#[test]
fn a_huge_or_truncated_or_binary_body_never_panics_and_stays_bounded() {
    let src = source(T);
    let mut hostile: Vec<Vec<u8>> = vec![
        vec![0xff; 100_000],
        format!("room_temperature{{room=\"{}\"}} 1\n", "x".repeat(2_000_000)).into_bytes(),
        "room_temperature{room=\"a\"} 1\n"
            .repeat(200_000)
            .into_bytes(),
        "room_temperature{".repeat(50_000).into_bytes(),
        (0..=255u8).cycle().take(300_000).collect(),
    ];
    let valid = BODY.as_bytes();
    for cut in 0..valid.len() {
        hostile.push(valid[..cut].to_vec());
    }
    for body in hostile {
        let mut em = Emitter::new("app1", "inst", 50);
        let _ = src.map(&body, &mut em, Instant::now());
        assert!(em.len() <= 50, "the budget bounds what a body can make");
    }
}

#[test]
fn the_series_budget_caps_what_a_scrape_emits_and_the_overflow_is_reported() {
    let many: String = (0..1000)
        .map(|i| format!("room_temperature{{room=\"r{i}\"}} {i}\n"))
        .collect();
    let stub = Stub::start(move |_| http(200, "text/plain", &many));
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"{}\"\nseries_budget = 5", stub.url("/metrics")),
    );
    let rows = run_once(&c);
    let temps = rows.iter().filter(|r| r.0 == "app.app1.temp").count();
    assert_eq!(temps, 5, "the budget");
    assert_eq!(value_of(&rows, "app.app1.dropped_series", ""), Some(995.0));
    assert_eq!(value_of(&rows, "app.app1.up", ""), Some(1.0));
    assert!(rows.len() <= 5 + 3);
}

#[test]
fn a_run_reports_up_and_its_duration_and_the_series_come_from_the_stub() {
    let stub = Stub::text(BODY);
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"{}\"", stub.url("/metrics")),
    );
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.app1.up", ""), Some(1.0));
    assert!(value_of(&rows, "app.app1.collect_ms", "").unwrap() >= 0.0);
    assert_eq!(value_of(&rows, "app.app1.temp", "room=kitchen"), Some(21.5));
    assert!(
        stub.last_request().starts_with("GET /metrics HTTP/1.1"),
        "{}",
        stub.last_request()
    );
}

#[test]
fn a_bare_origin_in_the_target_gets_the_definitions_default_path() {
    let stub = Stub::text(BODY);
    let c = collector(SCRAPE_DEF, &format!("target = \"http://{}\"", stub.addr));
    run_once(&c);
    assert!(
        stub.last_request().starts_with("GET /metrics "),
        "{}",
        stub.last_request()
    );
}

// ── the network under hostile targets ────────────────────────────────────────────────────────────

#[test]
fn a_status_other_than_2xx_is_a_failed_run_with_no_points_of_the_body() {
    let stub = Stub::start(|_| http(503, "text/plain", "room_temperature{room=\"a\"} 1\n"));
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"{}\"", stub.url("/metrics")),
    );
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.app1.up", ""), Some(0.0));
    assert_eq!(rows.iter().filter(|r| r.0 == "app.app1.temp").count(), 0);
}

#[test]
fn a_refused_connection_is_a_failed_run() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"http://127.0.0.1:{port}/metrics\""),
    );
    assert_eq!(value_of(&run_once(&c), "app.app1.up", ""), Some(0.0));
}

#[test]
fn a_target_that_hangs_costs_the_timeout_and_no_more() {
    let stub = Stub::start(|_| Reply::Hang(Duration::from_secs(30)));
    let c = collector(
        SCRAPE_DEF,
        &format!(
            "target = \"{}\"\ninterval_secs = 2\ntimeout_secs = 1",
            stub.url("/metrics")
        ),
    );
    let started = Instant::now();
    let rows = run_once(&c);
    let took = started.elapsed();
    assert_eq!(value_of(&rows, "app.app1.up", ""), Some(0.0));
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_millis(2500),
        "{took:?}"
    );
}

#[test]
fn a_target_that_answers_without_end_is_cut_at_the_cap() {
    let stub = Stub::start(|_| {
        Reply::Endless(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec())
    });
    let c = collector(
        SCRAPE_DEF,
        &format!(
            "target = \"{}\"\nmax_response_bytes = 4096\ntimeout_secs = 5",
            stub.url("/metrics")
        ),
    );
    let started = Instant::now();
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.app1.up", ""), Some(0.0));
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the cap ends it long before the timeout"
    );
}

#[test]
fn a_body_of_exactly_the_cap_is_taken_and_one_byte_more_is_not() {
    // an exposition of exactly n bytes: one sample line and a comment as padding; the answer has no
    // Content-Length (it ends with the connection), so only the counting of the bytes can stop it
    let sample = "room_temperature{room=\"a\"} 1\n";
    for (n, up) in [(1024usize, 1.0), (1025, 0.0)] {
        let body = format!("{sample}#{}\n", "x".repeat(n - sample.len() - 2));
        assert_eq!(body.len(), n);
        let stub = Stub::start(move |_| {
            Reply::Bytes(format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}").into_bytes())
        });
        let c = collector(
            SCRAPE_DEF,
            &format!(
                "target = \"{}\"\nmax_response_bytes = 1024",
                stub.url("/metrics")
            ),
        );
        assert_eq!(
            value_of(&run_once(&c), "app.app1.up", ""),
            Some(up),
            "{n} bytes"
        );
    }
}

#[test]
fn a_content_length_over_the_cap_is_refused_before_the_body_is_read() {
    let stub = Stub::start(|_| {
        Reply::Bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\nroom_temperature 1\n".to_vec())
    });
    let c = collector(
        SCRAPE_DEF,
        &format!(
            "target = \"{}\"\nmax_response_bytes = 4096",
            stub.url("/metrics")
        ),
    );
    assert_eq!(value_of(&run_once(&c), "app.app1.up", ""), Some(0.0));
}

#[test]
fn a_garbage_answer_is_a_failed_run() {
    for bytes in [
        &b"not http at all"[..],
        b"HTTP/1.1 200",
        b"\xff\xfe\xfd",
        b"",
    ] {
        let payload = bytes.to_vec();
        let stub = Stub::start(move |_| Reply::Bytes(payload.clone()));
        let c = collector(
            SCRAPE_DEF,
            &format!("target = \"{}\"", stub.url("/metrics")),
        );
        assert_eq!(
            value_of(&run_once(&c), "app.app1.up", ""),
            Some(0.0),
            "{bytes:?}"
        );
    }
}

#[test]
fn a_redirect_to_another_host_is_not_followed() {
    let other = Stub::text(BODY);
    let target = other.url("/stolen");
    let stub = Stub::start(move |_| redirect(&target));
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"{}\"", stub.url("/metrics")),
    );
    let rows = run_once(&c);
    assert_eq!(
        value_of(&rows, "app.app1.up", ""),
        Some(0.0),
        "the 302 is a failure, not a hop"
    );
    assert_eq!(other.hits(), 0, "the other host was never asked");
    assert_eq!(stub.hits(), 1);
}

#[test]
fn a_redirect_to_the_same_origin_is_followed_but_not_without_end() {
    // /a -> /b -> the metrics
    let stub = Stub::start(|head| {
        if head.starts_with("GET /a ") {
            redirect("/b")
        } else {
            http(200, "text/plain", BODY)
        }
    });
    let c = collector(SCRAPE_DEF, &format!("target = \"{}\"", stub.url("/a")));
    assert_eq!(value_of(&run_once(&c), "app.app1.up", ""), Some(1.0));
    // a loop: every request is redirected to itself; the hops are bounded
    let looped = Stub::start(|_| redirect("/loop"));
    let c = collector(SCRAPE_DEF, &format!("target = \"{}\"", looped.url("/loop")));
    assert_eq!(value_of(&run_once(&c), "app.app1.up", ""), Some(0.0));
    assert!(
        looped.hits() <= 5,
        "at most the first request and three hops: {}",
        looped.hits()
    );
}

#[test]
fn a_redirect_to_the_same_host_on_another_port_is_not_followed() {
    let other = Stub::text(BODY);
    let target = other.url("/m");
    let stub = Stub::start(move |_| redirect(&target));
    // both are 127.0.0.1: only the port differs, and that is another origin
    let c = collector(SCRAPE_DEF, &format!("target = \"{}\"", stub.url("/m")));
    assert_eq!(value_of(&run_once(&c), "app.app1.up", ""), Some(0.0));
    assert_eq!(other.hits(), 0);
}

// ── credentials ──────────────────────────────────────────────────────────────────────────────────

fn secret_file(dir: &tempfile::TempDir, name: &str, content: &str) -> String {
    let p = dir.path().join(name);
    write_secret(&p, content.as_bytes());
    p.to_string_lossy().to_string()
}

#[test]
fn a_bearer_token_from_a_file_is_sent_as_a_header_and_re_read_every_run() {
    let dir = tempfile::tempdir().unwrap();
    let file = secret_file(&dir, "tok", "tok-ONE\n");
    let stub = Stub::text(BODY);
    let c = collector(
        SCRAPE_DEF,
        &format!(
            "target = \"{}\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}",
            stub.url("/metrics"),
            file.replace('\\', "/")
        ),
    );
    run_once(&c);
    // (header names go out in lower case; compare without case)
    let sent = |stub: &Stub| stub.last_request().to_ascii_lowercase();
    assert!(
        sent(&stub).contains("authorization: bearer tok-one"),
        "{}",
        stub.last_request()
    );
    // the file is rotated: the next run sends the new token
    write_secret(std::path::Path::new(&file), b"tok-TWO");
    run_once(&c);
    assert!(
        sent(&stub).contains("authorization: bearer tok-two"),
        "{}",
        stub.last_request()
    );
}

#[test]
fn basic_auth_sends_the_user_and_the_password_from_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = secret_file(&dir, "pw", "pa55\n");
    let stub = Stub::text(BODY);
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"{}\"\nauth = {{ kind = \"basic\", username = \"scraper\", password_file = \"{}\" }}", stub.url("/metrics"), file.replace('\\', "/")),
    );
    run_once(&c);
    // base64("scraper:pa55")
    assert!(
        stub.last_request()
            .to_ascii_lowercase()
            .contains("authorization: basic c2nyyxblcjpwytu1"),
        "{}",
        stub.last_request()
    );
}

#[test]
fn a_missing_or_bad_secret_file_fails_the_run_and_nothing_is_sent() {
    let stub = Stub::text(BODY);
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [("empty", ""), ("multi", "a\nb"), ("bin", "\u{0}\u{1}")] {
        let file = secret_file(&dir, name, content);
        let c = collector(
            SCRAPE_DEF,
            &format!(
                "target = \"{}\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}",
                stub.url("/metrics"),
                file.replace('\\', "/")
            ),
        );
        assert_eq!(
            value_of(&run_once(&c), "app.app1.up", ""),
            Some(0.0),
            "{name}"
        );
    }
    // absolute on every platform: `/nonexistent/token` has no drive letter, so it is relative on Windows
    let missing = dir.path().join("nonexistent").join("token");
    let c = collector(
        SCRAPE_DEF,
        &format!(
            "target = \"{}\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}",
            stub.url("/metrics"),
            missing.to_string_lossy().replace('\\', "/")
        ),
    );
    assert_eq!(value_of(&run_once(&c), "app.app1.up", ""), Some(0.0));
    assert_eq!(
        stub.hits(),
        0,
        "no request went out without its credentials"
    );
}

#[test]
fn no_secret_reaches_a_log_or_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let file = secret_file(&dir, "tok", "SUPER-SECRET-TOKEN-VALUE\n");
    let pw = secret_file(&dir, "pw", "SUPER-SECRET-PASSWORD\n");
    // TRACE: what the libraries under the collector would log if an operator asked for it
    let (_guard, logs) = capture_logs_at(tracing::Level::TRACE);
    let down = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    for binding in [
        // a dead target with a bearer token
        format!("target = \"http://127.0.0.1:{down}/metrics\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}", file.replace('\\', "/")),
        // a dead target with basic credentials
        format!("target = \"http://127.0.0.1:{down}/metrics\"\nauth = {{ kind = \"basic\", username = \"scraper-user\", password_file = \"{}\" }}", pw.replace('\\', "/")),
    ] {
        let c = collector(SCRAPE_DEF, &binding);
        run_once(&c);
    }
    // a server that answers with the secret in its body and in a header
    let echo = Stub::start(|head| http(500, "text/plain", &format!("echo: {head}")));
    let c = collector(
        SCRAPE_DEF,
        &format!(
            "target = \"{}\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}",
            echo.url("/metrics"),
            file.replace('\\', "/")
        ),
    );
    run_once(&c);
    let text = logs.text();
    // not at TRACE either, where the libraries talk (an absence: what is logged at INFO is read below)
    for secret in ["SUPER-SECRET-TOKEN-VALUE", "SUPER-SECRET-PASSWORD"] {
        assert!(!text.contains(secret), "{secret} in the log: {text}");
    }
    // and at the level of a default agent the log names the class and the collector, not the target
    // or any credential
    drop(_guard);
    let (_guard, info) = capture_logs();
    run_once(&collector(
        SCRAPE_DEF,
        &format!("target = \"http://127.0.0.1:{down}/metrics\"\nauth = {{ kind = \"basic\", username = \"scraper-user\", password_file = \"{}\" }}", pw.replace('\\', "/")),
    ));
    let text = info.text();
    assert!(
        text.contains("app.inst") && text.contains("connect"),
        "{text}"
    );
    for hidden in [
        format!("127.0.0.1:{down}"),
        "scraper-user".to_string(),
        "SUPER-SECRET".to_string(),
        "Basic".to_string(),
        "authorization".to_string(),
    ] {
        assert!(!text.contains(&hidden), "{hidden} in the log: {text}");
    }
}

#[test]
fn a_failure_is_logged_once_by_class_and_a_recovery_once() {
    let (_guard, logs) = capture_logs();
    let flip = Arc::new(AtomicU64::new(0));
    let f = Arc::clone(&flip);
    let stub = Stub::start(move |_| {
        if f.load(Ordering::SeqCst) == 0 {
            http(500, "text/plain", "x")
        } else {
            http(200, "text/plain", BODY)
        }
    });
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"{}\"", stub.url("/metrics")),
    );
    for _ in 0..4 {
        run_once(&c);
    }
    assert_eq!(
        logs.text().matches("run failed").count(),
        1,
        "{}",
        logs.text()
    );
    flip.store(1, Ordering::SeqCst);
    for _ in 0..3 {
        run_once(&c);
    }
    assert_eq!(
        logs.text().matches("recovered").count(),
        1,
        "{}",
        logs.text()
    );
}

#[test]
fn the_client_is_pinned_not_to_use_the_environment_proxy() {
    // a text pin: the environment is process-wide, a test must not change it
    let net = include_str!("net.rs");
    assert!(net.contains(".no_proxy()"));
    assert!(net.contains("redirect::Policy::custom"));
    assert!(net.contains("danger_accept_invalid_certs") && net.contains("if req.insecure"));
}
