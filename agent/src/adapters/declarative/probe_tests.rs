//! The `probe` source (VEZHA-208 S2): TCP connect, HTTP GET, DNS and TLS expiry checks against
//! stubs on the loopback.

use std::net::TcpListener;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::sources::probe::*;
use super::testkit::*;

const DNS_DEF: &str = r#"
schema = 1
id = "dnscheck"
name = "DNS check"
[source]
kind = "probe"
check = "dns"
[metrics.ok]
expr = "up"
[metrics.ms]
expr = "latency_ms"
[metrics.n]
expr = "answers"
"#;

const TLS_DEF: &str = r#"
schema = 1
id = "tlscheck"
name = "TLS check"
[source]
kind = "probe"
check = "tls"
[metrics.ok]
expr = "up"
[metrics.days]
expr = "days_until_expiry"
[metrics.ms]
expr = "latency_ms"
"#;

fn targets(rows: &str) -> String {
    format!("targets = [{rows}]")
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn a_tcp_probe_is_up_with_a_latency_when_the_port_accepts_and_down_without_one_when_it_does_not() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap();
    let closed = free_port();
    let c = collector(
        PROBE_TCP_DEF,
        &targets(&format!(
            "{{ name = \"db\", address = \"{open}\" }}, {{ name = \"gone\", address = \"127.0.0.1:{closed}\" }}"
        )),
    );
    let rows = run_once(&c);
    assert_eq!(
        value_of(&rows, "app.tcpcheck.up_check", "target=db"),
        Some(1.0)
    );
    assert!(value_of(&rows, "app.tcpcheck.connect_ms", "target=db").unwrap() >= 0.0);
    assert_eq!(
        value_of(&rows, "app.tcpcheck.up_check", "target=gone"),
        Some(0.0)
    );
    assert_eq!(
        value_of(&rows, "app.tcpcheck.connect_ms", "target=gone"),
        None,
        "no latency without an answer"
    );
    // the label is the configured name, never the address
    assert!(rows.iter().all(|r| !r.1.contains("127.0.0.1")), "{rows:?}");
    // the probe itself ran: up of the collector is 1 whatever the targets said
    assert_eq!(value_of(&rows, "app.tcpcheck.up", ""), Some(1.0));
}

#[test]
fn an_http_probe_checks_the_status_and_optionally_the_body() {
    let stub = Stub::start(|head| {
        if head.starts_with("GET /ok ") {
            http(200, "text/plain", "all systems nominal")
        } else if head.starts_with("GET /moved ") {
            http(301, "text/plain", "")
        } else {
            http(500, "text/plain", "broken")
        }
    });
    let t = |name: &str, path: &str, extra: &str| {
        format!(
            "{{ name = \"{name}\", address = \"{}\"{extra} }}",
            stub.url(path)
        )
    };
    let all = [
        t("ok", "/ok", ""),
        t("fail", "/fail", ""),
        t(
            "moved_ok",
            "/moved",
            ", expect_status = [\"301\", \"200-299\"]",
        ),
        t("moved_bad", "/moved", ""),
        t("fail_expected", "/fail", ", expect_status = [\"500\"]"),
        t("body_ok", "/ok", ", expect_body = \"nominal$\""),
        t("body_bad", "/ok", ", expect_body = \"^broken\""),
    ];
    let rows = run_once(&collector(
        PROBE_HTTP_DEF,
        &format!("series_budget = 100\n{}", targets(&all.join(","))),
    ));
    let up = |name: &str| value_of(&rows, "app.httpcheck.ok", &format!("target={name}"));
    assert_eq!(up("ok"), Some(1.0));
    assert_eq!(up("fail"), Some(0.0));
    assert_eq!(up("moved_ok"), Some(1.0));
    assert_eq!(up("moved_bad"), Some(0.0), "a 301 is not in 200-299");
    assert_eq!(up("fail_expected"), Some(1.0));
    assert_eq!(up("body_ok"), Some(1.0));
    assert_eq!(up("body_bad"), Some(0.0));
    assert_eq!(
        value_of(&rows, "app.httpcheck.code", "target=fail"),
        Some(500.0)
    );
    assert!(value_of(&rows, "app.httpcheck.ms", "target=ok").unwrap() >= 0.0);
}

#[test]
fn an_http_probe_does_not_follow_a_redirect_off_the_origin_and_reports_it_down() {
    let other = Stub::text("elsewhere");
    let to = other.url("/x");
    let stub = Stub::start(move |_| redirect(&to));
    let rows = run_once(&collector(
        PROBE_HTTP_DEF,
        &targets(&format!(
            "{{ name = \"r\", address = \"{}\" }}",
            stub.url("/")
        )),
    ));
    assert_eq!(value_of(&rows, "app.httpcheck.ok", "target=r"), Some(0.0));
    assert_eq!(
        value_of(&rows, "app.httpcheck.code", "target=r"),
        Some(302.0)
    );
    assert_eq!(other.hits(), 0);
}

#[test]
fn a_hung_target_costs_its_own_timeout_and_the_others_answer_at_once() {
    let hung = Stub::start(|_| Reply::Hang(Duration::from_secs(30)));
    let fine = Stub::text("fine");
    let c = collector(
        PROBE_HTTP_DEF,
        &format!(
            "interval_secs = 3\ntimeout_secs = 1\n{}",
            targets(&format!(
                "{{ name = \"hung\", address = \"{}\" }}, {{ name = \"fine\", address = \"{}\" }}",
                hung.url("/"),
                fine.url("/")
            ))
        ),
    );
    let started = Instant::now();
    let rows = run_once(&c);
    let took = started.elapsed();
    assert_eq!(
        value_of(&rows, "app.httpcheck.ok", "target=hung"),
        Some(0.0)
    );
    assert_eq!(
        value_of(&rows, "app.httpcheck.ok", "target=fine"),
        Some(1.0)
    );
    assert!(
        took < Duration::from_millis(2500),
        "the targets ran side by side: {took:?}"
    );
}

#[test]
fn many_targets_share_the_timeout_in_rounds() {
    // 32 hung targets: two rounds of 16, and each target gets half the timeout
    let hung = Stub::start(|_| Reply::Hang(Duration::from_secs(30)));
    let rows: Vec<String> = (0..32)
        .map(|i| format!("{{ name = \"t{i}\", address = \"{}\" }}", hung.url("/")))
        .collect();
    let c = collector(
        PROBE_HTTP_DEF,
        &format!(
            "interval_secs = 5\ntimeout_secs = 2\nseries_budget = 200\n{}",
            targets(&rows.join(","))
        ),
    );
    let started = Instant::now();
    let out = run_once(&c);
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(3500),
        "32 hung targets cost about the collector's timeout, not 32 times it: {took:?}"
    );
    assert_eq!(
        out.iter()
            .filter(|r| r.0 == "app.httpcheck.ok" && r.2 == 0.0)
            .count(),
        32
    );
}

#[test]
fn a_dns_probe_resolves_a_name_and_checks_the_expected_address() {
    let t = |extra: &str| {
        targets(&format!(
            "{{ name = \"lo\", address = \"localhost\"{extra} }}"
        ))
    };
    let rows = run_once(&collector(DNS_DEF, &t("")));
    assert_eq!(value_of(&rows, "app.dnscheck.ok", "target=lo"), Some(1.0));
    assert!(value_of(&rows, "app.dnscheck.n", "target=lo").unwrap() >= 1.0);
    let rows = run_once(&collector(DNS_DEF, &t(", expect_address = \"127.0.0.1\"")));
    assert_eq!(value_of(&rows, "app.dnscheck.ok", "target=lo"), Some(1.0));
    let rows = run_once(&collector(
        DNS_DEF,
        &t(", expect_address = \"203.0.113.77\""),
    ));
    assert_eq!(
        value_of(&rows, "app.dnscheck.ok", "target=lo"),
        Some(0.0),
        "the answer lacks the expected address"
    );
}

#[test]
fn a_name_that_does_not_resolve_is_down_within_the_timeout() {
    let c = collector(
        DNS_DEF,
        &format!(
            "interval_secs = 3\ntimeout_secs = 1\n{}",
            targets("{ name = \"x\", address = \"no-such-host.invalid\" }")
        ),
    );
    let started = Instant::now();
    let rows = run_once(&c);
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(value_of(&rows, "app.dnscheck.ok", "target=x"), Some(0.0));
}

#[test]
fn resolution_of_a_literal_address_needs_no_lookup_and_the_lookups_in_flight_are_capped() {
    let counter = Arc::new(AtomicUsize::new(0));
    let r = resolve("10.1.2.3", 80, Duration::from_millis(50), &counter).unwrap();
    assert_eq!(r[0].to_string(), "10.1.2.3:80");
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 0);
    let r = resolve("::1", 9, Duration::from_millis(50), &counter).unwrap();
    assert_eq!(r[0].port(), 9);
    // four lookups outstanding: a fifth is refused without a thread
    let busy = Arc::new(AtomicUsize::new(MAX_LOOKUPS_IN_FLIGHT));
    assert!(resolve("some.name.invalid", 80, Duration::from_secs(1), &busy).is_none());
    assert_eq!(
        busy.load(std::sync::atomic::Ordering::SeqCst),
        MAX_LOOKUPS_IN_FLIGHT,
        "the refused one left no mark"
    );
}

#[test]
fn the_certificate_expiry_is_read_from_a_der_certificate() {
    // garbage is no certificate
    assert_eq!(days_until_expiry(b"not a certificate"), None);
    assert_eq!(days_until_expiry(&[]), None);
    assert_eq!(days_until_expiry(&[0x30, 0x82, 0xff, 0xff]), None);
}

/// A TLS server made by the `openssl` of the machine (the test is skipped when there is none): a
/// self-signed certificate valid between two dates, and `s_server -www` answering HTTP over it.
#[cfg(unix)]
pub(super) mod tls_server {
    use std::process::{Child, Command, Stdio};

    pub struct Server {
        child: Child,
        pub port: u16,
        _dir: tempfile::TempDir,
    }

    pub fn start(not_before: &str, not_after: &str) -> Option<Server> {
        let dir = tempfile::tempdir().ok()?;
        let cert = dir.path().join("c.pem");
        let key = dir.path().join("k.pem");
        let made = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                "/CN=localhost",
            ])
            .args(["-not_before", not_before, "-not_after", not_after])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !made.success() {
            return None;
        }
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .ok()?
            .local_addr()
            .ok()?
            .port();
        let child = Command::new("openssl")
            .args(["s_server", "-accept", &port.to_string(), "-www", "-quiet"])
            .arg("-cert")
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let server = Server {
            child,
            port,
            _dir: dir,
        };
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Some(server);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        None
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// YYYYMMDDHHMMSSZ of a unix time (civil from days: no date library).
#[cfg(unix)]
pub(super) fn stamp(t: i64) -> String {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(unix)]
#[test]
fn a_tls_probe_measures_the_certificate_without_trusting_it() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // valid for 30 more days
    let Some(live) = tls_server::start(&stamp(now - 86_400), &stamp(now + 30 * 86_400)) else {
        eprintln!("skipped: no working `openssl` on this machine");
        return;
    };
    let c = collector(
        TLS_DEF,
        &targets(&format!(
            "{{ name = \"live\", address = \"https://localhost:{}/\" }}",
            live.port
        )),
    );
    let rows = run_once(&c);
    assert_eq!(
        value_of(&rows, "app.tlscheck.ok", "target=live"),
        Some(1.0),
        "{rows:?}"
    );
    let days = value_of(&rows, "app.tlscheck.days", "target=live").unwrap();
    assert!((29.5..=30.1).contains(&days), "{days}");
    // an expired certificate: the handshake still happens (nothing is trusted) and the days are negative
    let Some(expired) = tls_server::start(&stamp(now - 40 * 86_400), &stamp(now - 10 * 86_400))
    else {
        eprintln!("skipped: openssl cannot make an expired certificate");
        return;
    };
    let c = collector(
        TLS_DEF,
        &targets(&format!(
            "{{ name = \"old\", address = \"https://localhost:{}/\" }}",
            expired.port
        )),
    );
    let rows = run_once(&c);
    let days = value_of(&rows, "app.tlscheck.days", "target=old").unwrap();
    assert!((-10.1..=-9.9).contains(&days), "{days}");
    assert_eq!(value_of(&rows, "app.tlscheck.ok", "target=old"), Some(1.0));
}

#[test]
fn a_tls_probe_of_a_plain_http_port_or_a_closed_port_is_down() {
    let plain = Stub::text("plain http");
    let closed = free_port();
    let c = collector(
        TLS_DEF,
        &targets(&format!(
            "{{ name = \"plain\", address = \"https://127.0.0.1:{}/\" }}, {{ name = \"closed\", address = \"https://127.0.0.1:{closed}/\" }}",
            plain.addr.port()
        )),
    );
    let rows = run_once(&c);
    assert_eq!(
        value_of(&rows, "app.tlscheck.ok", "target=plain"),
        Some(0.0)
    );
    assert_eq!(
        value_of(&rows, "app.tlscheck.ok", "target=closed"),
        Some(0.0)
    );
    assert_eq!(value_of(&rows, "app.tlscheck.days", "target=plain"), None);
}

#[test]
fn a_tls_probe_target_must_be_https() {
    let e = try_plan(
        "i",
        TLS_DEF,
        &targets("{ name = \"a\", address = \"http://127.0.0.1:1/\" }"),
    )
    .and_then(|p| super::sources::build(&p).map(|_| ()))
    .unwrap_err();
    assert!(e.contains("https"), "{e}");
}

#[test]
fn the_results_each_check_offers() {
    use super::definition::ProbeCheck;
    assert_eq!(results(ProbeCheck::Tcp), &["up", "latency_ms"]);
    assert!(results(ProbeCheck::Http).contains(&"status_code"));
    assert!(results(ProbeCheck::Tls).contains(&"days_until_expiry"));
    assert!(results(ProbeCheck::Dns).contains(&"answers"));
}
