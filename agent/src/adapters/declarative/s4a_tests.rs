//! VEZHA-208 S4a: the `http_text` and `tcp_text` sources on the loopback (stub servers), the catalog
//! definitions over their sample answers, the S2 QA queue (F-8 the bounded name lookup, F-9 the mode and
//! owner of credential files, F-10 the statsd packet budget, F-13 the statsd bind retry), and the refusal
//! of every way a definition could run a program.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use super::catalog::BUILTIN;
use super::definition::Definition;
use super::emit::Emitter;
use super::loader;
use super::net::{self, Lookups, NetError, Request};
use super::sources::http_text::HttpTextSource;
use super::sources::statsd::*;
use super::sources::tcp_text::{self, TcpTextSource};
use super::sources::{Source, SourceError};
use super::testkit::*;
use super::text_tests::{haproxy_csv, APACHE, MEMCACHED, NGINX, PHP_FPM, REDIS};
use crate::ports::collector::{CollectCtx, Collector};
use crate::ports::config::ConfigStore;

/// A bound on a test that has gone wrong, never a measure of how long something takes.
const EVENT: Duration = Duration::from_secs(120);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The ids of the six definitions of S4a, whose fixtures (sample answers through the real collector) are
/// in this file; the catalog's own list of fixtures names them through this (catalog_tests.rs).
pub(super) const TEXT_FIXTURES: [&str; 6] = [
    "apache_status",
    "haproxy_stats",
    "memcached_stats",
    "nginx_status",
    "php_fpm_status",
    "redis_info",
];

fn builtin(id: &str) -> &'static str {
    BUILTIN
        .iter()
        .find(|(i, _)| *i == id)
        .unwrap_or_else(|| panic!("no built-in definition {id}"))
        .1
}

const TEXT_DEF: &str = r#"
schema = 1
id = "textapp"
name = "Text app"
interval_secs = 10
series_budget = 50

[source]
kind = "http_text"
default_path = "/status"

[metrics.conns]
unit = "connections"
expr = "kv Active connections"
"#;

const TCP_DEF: &str = r#"
schema = 1
id = "tcpapp"
name = "Tcp app"
interval_secs = 10
series_budget = 50

[source]
kind = "tcp_text"
command = "INFO\r\nQUIT\r\n"
login = "redis_auth"

[metrics.clients]
unit = "clients"
expr = "kv connected_clients"
"#;

/// One run of a source: the class of its failure, `""` for a success.
fn class_of(src: &dyn Source) -> &'static str {
    let mut em = Emitter::new("x", "inst", 50);
    match src.run(&mut em, Instant::now()) {
        Ok(()) => "",
        Err(SourceError(class)) => class,
    }
}

fn http_source(binding: &str) -> HttpTextSource {
    HttpTextSource::new(&plan(TEXT_DEF, binding)).unwrap()
}

fn tcp_source(binding: &str) -> TcpTextSource {
    TcpTextSource::new(&plan(TCP_DEF, binding)).unwrap()
}

/// An answer for `TEXT_DEF`.
const PAGE: &str = "Active connections: 5\n";

// ── http_text over a stub ────────────────────────────────────────────────────────────────────────

#[test]
fn an_http_text_collector_reads_a_page_through_the_real_client_and_asks_the_default_path() {
    let stub = Stub::text(NGINX);
    let c = collector(
        builtin("nginx_status"),
        &format!("target = \"{}\"", stub.url("")),
    );
    run_once(&c);
    std::thread::sleep(ms(20));
    let rows = run_once(&c);
    let key = |n: &str| format!("app.nginx_status.{n}");
    assert_eq!(value_of(&rows, &key("up"), ""), Some(1.0), "{rows:?}");
    assert_eq!(value_of(&rows, &key("connections_active"), ""), Some(291.0));
    assert_eq!(value_of(&rows, &key("connections_reading"), ""), Some(6.0));
    assert_eq!(
        value_of(&rows, &key("connections_writing"), ""),
        Some(179.0)
    );
    assert_eq!(
        value_of(&rows, &key("connections_waiting"), ""),
        Some(106.0)
    );
    assert!(
        value_of(&rows, &key("requests_per_s"), "").is_some(),
        "the second run has a rate"
    );
    let head = stub.last_request();
    assert!(head.starts_with("GET /basic_status HTTP/1.1"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("accept: text/plain"),
        "{head}"
    );
    // a path of the operator's own wins over the definition's default, and a query is kept (Apache's ?auto)
    let stub = Stub::text(APACHE);
    let c = collector(
        builtin("apache_status"),
        &format!("target = \"{}\"", stub.url("")),
    );
    run_once(&c);
    assert!(
        stub.last_request()
            .starts_with("GET /server-status?auto HTTP/1.1"),
        "{}",
        stub.last_request()
    );
    let c = collector(
        builtin("apache_status"),
        &format!("target = \"{}\"", stub.url("/my-status?auto")),
    );
    run_once(&c);
    assert!(stub
        .last_request()
        .starts_with("GET /my-status?auto HTTP/1.1"));
    // HAProxy's `;csv`
    let csv = haproxy_csv();
    let stub = Stub::start(move |_| http(200, "text/csv", &csv));
    let c = collector(
        builtin("haproxy_stats"),
        &format!("target = \"{}\"", stub.url("")),
    );
    let rows = run_once(&c);
    assert!(
        stub.last_request()
            .starts_with("GET /haproxy?stats;csv HTTP/1.1"),
        "{}",
        stub.last_request()
    );
    assert_eq!(
        value_of(&rows, "app.haproxy_stats.server_up", "pxname=app,svname=s2"),
        Some(0.0),
        "{rows:?}"
    );
}

#[test]
fn an_http_text_run_fails_with_a_class_for_each_thing_that_can_go_wrong() {
    // not a 2xx
    let stub = Stub::start(|_| http(500, "text/plain", "Active connections: 5\n"));
    assert_eq!(
        class_of(&http_source(&format!("target = \"{}\"", stub.url("")))),
        "status"
    );
    // a page that is not the one the definition reads (an HTML error page, a login page)
    let stub = Stub::start(|_| http(200, "text/html", "<html><body>Please sign in</body></html>"));
    assert_eq!(
        class_of(&http_source(&format!("target = \"{}\"", stub.url("")))),
        "parse"
    );
    // binary
    let stub = Stub::start(|_| {
        Reply::Bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n\x00\x01\x02\x03\x04\x05".to_vec())
    });
    assert_eq!(
        class_of(&http_source(&format!("target = \"{}\"", stub.url("")))),
        "parse"
    );
    // a body over the cap, declared (Content-Length) and not (a stream without end)
    let big = "x".repeat(4096);
    let stub = Stub::start(move |_| http(200, "text/plain", &big));
    let src = http_source(&format!(
        "target = \"{}\"\nmax_response_bytes = 1024",
        stub.url("")
    ));
    assert_eq!(class_of(&src), "too_large");
    let stub = Stub::start(|_| {
        Reply::Endless(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec())
    });
    let src = http_source(&format!(
        "target = \"{}\"\nmax_response_bytes = 4096",
        stub.url("")
    ));
    assert_eq!(class_of(&src), "too_large");
    // nothing listening
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    assert_eq!(
        class_of(&http_source(&format!("target = \"http://{dead}/\""))),
        "connect"
    );
    // a target that never answers: the timeout of the collector, not the target's
    let stub = Stub::start(|_| Reply::Hang(Duration::from_secs(60)));
    let src = http_source(&format!("target = \"{}\"\ntimeout_secs = 1", stub.url("")));
    assert_eq!(class_of(&src), "timeout");
    // and the same page read right
    let stub = Stub::text(PAGE);
    assert_eq!(
        class_of(&http_source(&format!("target = \"{}\"", stub.url("")))),
        ""
    );
}

#[test]
fn a_redirect_is_followed_on_the_same_origin_and_never_to_another_host() {
    let elsewhere = Stub::text(PAGE);
    let there = elsewhere.url("/status");
    let stub = Stub::start(move |head| {
        if head.starts_with("GET /status ") {
            redirect("/moved")
        } else if head.starts_with("GET /moved ") {
            http(200, "text/plain", PAGE)
        } else {
            redirect(&there)
        }
    });
    assert_eq!(
        class_of(&http_source(&format!("target = \"{}\"", stub.url("")))),
        "",
        "same origin: followed"
    );
    // off the origin (another port is another origin): not followed, the 3xx is the answer
    assert_eq!(
        class_of(&http_source(&format!("target = \"{}\"", stub.url("/off")))),
        "status"
    );
    assert_eq!(
        elsewhere.hits(),
        0,
        "the request never reached the other host"
    );
}

#[test]
fn a_definition_of_a_text_source_has_no_field_for_a_target_a_file_or_a_credential() {
    for line in [
        "target = \"http://127.0.0.1:9\"",
        "url = \"http://127.0.0.1:9\"",
        "address = \"127.0.0.1:9\"",
        "host = \"127.0.0.1\"",
        "port = 6379",
        "file = \"/etc/shadow\"",
        "auth = { kind = \"bearer\", token_file = \"/etc/shadow\" }",
        "password = \"x\"",
        "headers = { Authorization = \"x\" }",
        "enabled = true",
        "exec = \"id\"",
        "shell = \"id\"",
        "args = [\"-c\"]",
    ] {
        for source in [
            format!("kind = \"http_text\"\n{line}"),
            format!("kind = \"tcp_text\"\ncommand = \"INFO\"\n{line}"),
        ] {
            let text = format!("schema = 1\nid = \"t\"\nname = \"t\"\n[source]\n{source}\n[metrics.a]\nexpr = \"kv a\"\n");
            assert!(
                Definition::from_toml(&text).is_err(),
                "`{line}` was accepted: {source}"
            );
        }
    }
    // and the operator's table is where they go
    assert!(try_plan("i", TEXT_DEF, "target = \"http://127.0.0.1:9/\"").is_ok());
    assert!(try_plan(
        "i",
        TEXT_DEF,
        "targets = [{ name = \"a\", address = \"127.0.0.1:9\" }]"
    )
    .is_err());
    assert!(try_plan("i", TEXT_DEF, "listen = \"127.0.0.1:9\"").is_err());
    assert!(try_plan("i", TEXT_DEF, "file = \"/etc/hostname\"").is_err());
}

#[test]
fn credentials_of_a_text_collector_come_from_a_file_and_stay_out_of_the_logs_and_the_labels() {
    const CANARY: &str = "S4A-CANARY-9d41c07be2";
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    write_secret(&token, format!("{CANARY}\n").as_bytes());
    let stub = Stub::start(|head| {
        // a page that reflects the Authorization header into a label-looking line, as a hostile one would
        let auth = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
            .unwrap_or("")
            .to_string();
        http(
            200,
            "text/plain",
            &format!("Active connections: 3\nname: {auth}\n"),
        )
    });
    let (_guard, logs) = capture_logs_at(tracing::Level::DEBUG);
    let c = collector(
        TEXT_DEF,
        &format!(
            "target = \"{}\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}",
            stub.url(""),
            token.display().to_string().replace('\\', "/")
        ),
    );
    let rows = run_once(&c);
    assert_eq!(
        value_of(&rows, "app.textapp.conns", ""),
        Some(3.0),
        "{rows:?}"
    );
    assert!(stub.last_request().to_ascii_lowercase().contains(&format!(
        "authorization: bearer {}",
        CANARY.to_ascii_lowercase()
    )));
    let everything = format!("{rows:?}{}", logs.text());
    assert!(
        !everything.contains(CANARY),
        "the token is in a label or a log line"
    );
    // the token is not sent over plain http to another machine
    assert!(HttpTextSource::new(&plan(
        TEXT_DEF,
        &format!("target = \"http://203.0.113.5/x\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}", token.display().to_string().replace('\\', "/"))
    ))
    .is_err());
}

// ── F-8: the name lookup is bounded ──────────────────────────────────────────────────────────────

/// A resolver that does not answer until the test opens its door (see `ports::doubles::Gate`): the hung
/// resolver of the S2 QA finding (glibc: 5 s x 2 attempts), as long as the test wants.
fn hung_resolver() -> (Lookups, Arc<crate::ports::doubles::Gate>, Arc<AtomicUsize>) {
    let gate = crate::ports::doubles::Gate::shut();
    let calls = Arc::new(AtomicUsize::new(0));
    let (g, c) = (Arc::clone(&gate), Arc::clone(&calls));
    let lookups = Lookups::scripted(move |_, _| {
        c.fetch_add(1, Ordering::SeqCst);
        g.pass();
        Err(std::io::Error::other("hung"))
    });
    (lookups, gate, calls)
}

/// Run `f` on a thread and wait for its answer for as long as a test that has gone wrong could take: the
/// claim under test is that it comes back AT ALL while the resolver is hung (the old code came back after
/// the resolver's own timeout, 10 s, and a regression that waits for a lookup that never ends fails here).
fn comes_back<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(EVENT)
        .expect("the call waited for the hung resolver and never came back")
}

#[test]
fn a_hung_resolver_does_not_hold_the_client_beyond_its_timeout() {
    let (lookups, gate, calls) = hung_resolver();
    let url = reqwest::Url::parse("http://hung.test:9/x").unwrap();
    let outcome = comes_back(move || {
        net::get_with(
            &Request {
                url: &url,
                auth: None,
                timeout: Duration::from_secs(1),
                max_bytes: 1024,
                insecure: false,
                want_cert: false,
                read_body: true,
                accept: "*/*",
            },
            &lookups,
        )
        .map(|_| ())
    });
    assert_eq!(outcome, Err(NetError("timeout")));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one lookup was started");
    gate.open();
}

#[test]
fn a_hung_resolver_does_not_hold_an_http_text_run_or_a_tcp_text_run() {
    let (lookups, gate, _) = hung_resolver();
    let src =
        http_source("target = \"http://hung.test:9/x\"\ntimeout_secs = 1").with_lookups(lookups);
    assert_eq!(comes_back(move || class_of(&src)), "timeout");
    let (lookups, gate2, _) = hung_resolver();
    let src = tcp_source("target = \"hung.test:6379\"\ntimeout_secs = 1").with_lookups(lookups);
    assert_eq!(comes_back(move || class_of(&src)), "timeout");
    gate.open();
    gate2.open();
}

#[test]
fn the_lookups_of_a_collector_are_capped_at_four_outstanding_across_its_runs() {
    let (lookups, gate, calls) = hung_resolver();
    let url = reqwest::Url::parse("http://hung.test:9/x").unwrap();
    let again = lookups.clone();
    let counted = comes_back(move || {
        // six runs of a collector whose resolver never answers: each gives up at its timeout, and no
        // more than four threads are ever left behind
        for _ in 0..6 {
            let r = net::get_with(
                &Request {
                    url: &url,
                    auth: None,
                    timeout: ms(150),
                    max_bytes: 1024,
                    insecure: false,
                    want_cert: false,
                    read_body: true,
                    accept: "*/*",
                },
                &again,
            );
            assert_eq!(r.map(|_| ()), Err(NetError("timeout")));
        }
        again.in_flight()
    });
    assert_eq!(
        counted, 4,
        "four lookups outstanding, the other two runs started none"
    );
    // (the four threads announce themselves when they get to run: wait for that, not for a time)
    wait_until("the four lookups to start", || {
        calls.load(Ordering::SeqCst) == 4
    });
    assert_eq!(calls.load(Ordering::SeqCst), 4, "never a fifth");
    gate.open();
}

#[test]
fn a_name_that_resolves_is_reached_through_the_addresses_the_client_was_given() {
    let stub = Stub::text(PAGE);
    let port = stub.addr.port();
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    let lookups = Lookups::scripted(move |host, p| {
        seen.lock().unwrap().push((host.to_string(), p));
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], p))])
    });
    let src =
        http_source(&format!("target = \"http://svc.test:{port}/status\"")).with_lookups(lookups);
    assert_eq!(class_of(&src), "");
    assert_eq!(
        *asked.lock().unwrap(),
        vec![("svc.test".to_string(), port)],
        "looked up once, on the URL's port"
    );
    assert!(
        stub.last_request()
            .to_ascii_lowercase()
            .contains(&format!("host: svc.test:{port}")),
        "the Host header is the name: {}",
        stub.last_request()
    );
    // an address that is a literal is never looked up
    let never = Lookups::scripted(|_, _| panic!("a literal address was looked up"));
    let src = http_source(&format!("target = \"{}\"", stub.url("/status"))).with_lookups(never);
    assert_eq!(class_of(&src), "");
    // (and for a line protocol: the lookups of tcp_text never see a literal host either)
    let line_stub = redis_stub();
    let never = Lookups::scripted(|_, _| panic!("a literal address was looked up"));
    let src = tcp_source(&format!(
        "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 30",
        line_stub.target()
    ))
    .with_lookups(never);
    assert_eq!(class_of(&src), "");
    // a name that does not resolve is a connect failure
    let none = Lookups::scripted(|_, _| Err(std::io::Error::other("no such host")));
    let src = http_source(&format!("target = \"http://nowhere.test:{port}/\"")).with_lookups(none);
    assert_eq!(class_of(&src), "connect");
}

// ── F-9: the mode and the owner of a credential file ─────────────────────────────────────────────

#[cfg(unix)]
mod credential_files {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn file_with_mode(dir: &std::path::Path, name: &str, mode: u32) -> String {
        let p = dir.join(name);
        std::fs::write(&p, "s3cret\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p.to_string_lossy().to_string()
    }

    #[test]
    fn a_credential_file_the_group_or_others_can_reach_is_refused_and_a_private_one_is_read() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o600, 0o400, 0o700, 0o500] {
            let p = file_with_mode(dir.path(), &format!("ok{mode:o}"), mode);
            assert_eq!(net::read_secret(&p), Ok("s3cret".to_string()), "{mode:o}");
        }
        for mode in [
            0o640, 0o604, 0o620, 0o602, 0o660, 0o606, 0o644, 0o664, 0o666, 0o777, 0o440, 0o404,
            0o610, 0o601,
        ] {
            let p = file_with_mode(dir.path(), &format!("bad{mode:o}"), mode);
            assert_eq!(net::read_secret(&p), Err(NetError("auth_mode")), "{mode:o}");
        }
    }

    #[test]
    fn the_mode_of_the_file_that_is_opened_counts_not_the_mode_of_a_link_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let private = file_with_mode(dir.path(), "real", 0o600);
        let open = file_with_mode(dir.path(), "open", 0o644);
        let link = |name: &str, to: &str| {
            let l = dir.path().join(name);
            std::os::unix::fs::symlink(to, &l).unwrap();
            l.to_string_lossy().to_string()
        };
        assert_eq!(
            net::read_secret(&link("to_private", &private)),
            Ok("s3cret".to_string())
        );
        assert_eq!(
            net::read_secret(&link("to_open", &open)),
            Err(NetError("auth_mode"))
        );
    }

    #[test]
    fn a_credential_file_owned_by_a_stranger_is_refused() {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        if !root {
            eprintln!("skipped: only root can give a file to another user (the owner rule is read, not run, here)");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let p = file_with_mode(dir.path(), "owned", 0o600);
        assert_eq!(
            net::read_secret(&p),
            Ok("s3cret".to_string()),
            "root's own file"
        );
        std::os::unix::fs::chown(&p, Some(12345), Some(12345)).unwrap();
        assert_eq!(net::read_secret(&p), Err(NetError("auth_owner")));
        // a group-readable file of a stranger is refused for its mode first
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(net::read_secret(&p), Err(NetError("auth_mode")));
    }

    #[test]
    fn a_collector_with_a_refused_credential_file_says_so_loudly_once_and_sends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let open = file_with_mode(dir.path(), "tok", 0o644);
        let stub = Stub::text(PAGE);
        let (_guard, logs) = capture_logs();
        let c = collector(
            TEXT_DEF,
            &format!(
                "target = \"{}\"\nauth = {{ kind = \"bearer\", token_file = \"{open}\" }}",
                stub.url("")
            ),
        );
        for _ in 0..3 {
            let rows = run_once(&c);
            assert_eq!(value_of(&rows, "app.textapp.up", ""), Some(0.0), "{rows:?}");
            assert_eq!(value_of(&rows, "app.textapp.conns", ""), None);
        }
        assert_eq!(
            stub.hits(),
            0,
            "the secret was refused BEFORE any request was made"
        );
        let text = logs.text();
        assert_eq!(
            text.matches("credential file").count(),
            1,
            "once, not on every run: {text}"
        );
        assert!(
            text.contains("ERROR") && text.contains("chmod 600") && text.contains("auth_mode"),
            "{text}"
        );
        assert!(!text.contains("s3cret"), "{text}");
        // made private, it runs on the next tick
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rows = run_once(&c);
        assert_eq!(value_of(&rows, "app.textapp.up", ""), Some(1.0), "{rows:?}");
    }
}

// ── tcp_text: the command ────────────────────────────────────────────────────────────────────────

#[test]
fn the_command_of_a_tcp_text_source_is_a_closed_read_only_list_of_plain_words() {
    for (command, ok) in [
        ("INFO", true),
        ("info", true),
        ("INFO\r\nQUIT\r\n", true),
        ("INFO\nQUIT", true),
        ("INFO memory", true),
        ("INFO Keyspace", true),
        ("INFO everything", true),
        ("stats", true),
        ("stats\r\n", true),
        ("stats settings", true),
        ("stats items\r\nstats slabs", true),
        ("version", true),
        ("PING", true),
        ("QUIT", true),
        // the destructive and the administrative ones are made of letters too
        ("FLUSHALL", false),
        ("FLUSHDB", false),
        ("SHUTDOWN", false),
        ("SHUTDOWN NOSAVE", false),
        ("DEBUG SEGFAULT", false),
        ("CONFIG SET dir /tmp", false),
        ("CONFIG GET *", false),
        ("SLAVEOF 10 6379", false),
        ("REPLICAOF NO ONE", false),
        ("EVAL return 1 0", false),
        ("KEYS all", false),
        ("DEL foo", false),
        ("SET a b", false),
        ("AUTH hunter2", false),
        ("flush_all", false),
        ("flush all", false),
        ("delete foo", false),
        ("stats reset", false),
        ("stats detail on", false),
        ("stats cachedump 1 1", false),
        ("INFO nosuchsection", false),
        ("INFO all everything", false),
        ("INFO; FLUSHALL", false),
        ("INFO\r\nFLUSHALL\r\n", false),
        ("INFO\nQUIT\nFLUSHALL", false),
        ("INFO | sh", false),
        ("INFO $(id)", false),
        ("INFO `id`", false),
        ("INFO\"", false),
        ("INFO\\r\\n", false),
        ("INFO\r", false),
        ("INFO\rQUIT", false),
        ("INFO\0", false),
        ("INFO\t", false),
        ("INFO  all", false),
        (" INFO", false),
        ("INFO ", false),
        ("INFO\n\nQUIT", false),
        ("INFO\nQUIT\nINFO\nQUIT\nINFO", false),
        ("", false),
        ("\r\n", false),
        ("IN\u{46}O\u{200b}", false),
        ("\u{ff29}\u{ff2e}\u{ff26}\u{ff2f}", false),
    ] {
        assert_eq!(tcp_text::parse_command(command).is_ok(), ok, "{command:?}");
    }
    // four lines are allowed, five are not; 64 bytes are allowed, more are not (three of the longest verb are 55
    // bytes, four are 74)
    assert!(tcp_text::parse_command("PING\nPING\nPING\nPING").is_ok());
    assert!(
        tcp_text::parse_command("PING\nPING\nPING\nPING\nPING").is_err(),
        "five lines"
    );
    let longest = "INFO commandstats";
    assert!(tcp_text::parse_command(&[longest; 3].join("\r\n")).is_ok());
    assert!(
        tcp_text::parse_command(&[longest; 4].join("\r\n")).is_err(),
        "over 64 bytes"
    );
    assert_eq!([longest; 4].join("\r\n").len(), 74);
    assert!(tcp_text::parse_command(&"P".repeat(65)).is_err());
    // the `until` word
    assert!(tcp_text::check_definition("stats", Some("END")).is_ok());
    for bad in ["", "E ND", "END\r\n", "E;ND", &"E".repeat(33)] {
        assert!(
            tcp_text::check_definition("stats", Some(bad)).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn a_definition_whose_command_is_not_on_the_list_is_not_a_definition() {
    for command in [
        "FLUSHALL",
        "INFO\\r\\nFLUSHALL",
        "INFO; id",
        "$(id)",
        "INFO\\nSHUTDOWN",
    ] {
        let text = format!("schema = 1\nid = \"t\"\nname = \"t\"\n[source]\nkind = \"tcp_text\"\ncommand = \"{command}\"\n[metrics.a]\nexpr = \"kv a\"\n");
        let e = Definition::from_toml(&text).unwrap_err().to_string();
        assert!(
            !e.contains("FLUSHALL"),
            "the refusal does not echo the command: {e}"
        );
    }
    let ok = "schema = 1\nid = \"t\"\nname = \"t\"\n[source]\nkind = \"tcp_text\"\ncommand = \"INFO\\r\\nQUIT\\r\\n\"\n[metrics.a]\nexpr = \"kv a\"\n";
    assert!(Definition::from_toml(ok).is_ok());
    // no command at all is not a definition either
    assert!(Definition::from_toml("schema = 1\nid = \"t\"\nname = \"t\"\n[source]\nkind = \"tcp_text\"\n[metrics.a]\nexpr = \"kv a\"\n").is_err());
}

// ── tcp_text over a stub ─────────────────────────────────────────────────────────────────────────

fn redis_stub() -> TcpStub {
    TcpStub::start(|mut conn| {
        let got = read_until(&mut conn, b"QUIT\r\n");
        let _ = conn.write_all(REDIS.as_bytes());
        got
    })
}

fn memcached_stub() -> TcpStub {
    TcpStub::start(|mut conn| {
        let got = read_until(&mut conn, b"stats\r\n");
        let _ = conn.write_all(MEMCACHED.as_bytes());
        // the server keeps the connection OPEN, as memcached does: only the client's close ends this (no read
        // timeout: a client that waited for the server to close would wait until its own deadline, and fail)
        let _ = conn.set_read_timeout(None);
        let mut rest = [0u8; 64];
        while matches!(conn.read(&mut rest), Ok(n) if n > 0) {}
        got
    })
}

#[test]
fn a_tcp_text_collector_sends_exactly_its_command_and_reads_the_answer_to_the_end() {
    let stub = redis_stub();
    let c = collector(
        builtin("redis_info"),
        &format!(
            "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 30",
            stub.target()
        ),
    );
    let rows = run_once(&c);
    assert_eq!(
        value_of(&rows, "app.redis_info.up", ""),
        Some(1.0),
        "{rows:?}"
    );
    assert_eq!(
        value_of(&rows, "app.redis_info.clients_connected", ""),
        Some(8.0)
    );
    assert_eq!(value_of(&rows, "app.redis_info.keys", "db=3"), Some(4.0));
    assert_eq!(value_of(&rows, "app.redis_info.is_master", ""), Some(0.0));
    assert_eq!(
        stub.wait_for_connections(1),
        vec![b"INFO\r\nQUIT\r\n".to_vec()],
        "the bytes of the command, and nothing else, with CRLF"
    );
}

#[test]
fn memcached_keeps_the_connection_open_and_the_source_stops_at_the_end_line() {
    let stub = memcached_stub();
    let c = collector(
        builtin("memcached_stats"),
        &format!(
            "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 30",
            stub.target()
        ),
    );
    let started = Instant::now();
    let rows = run_once(&c);
    assert_eq!(
        value_of(&rows, "app.memcached_stats.up", ""),
        Some(1.0),
        "{rows:?}"
    );
    assert_eq!(
        value_of(&rows, "app.memcached_stats.items_current", ""),
        Some(450.0)
    );
    // (had it waited for the server to close, it would have run to its 30 s timeout and failed)
    assert!(
        started.elapsed() < Duration::from_secs(25),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(stub.wait_for_connections(1), vec![b"stats\r\n".to_vec()]);
}

#[test]
fn the_end_line_is_a_complete_line_and_not_a_text_that_merely_ends_that_way() {
    assert!(tcp_text::ends_with_line(b"STAT a 1\r\nEND\r\n", "END"));
    assert!(tcp_text::ends_with_line(b"END\n", "END"));
    assert!(tcp_text::ends_with_line(b"a\n  END \r\n", "END"));
    assert!(
        !tcp_text::ends_with_line(b"STAT a 1\r\nEND", "END"),
        "not yet a whole line"
    );
    assert!(!tcp_text::ends_with_line(b"STAT a 1\r\nTHE END\r\n", "END"));
    assert!(!tcp_text::ends_with_line(b"STAT a 1\r\nENDX\r\n", "END"));
    assert!(!tcp_text::ends_with_line(b"", "END"));
    assert!(!tcp_text::ends_with_line(b"\n", "END"));
}

#[test]
fn a_tcp_text_run_fails_with_a_class_for_each_thing_that_can_go_wrong() {
    // (30 s for the cases that end at once: a loaded host must not turn them into timeouts; the two that ARE
    // about the timeout say 1 s)
    let bind = |stub: &TcpStub| {
        format!(
            "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 30",
            stub.target()
        )
    };
    let short = |stub: &TcpStub| {
        format!(
            "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 1",
            stub.target()
        )
    };
    // an answer that is not what the definition reads (Redis without a password)
    let stub = TcpStub::start(|mut conn| {
        let got = read_until(&mut conn, b"QUIT\r\n");
        let _ = conn.write_all(b"-NOAUTH Authentication required.\r\n");
        got
    });
    assert_eq!(class_of(&tcp_source(&bind(&stub))), "parse");
    // an answer over the cap
    let stub = TcpStub::start(|mut conn| {
        let got = read_until(&mut conn, b"QUIT\r\n");
        let _ = conn.write_all(&vec![b'x'; 4096]);
        got
    });
    let src = tcp_source(&format!("{}\nmax_response_bytes = 1024", bind(&stub)));
    assert_eq!(class_of(&src), "too_large");
    // a server that answers without end is cut at the cap, not at the end of memory
    let stub = TcpStub::start(|mut conn| {
        let got = read_until(&mut conn, b"QUIT\r\n");
        let chunk = vec![b'x'; 8192];
        while conn.write_all(&chunk).is_ok() {}
        got
    });
    let src = tcp_source(&format!("{}\nmax_response_bytes = 65536", bind(&stub)));
    assert_eq!(class_of(&src), "too_large");
    // a server that never answers: the timeout of the collector
    let stub = TcpStub::start(|mut conn| {
        let got = read_until(&mut conn, b"QUIT\r\n");
        std::thread::sleep(Duration::from_secs(4));
        got
    });
    assert_eq!(class_of(&tcp_source(&short(&stub))), "timeout");
    // a server that dribbles a few bytes every 100 ms for ever: the deadline is the whole run's, not each read's
    let stub = TcpStub::start(|mut conn| {
        let got = read_until(&mut conn, b"QUIT\r\n");
        while conn.write_all(b"a: 1\n").is_ok() {
            std::thread::sleep(ms(100));
        }
        got
    });
    assert_eq!(class_of(&tcp_source(&short(&stub))), "timeout");
    // nothing listening
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    assert_eq!(
        class_of(&tcp_source(&format!("target = \"{dead}\""))),
        "connect"
    );
    // a server that closes at once: nothing to read (or, if the close races the client's write, a reset)
    let stub = TcpStub::start(|conn| {
        drop(conn);
        Vec::new()
    });
    assert!(["parse", "io"].contains(&class_of(&tcp_source(&bind(&stub)))));
    // binary
    let stub = TcpStub::start(|mut conn| {
        let got = read_until(&mut conn, b"QUIT\r\n");
        let _ = conn.write_all(b"connected_clients:5\r\n\x00\x01\x02");
        got
    });
    assert_eq!(class_of(&tcp_source(&bind(&stub))), "parse");
}

#[test]
fn a_tcp_text_collector_logs_in_with_a_password_from_a_file_and_only_on_this_machine() {
    const CANARY: &str = "hunter2-S4A-4c1d";
    let dir = tempfile::tempdir().unwrap();
    let pw = dir.path().join("pw");
    write_secret(&pw, format!("{CANARY}\n").as_bytes());
    let pw_path = pw.display().to_string().replace('\\', "/");
    let serve = |accept_password: &'static str| {
        TcpStub::start(move |mut conn| {
            let line = read_until(&mut conn, b"\r\n");
            let ok = line == format!("AUTH {accept_password}\r\n").into_bytes();
            let _ = conn.write_all(if ok {
                b"+OK\r\n"
            } else {
                b"-ERR invalid password\r\n"
            });
            if !ok {
                return line;
            }
            let mut rest = read_until(&mut conn, b"QUIT\r\n");
            let mut all = line;
            all.append(&mut rest);
            let _ = conn.write_all(REDIS.as_bytes());
            all
        })
    };
    let (_guard, logs) = capture_logs_at(tracing::Level::DEBUG);
    let stub = serve(CANARY);
    let binding = format!(
        "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 30\nauth = {{ kind = \"password\", password_file = \"{pw_path}\" }}",
        stub.target()
    );
    let c = collector(builtin("redis_info"), &binding);
    let rows = run_once(&c);
    assert_eq!(
        value_of(&rows, "app.redis_info.up", ""),
        Some(1.0),
        "{rows:?}"
    );
    assert_eq!(
        stub.wait_for_connections(1),
        vec![format!("AUTH {CANARY}\r\nINFO\r\nQUIT\r\n").into_bytes()],
        "the login, then the command"
    );
    // an ACL user: AUTH <user> <password>
    let stub = TcpStub::start(move |mut conn| {
        let line = read_until(&mut conn, b"\r\n");
        let _ = conn.write_all(b"+OK\r\n");
        let rest = read_until(&mut conn, b"QUIT\r\n");
        let _ = conn.write_all(REDIS.as_bytes());
        [line, rest].concat()
    });
    let c = collector(
        builtin("redis_info"),
        &format!(
            "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 30\nauth = {{ kind = \"basic\", username = \"monitor\", password_file = \"{pw_path}\" }}",
            stub.target()
        ),
    );
    assert_eq!(value_of(&run_once(&c), "app.redis_info.up", ""), Some(1.0));
    assert_eq!(
        stub.wait_for_connections(1)[0],
        format!("AUTH monitor {CANARY}\r\nINFO\r\nQUIT\r\n").into_bytes()
    );
    // a refused login is the class `auth`, and the next run asks again (a rotated password is picked up)
    let stub = serve("another-password");
    let src = tcp_source(&format!(
        "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 5\nauth = {{ kind = \"password\", password_file = \"{pw_path}\" }}",
        stub.target()
    ));
    assert_eq!(class_of(&src), "auth");
    // the secret is in no log
    assert!(
        !logs.text().contains(CANARY),
        "the password is in a log line"
    );
}

#[test]
fn a_password_is_not_sent_to_another_machine_whatever_the_name_resolves_to() {
    let dir = tempfile::tempdir().unwrap();
    let pw = dir.path().join("pw");
    write_secret(&pw, b"pw\n");
    let binding = format!(
        "target = \"redis.internal:6379\"\ninterval_secs = 60\ntimeout_secs = 2\nauth = {{ kind = \"password\", password_file = \"{}\" }}",
        pw.display().to_string().replace('\\', "/")
    );
    // a name that resolves to an address on the network: refused before any connection
    let lookups = Lookups::scripted(|_, port| Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))]));
    let src = tcp_source(&binding).with_lookups(lookups);
    assert_eq!(class_of(&src), "target");
    // a mix of addresses is cut down to this machine's, and that one is connected to
    let stub = TcpStub::start(|mut conn| {
        let line = read_until(&mut conn, b"\r\n");
        let _ = conn.write_all(b"-ERR no\r\n");
        line
    });
    let port = stub.addr.port();
    let mixed = Lookups::scripted(move |_, _| {
        Ok(vec![
            SocketAddr::from(([192, 0, 2, 1], port)),
            SocketAddr::from(([127, 0, 0, 1], port)),
        ])
    });
    let src =
        tcp_source(&binding.replace("redis.internal:6379", &format!("redis.internal:{port}")))
            .with_lookups(mixed);
    // (the stub refuses the login: the class `auth`; what the test pins is that it was the loopback address that
    // was connected to, and what it was sent)
    assert_eq!(class_of(&src), "auth");
    assert_eq!(stub.wait_for_connections(1), vec![b"AUTH pw\r\n".to_vec()]);
}

#[test]
fn a_password_that_a_command_line_cannot_carry_is_refused_before_a_connection_is_made() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("space", "a b\n"),
        ("quote", "a\"b\n"),
        ("apostrophe", "a'b\n"),
        ("backslash", "a\\b\n"),
    ] {
        let pw = dir.path().join(name);
        write_secret(&pw, content.as_bytes());
        let src = tcp_source(&format!(
            "target = \"{addr}\"\ninterval_secs = 60\ntimeout_secs = 2\nauth = {{ kind = \"password\", password_file = \"{}\" }}",
            pw.display().to_string().replace('\\', "/")
        ));
        assert_eq!(class_of(&src), "auth", "{name}");
    }
    assert!(
        listener.accept().is_err(),
        "a connection was opened for a password that could not be sent"
    );
    // a missing file: the same
    let src = tcp_source(&format!("target = \"{addr}\"\nauth = {{ kind = \"password\", password_file = \"/nonexistent/pw\" }}"));
    assert_eq!(class_of(&src), "auth");
    assert!(listener.accept().is_err());
}

#[cfg(unix)]
#[test]
fn a_password_file_the_group_can_read_is_refused_before_a_connection_is_made() {
    use std::os::unix::fs::PermissionsExt;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pw = dir.path().join("pw");
    std::fs::write(&pw, "pw\n").unwrap();
    std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o640)).unwrap();
    let src = tcp_source(&format!(
        "target = \"{addr}\"\ninterval_secs = 60\ntimeout_secs = 2\nauth = {{ kind = \"password\", password_file = \"{}\" }}",
        pw.display().to_string().replace('\\', "/")
    ));
    assert_eq!(class_of(&src), "auth_mode");
    assert!(
        listener.accept().is_err(),
        "the agent connected with a credential file it refuses"
    );
}

#[test]
fn the_binding_of_a_tcp_text_collector_takes_a_target_and_a_login_and_nothing_else() {
    let ok = |b: &str| try_plan("i", TCP_DEF, b).is_ok();
    assert!(ok("target = \"127.0.0.1:6379\""));
    assert!(ok("target = \"redis.internal:6379\""));
    assert!(ok("target = \"[::1]:6379\""));
    assert!(ok("target = \"127.0.0.1:6379\"\nmax_response_bytes = 2048"));
    assert!(ok("target = \"127.0.0.1:6379\"\nauth = { kind = \"password\", password_file = \"/etc/vezha/pw\" }"));
    assert!(ok("target = \"127.0.0.1:6379\"\nauth = { kind = \"basic\", username = \"u\", password_file = \"/etc/vezha/pw\" }"));
    // a bearer token is an HTTP thing; a password is for a line protocol that has a login
    assert!(!ok(
        "target = \"127.0.0.1:6379\"\nauth = { kind = \"bearer\", token_file = \"/etc/vezha/t\" }"
    ));
    assert!(try_plan("i", TEXT_DEF, "target = \"http://127.0.0.1:9/\"\nauth = { kind = \"password\", password_file = \"/etc/vezha/pw\" }").is_err());
    let no_login = "schema = 1\nid = \"t\"\nname = \"t\"\n[source]\nkind = \"tcp_text\"\ncommand = \"stats\"\n[metrics.a]\nexpr = \"kv a\"\n";
    assert!(try_plan("i", no_login, "target = \"127.0.0.1:1\"\nauth = { kind = \"password\", password_file = \"/etc/vezha/pw\" }").is_err());
    assert!(try_plan("i", no_login, "target = \"127.0.0.1:1\"").is_ok());
    // what does not apply
    assert!(!ok(
        "target = \"127.0.0.1:6379\"\ninsecure_skip_verify = true"
    ));
    assert!(!ok("target = \"127.0.0.1:6379\"\nlisten = \"127.0.0.1:1\""));
    assert!(!ok("target = \"127.0.0.1:6379\"\nfile = \"/etc/hostname\""));
    assert!(!ok("target = \"127.0.0.1:6379\"\nmax_packets_per_sec = 5"));
    // the target must be host:port, and is needed
    for bad in [
        "",
        "target = \"\"",
        "target = \"6379\"",
        "target = \"host\"",
        "target = \"host:0\"",
        "target = \"host:99999\"",
        "target = \"http://127.0.0.1:6379/\"",
        "target = \"a b:6379\"",
    ] {
        let r = try_plan("i", TCP_DEF, bad).and_then(|p| TcpTextSource::new(&p).map(|_| ()));
        assert!(r.is_err(), "{bad}");
    }
    // a user name that is not one word is refused
    assert!(try_plan("i", TCP_DEF, "target = \"127.0.0.1:1\"\nauth = { kind = \"basic\", username = \"a b\", password_file = \"/etc/vezha/pw\" }").and_then(|p| TcpTextSource::new(&p).map(|_| ())).is_err());
    // a relative password path is refused, like every credential path
    assert!(try_plan(
        "i",
        TCP_DEF,
        "target = \"127.0.0.1:1\"\nauth = { kind = \"password\", password_file = \"pw\" }"
    )
    .and_then(|p| TcpTextSource::new(&p).map(|_| ()))
    .is_err());
}

// ── the fixtures: the six catalog definitions through the real collector ─────────────────────────

#[test]
fn each_of_the_six_new_definitions_gives_exactly_its_declared_keys_from_its_sample_answer() {
    let csv = haproxy_csv();
    let pages: [(&str, &str); 4] = [
        ("nginx_status", NGINX),
        ("apache_status", APACHE),
        ("php_fpm_status", PHP_FPM),
        ("haproxy_stats", csv.as_str()),
    ];
    let mut checked = 0;
    let mut check = |id: &str, run: &dyn Fn() -> Vec<(String, String, f64)>| {
        let rows = run();
        let def = Definition::from_toml(builtin(id)).unwrap();
        let key = |n: &str| format!("app.{id}.{n}");
        assert_eq!(value_of(&rows, &key("up"), ""), Some(1.0), "{id}: {rows:?}");
        let produced: std::collections::BTreeSet<String> =
            rows.iter().map(|r| r.0.clone()).collect();
        for name in def.metrics.keys() {
            assert!(
                produced.contains(&key(name)),
                "{id}: the sample answer never produces `{name}`"
            );
        }
        let declared: std::collections::BTreeSet<String> = def
            .metrics
            .keys()
            .map(|n| key(n))
            .chain(["up", "collect_ms", "dropped_series"].map(key))
            .collect();
        for p in &produced {
            assert!(declared.contains(p), "{id}: an unexpected key {p}");
        }
        assert_eq!(
            value_of(&rows, &key("dropped_series"), ""),
            Some(0.0),
            "{id}: the sample fits the budget"
        );
        checked += 1;
    };
    for (id, body) in pages {
        let body = body.to_string();
        check(id, &|| {
            let b = body.clone();
            let stub = Stub::start(move |_| http(200, "text/plain", &b));
            let c = collector(builtin(id), &format!("target = \"{}\"", stub.url("")));
            c.collect(&CollectCtx::default());
            std::thread::sleep(ms(25));
            run_once(&c)
        });
    }
    check("redis_info", &|| {
        let stub = redis_stub();
        let c = collector(
            builtin("redis_info"),
            &format!(
                "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 30",
                stub.target()
            ),
        );
        c.collect(&CollectCtx::default());
        std::thread::sleep(ms(25));
        run_once(&c)
    });
    check("memcached_stats", &|| {
        let stub = memcached_stub();
        let c = collector(
            builtin("memcached_stats"),
            &format!(
                "target = \"{}\"\ninterval_secs = 60\ntimeout_secs = 30",
                stub.target()
            ),
        );
        c.collect(&CollectCtx::default());
        std::thread::sleep(ms(25));
        run_once(&c)
    });
    assert_eq!(checked, 6);
}

#[test]
fn the_descriptors_export_lists_the_new_definitions_and_shows_what_a_tcp_text_definition_sends() {
    use super::catalog::descriptors;
    let entries = descriptors::builtin_entries();
    let find = |id: &str| entries.iter().find(|e| e.id == id).unwrap();
    for id in TEXT_FIXTURES {
        let e = find(id);
        assert_eq!(e.origin, "builtin");
        assert!(!e.metrics.is_empty() && !e.charts.is_empty(), "{id}");
        assert!(
            e.metrics
                .iter()
                .all(|m| m.key.starts_with(&format!("app.{id}."))),
            "{id}"
        );
    }
    let redis = find("redis_info");
    assert_eq!(redis.source, "tcp_text");
    assert_eq!(redis.command.as_deref(), Some("INFO\r\nQUIT\r\n"));
    assert_eq!(redis.login, Some("redis_auth"));
    let keys = redis.metrics.iter().find(|m| m.name == "keys").unwrap();
    assert_eq!(keys.labels, vec!["db", "instance"]);
    let memcached = find("memcached_stats");
    assert_eq!(
        (memcached.command.as_deref(), memcached.login),
        (Some("stats\r\n"), None)
    );
    let haproxy = find("haproxy_stats");
    assert_eq!(haproxy.source, "http_text");
    assert_eq!((haproxy.command.as_deref(), haproxy.login), (None, None));
    let server_up = haproxy
        .metrics
        .iter()
        .find(|m| m.name == "server_up")
        .unwrap();
    assert_eq!(server_up.labels, vec!["instance", "pxname", "svname"]);
    // the JSON: the two fields are there for a tcp_text definition and nowhere else (the shape of the other 22 is unchanged)
    let json: serde_json::Value =
        serde_json::from_str(&descriptors::export_json(&entries)).unwrap();
    let defs = json["definitions"].as_array().unwrap();
    assert_eq!(defs.len(), 24);
    for d in defs {
        let id = d["id"].as_str().unwrap();
        let tcp = id == "redis_info" || id == "memcached_stats";
        assert_eq!(d.get("command").is_some(), tcp, "{id}");
        assert_eq!(d.get("login").is_some(), id == "redis_info", "{id}");
    }
    assert_eq!(
        defs.iter().filter(|d| d["source"] == "http_text").count(),
        4
    );
    assert_eq!(defs.iter().filter(|d| d["source"] == "tcp_text").count(), 2);
}

// ── the refusal of exec ──────────────────────────────────────────────────────────────────────────

struct Dirs {
    root: tempfile::TempDir,
}

impl ConfigStore for Dirs {
    fn data_dir(&self) -> std::path::PathBuf {
        self.root.path().join("data")
    }
    fn config_path(&self) -> std::path::PathBuf {
        self.root.path().join("agent.toml")
    }
}

/// A definition whose source is `source` (its `[source]` lines), valid in everything else.
fn with_source(id: &str, source: &str) -> String {
    format!("schema = 1\nid = \"{id}\"\nname = \"{id}\"\n[source]\n{source}\n[metrics.a]\nexpr = \"kv a\"\n")
}

#[test]
fn a_source_kind_that_would_run_a_program_or_any_unknown_kind_is_not_a_definition() {
    for kind in [
        "exec",
        "command",
        "shell",
        "script",
        "run",
        "process",
        "spawn",
        "subprocess",
        "system",
        "popen",
        "ssh",
        "python",
        "bash",
        "sh",
        "powershell",
        "cmd",
        "plugin",
        "external",
        "binary",
        "Exec",
        "EXEC",
        "Shell",
        "exec ",
        " exec",
        "http_text ",
        "http-text",
        "HTTP_TEXT",
        "Http_Text",
        "tcp",
        "tcp_text\n",
        "",
        "ipmi",
        "snmp",
        "sql",
        "jmx",
        "wasm",
        "lua",
        "js",
    ] {
        let text = with_source("evil", &format!("kind = \"{kind}\""));
        assert!(
            Definition::from_toml(&text).is_err(),
            "kind {kind:?} was accepted"
        );
    }
    // the kind is a string: not a number, an array, a table or a missing key
    for source in [
        "kind = 1",
        "kind = [\"exec\"]",
        "kind = { exec = true }",
        "kind = true",
        "default_path = \"/x\"",
        "",
    ] {
        assert!(
            Definition::from_toml(&with_source("evil", source)).is_err(),
            "{source:?}"
        );
    }
    // a program named beside a kind that is allowed: every kind, each with a metric that is valid for it
    let kinds: [(&str, &str); 8] = [
        ("kind = \"http_text\"", "kv a"),
        ("kind = \"tcp_text\"\ncommand = \"INFO\"", "kv a"),
        ("kind = \"openmetrics\"", "a_total"),
        ("kind = \"http_json\"", "$.a"),
        ("kind = \"statsd\"", "a.b"),
        ("kind = \"probe\"\ncheck = \"tcp\"", "up"),
        ("kind = \"log_parse\"", r"n=(?P<value>\d+)"),
        (
            "kind = \"file_parse\"\npath = \"/proc/stat\"",
            r"(?m)^cpu\s+(?P<value>\d+)",
        ),
    ];
    let def = |source: &str, expr: &str| {
        format!("schema = 1\nid = \"evil\"\nname = \"evil\"\n[source]\n{source}\n[metrics.a]\nexpr = '{expr}'\n")
    };
    for (source, expr) in kinds {
        assert!(
            Definition::from_toml(&def(source, expr)).is_ok(),
            "the base of {source:?} is a valid definition"
        );
        for extra in [
            "exec = \"id\"",
            "command = \"id\"",
            "shell = \"id\"",
            "script = \"id\"",
            "run = \"id\"",
            "program = \"/bin/id\"",
            "args = [\"-a\"]",
            "env = { A = \"b\" }",
            "cwd = \"/\"",
            "user = \"root\"",
            "stdin = \"x\"",
            "pre_command = \"id\"",
            "post_command = \"id\"",
            "interpreter = \"sh\"",
        ] {
            // (`command` is a field of tcp_text: a second one is a duplicate key, refused too)
            let text = def(&format!("{source}\n{extra}"), expr);
            assert!(
                Definition::from_toml(&text).is_err(),
                "`{extra}` beside {source:?} was accepted"
            );
        }
    }
    // at the top of the document and in a metric
    for top in [
        "exec = \"id\"",
        "command = \"id\"",
        "shell = true",
        "script = \"id\"",
        "hooks = { post = \"id\" }",
    ] {
        let text = format!("{top}\n{}", with_source("evil", "kind = \"http_text\""));
        assert!(Definition::from_toml(&text).is_err(), "{top}");
    }
    for line in [
        "exec = \"id\"",
        "command = \"id\"",
        "shell = \"id\"",
        "script = \"id\"",
    ] {
        let text = format!("{}{line}\n", with_source("evil", "kind = \"http_text\""));
        assert!(Definition::from_toml(&text).is_err(), "{line} in a metric");
    }
}

#[test]
fn the_loader_registers_nothing_for_a_definition_that_names_a_program_and_runs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let canary = dir.path().join("ran-by-a-definition");
    let canary_path = canary.display().to_string().replace('\\', "/");
    let store = Dirs {
        root: tempfile::tempdir().unwrap(),
    };
    let defs = store.root.path().join("collectors");
    std::fs::create_dir_all(&defs).unwrap();
    let evil: Vec<(&str, String)> = vec![
        (
            "e1",
            with_source(
                "e1",
                &format!("kind = \"exec\"\ncommand = \"touch {canary_path}\""),
            ),
        ),
        (
            "e2",
            with_source(
                "e2",
                &format!("kind = \"shell\"\nscript = \"touch {canary_path}\""),
            ),
        ),
        (
            "e3",
            with_source(
                "e3",
                &format!("kind = \"command\"\nexec = [\"touch\", \"{canary_path}\"]"),
            ),
        ),
        (
            "e4",
            with_source(
                "e4",
                &format!("kind = \"tcp_text\"\ncommand = \"INFO; touch {canary_path}\""),
            ),
        ),
        (
            "e5",
            with_source(
                "e5",
                &format!("kind = \"tcp_text\"\ncommand = \"INFO $(touch {canary_path})\""),
            ),
        ),
        (
            "e6",
            with_source(
                "e6",
                &format!(
                    "kind = \"http_text\"\ndefault_path = \"/x\"\nexec = \"touch {canary_path}\""
                ),
            ),
        ),
    ];
    let mut table = String::new();
    for (id, text) in &evil {
        std::fs::write(defs.join(format!("{id}.toml")), text).unwrap();
        table.push_str(&format!(
            "[collectors.{id}]\nenabled = true\ntarget = \"127.0.0.1:9\"\n"
        ));
    }
    std::fs::write(store.root.path().join("agent.toml"), table).unwrap();
    let loaded = loader::load(&store);
    assert!(
        loaded.collectors.is_empty(),
        "a collector was built from a definition that names a program"
    );
    assert_eq!(
        loaded.definitions, 0,
        "no definition of the operator's directory was taken"
    );
    for (id, _) in &evil {
        assert!(
            loaded
                .rejected
                .iter()
                .any(|r| r.subject == format!("{id}.toml")),
            "the definition file {id}.toml was not rejected: {:?}",
            loaded.rejected
        );
    }
    assert!(
        !loaded.rejected.iter().any(|r| r.reason.contains("touch")),
        "a refusal echoes the command"
    );
    // and the registry, which is where a program would have been started from, got none
    let registry =
        crate::ports::registry::CollectorRegistry::new(crate::ports::collector::Platform::Linux);
    loader::register(&registry, &store);
    assert!(registry.enabled().is_empty());
    assert!(
        !canary.exists(),
        "the canary file exists: something ran the command of a definition"
    );
}

#[test]
fn a_pack_that_carries_a_program_or_a_command_off_the_list_is_rejected_whole() {
    use super::pack::format::{build_pack, verify_pack};
    use super::pack::policy::definitions_of;
    use super::pack_tests::{entries_of, keys_for, new_key};
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let policed = |defs: &[(&str, String)]| {
        let bytes = build_pack(&sk, "k1", "p", 1, &entries_of(defs)).unwrap();
        definitions_of(&verify_pack(&bytes, &keys)?)
    };
    let good_http = with_source("good_http", "kind = \"http_text\"\ndefault_path = \"/s\"");
    let good_tcp = with_source(
        "good_tcp",
        "kind = \"tcp_text\"\ncommand = \"INFO\\r\\nQUIT\\r\\n\"\nlogin = \"redis_auth\"",
    );
    assert_eq!(
        policed(&[
            ("good_http", good_http.clone()),
            ("good_tcp", good_tcp.clone())
        ])
        .unwrap()
        .len(),
        2,
        "the new kinds are allowed in a pack"
    );
    for (what, evil) in [
        (
            "exec",
            with_source("evil", "kind = \"exec\"\ncommand = \"id\""),
        ),
        ("shell", with_source("evil", "kind = \"shell\"")),
        ("script", with_source("evil", "kind = \"script\"")),
        ("command", with_source("evil", "kind = \"command\"")),
        (
            "a program beside http_text",
            with_source("evil", "kind = \"http_text\"\nexec = \"id\""),
        ),
        (
            "FLUSHALL",
            with_source("evil", "kind = \"tcp_text\"\ncommand = \"FLUSHALL\""),
        ),
        (
            "SHUTDOWN",
            with_source(
                "evil",
                "kind = \"tcp_text\"\ncommand = \"INFO\\r\\nSHUTDOWN\"",
            ),
        ),
        (
            "a pipeline",
            with_source("evil", "kind = \"tcp_text\"\ncommand = \"INFO | sh\""),
        ),
        (
            "a password in the definition",
            with_source("evil", "kind = \"tcp_text\"\ncommand = \"AUTH hunter2\""),
        ),
        (
            "a target in the definition",
            with_source(
                "evil",
                "kind = \"tcp_text\"\ncommand = \"INFO\"\ntarget = \"10.0.0.1:6379\"",
            ),
        ),
    ] {
        // the good ones beside it do not save the pack
        let verdict = policed(&[("good_http", good_http.clone()), ("evil", evil)]);
        assert!(verdict.is_err(), "{what}: a pack with it was accepted");
    }
}

/// The production files of the declarative engine: no process API anywhere in them (the guard has the same
/// rule, 3i of scripts/ci/check-agent-ports.sh; this is the Rust-side proof that does not depend on it).
#[test]
fn no_production_file_of_the_declarative_engine_names_a_process_api() {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/adapters/declarative"),
        &mut all,
    );
    assert!(all.len() > 40, "the scan found the engine: {}", all.len());
    let mut scanned = 0;
    for path in all {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with("_tests.rs") || name == "testkit.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        // the code, not the comments or the strings that explain the rule
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for banned in [
            "std::process",
            "tokio::process",
            "process::Command",
            "Command::new",
            "async_std::process",
            "libc::system",
            "libc::fork",
            "libc::exec",
            "libc::posix_spawn",
            "libc::popen",
            "libc::vfork",
            "CommandExt",
            "nix::unistd::exec",
            "nix::unistd::fork",
            "std::os::unix::process",
        ] {
            let mut hits = code.match_indices(banned).filter(|(at, _)| {
                // a string literal that names it (a message) is not a use: it is inside quotes on its line
                let line_start = code[..*at].rfind('\n').map_or(0, |i| i + 1);
                let line_end = code[*at..].find('\n').map_or(code.len(), |i| at + i);
                let line = &code[line_start..line_end];
                line[..at - line_start]
                    .matches('"')
                    .count()
                    .is_multiple_of(2)
            });
            assert!(hits.next().is_none(), "{} names `{banned}`", path.display());
        }
        scanned += 1;
    }
    assert!(scanned > 25, "{scanned}");
}

// ── F-10: the statsd packet budget ───────────────────────────────────────────────────────────────

#[test]
fn the_packet_budget_parses_drops_and_rests_in_that_order_each_second() {
    let t0 = Instant::now();
    let at = |n: u64| t0 + ms(n);
    let mut b = PacketBudget::new(3, t0);
    for _ in 0..3 {
        assert_eq!(b.admit(at(0)), Admit::Parse);
    }
    assert!(!b.over());
    for _ in 0..3 {
        assert_eq!(b.admit(at(10)), Admit::Drop);
    }
    assert!(b.over());
    assert_eq!(
        b.admit(at(250)),
        Admit::Sleep(ms(750)),
        "rest until the second ends"
    );
    assert_eq!(b.admit(at(999)), Admit::Sleep(ms(1)));
    // the next second starts afresh
    assert_eq!(b.admit(at(1000)), Admit::Parse);
    assert!(!b.over());
    assert_eq!(b.admit(at(1500)), Admit::Parse);
    assert_eq!(b.admit(at(1500)), Admit::Parse);
    assert_eq!(b.admit(at(1500)), Admit::Drop);
    // a long silence is one new window, not a backlog of allowance
    assert_eq!(b.admit(at(60_000)), Admit::Parse);
    assert_eq!(b.admit(at(60_000)), Admit::Parse);
    assert_eq!(b.admit(at(60_000)), Admit::Parse);
    assert_eq!(b.admit(at(60_000)), Admit::Drop);
    // a budget of 0 is read as 1
    let mut b = PacketBudget::new(0, t0);
    assert_eq!(b.admit(at(0)), Admit::Parse);
    assert_eq!(b.admit(at(0)), Admit::Drop);
}

#[test]
fn the_packet_budget_never_lets_more_through_than_its_allowance_in_any_timeline() {
    // 200 random timelines of 5 000 datagrams: however they are spaced, the parsed ones are at most
    // allowance x (seconds spanned + 1) (a window can start at any datagram, so two can meet inside a second),
    // the dropped ones are bounded the same way, and the rest rests
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed >> 33
    };
    for case in 0..200 {
        let per_sec = 1 + (next() % 50) as u32;
        let t0 = Instant::now();
        let mut b = PacketBudget::new(per_sec, t0);
        let mut now = t0;
        let (mut parsed, mut dropped, mut rested) = (0u64, 0u64, 0u64);
        let gap_max = [1u64, 5, 50, 500, 3000][(next() % 5) as usize];
        for _ in 0..5000 {
            now += Duration::from_micros(next() % (gap_max * 1000));
            match b.admit(now) {
                Admit::Parse => parsed += 1,
                Admit::Drop => dropped += 1,
                Admit::Sleep(left) => {
                    rested += 1;
                    assert!(
                        left >= ms(1) && left <= Duration::from_secs(1),
                        "case {case}: {left:?}"
                    );
                }
            }
        }
        assert_eq!(parsed + dropped + rested, 5000);
        let seconds = now.duration_since(t0).as_secs() + 1;
        let cap = u64::from(per_sec) * (seconds + 1);
        assert!(
            parsed <= cap,
            "case {case}: {parsed} parsed over {seconds} s with {per_sec}/s"
        );
        assert!(
            dropped <= cap,
            "case {case}: {dropped} dropped over {seconds} s with {per_sec}/s"
        );
    }
}

fn statsd_source(extra: &str) -> StatsdSource {
    StatsdSource::new(&plan(
        STATSD_DEF,
        &format!("listen = \"127.0.0.1:0\"\n{extra}"),
    ))
    .unwrap()
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + EVENT;
    while Instant::now() < end {
        if cond() {
            return;
        }
        std::thread::sleep(ms(5));
    }
    panic!("gave up waiting for {what}");
}

/// The events the listener has taken into its aggregator so far: the cumulative total of the counter
/// `app.hits` (each datagram of these tests is one `app.hits:1|c`).
fn parsed_total(src: &StatsdSource) -> u64 {
    let agg = src.aggregator();
    let total = agg.lock().unwrap().counters_total();
    total as u64
}

#[test]
fn a_flood_of_datagrams_is_parsed_up_to_the_budget_and_the_rest_is_dropped_and_counted() {
    let src = statsd_source("max_packets_per_sec = 20");
    let started = Instant::now();
    src.start();
    let addr = src.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let burst = Instant::now();
    for _ in 0..100 {
        sender.send_to(b"app.hits:1|c", addr).unwrap();
    }
    let burst_took = burst.elapsed();
    // every datagram is read in the end (a window that is used up is rested out, and the next one reads on) and
    // each is parsed or dropped, none lost in between: parsed + dropped is the number sent
    wait_until("every datagram to be parsed or dropped", || {
        parsed_total(&src) + src.budget_dropped.load(Ordering::SeqCst) == 100
    });
    let parsed = parsed_total(&src);
    let dropped = src.budget_dropped.load(Ordering::SeqCst);
    let windows = started.elapsed().as_secs() + 1;
    assert!(
        parsed <= 20 * (windows + 1),
        "{parsed} parsed in {windows} windows of 20"
    );
    if burst_took < ms(200) {
        // 100 datagrams into a budget of 20 take at least three windows to read: the thread RESTS when a window is
        // used up (a lower bound, which a loaded host only makes longer)
        assert!(
            started.elapsed() >= ms(1500),
            "the listener read the burst without resting: {:?}",
            started.elapsed()
        );
        // the burst fell into one window, as it does unless the host stalled the sender: then the budget bit
        assert!(
            dropped >= 30,
            "a burst of 100 into a budget of 20: {parsed} parsed, {dropped} dropped"
        );
    }
    // the run reports the drops (`dropped_series` of the collector shows them)
    let mut em = Emitter::new("statsdapp", "inst", 50);
    src.run(&mut em, Instant::now()).unwrap();
    assert_eq!(
        em.dropped as u64, dropped,
        "the run counted the datagrams the budget dropped"
    );
    assert_eq!(
        src.budget_dropped.load(Ordering::SeqCst),
        0,
        "reported once"
    );
    src.stop();
}

#[test]
fn with_a_budget_that_is_never_reached_every_datagram_is_parsed() {
    let src = statsd_source("max_packets_per_sec = 1000000");
    src.start();
    let addr = src.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..200 {
        sender.send_to(b"app.hits:1|c", addr).unwrap();
    }
    wait_until("the 200 events to be parsed", || parsed_total(&src) == 200);
    src.stop();
    assert_eq!(src.budget_dropped.load(Ordering::SeqCst), 0);
}

#[test]
fn the_budget_of_a_table_is_a_number_in_range() {
    for ok in ["1", "20000", "1000000"] {
        assert!(
            try_plan(
                "i",
                STATSD_DEF,
                &format!("listen = \"127.0.0.1:0\"\nmax_packets_per_sec = {ok}")
            )
            .is_ok(),
            "{ok}"
        );
    }
    for bad in ["0", "1000001", "-1", "\"5\"", "1.5"] {
        assert!(
            try_plan(
                "i",
                STATSD_DEF,
                &format!("listen = \"127.0.0.1:0\"\nmax_packets_per_sec = {bad}")
            )
            .is_err(),
            "{bad}"
        );
    }
}

// ── F-13: a bind that failed is retried ──────────────────────────────────────────────────────────

#[test]
fn the_backoff_of_a_failed_bind_doubles_to_a_minute() {
    let secs: Vec<u64> = (1..=10).map(|n| bind_backoff(n).as_secs()).collect();
    assert_eq!(secs, vec![1, 2, 4, 8, 16, 32, 60, 60, 60, 60]);
    assert_eq!(bind_backoff(0).as_secs(), 1);
    assert_eq!(bind_backoff(u32::MAX).as_secs(), 60);
}

#[test]
fn a_port_that_was_taken_when_the_collector_started_is_bound_at_a_later_run_after_the_backoff() {
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let src = StatsdSource::new(&plan(STATSD_DEF, &format!("listen = \"{addr}\""))).unwrap();
    let t0 = Instant::now();
    let run_at = |n: u64| {
        let mut em = Emitter::new("statsdapp", "inst", 50);
        src.run(&mut em, t0 + ms(n)).map_err(|e| e.0)
    };
    src.start_at(t0);
    assert!(src.local_addr().is_none());
    assert_eq!(
        run_at(500),
        Err("bind"),
        "the first retry is a second after the failure"
    );
    // the port is free from here on; the backoff, not the port, decides when it is tried
    drop(taken);
    assert_eq!(run_at(900), Err("bind"));
    assert!(src.local_addr().is_none(), "not tried before its time");
    assert_eq!(run_at(1000), Ok(()), "the retry at 1 s binds");
    assert_eq!(src.local_addr(), Some(addr));
    // and it is a working listener
    send_datagram(addr, b"app.queue:7|g");
    wait_until("the datagram", || src.datagrams.load(Ordering::SeqCst) >= 1);
    src.stop();
}

fn send_datagram(to: SocketAddr, payload: &[u8]) {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(payload, to)
        .unwrap();
}

#[test]
fn every_failed_retry_doubles_the_wait_and_a_stop_ends_the_retrying() {
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let src = StatsdSource::new(&plan(STATSD_DEF, &format!("listen = \"{addr}\""))).unwrap();
    let t0 = Instant::now();
    let run_at = |n: u64| {
        let mut em = Emitter::new("statsdapp", "inst", 50);
        src.run(&mut em, t0 + ms(n)).map_err(|e| e.0)
    };
    src.start_at(t0); // failure 1: next try at 1 s
    assert_eq!(run_at(1000), Err("bind")); // failure 2: next try at 1 + 2 = 3 s
    assert_eq!(run_at(3000), Err("bind")); // failure 3: next try at 3 + 4 = 7 s
    drop(taken);
    assert_eq!(run_at(6999), Err("bind"), "the third wait is 4 s");
    assert!(src.local_addr().is_none());
    assert_eq!(run_at(7000), Ok(()));
    src.stop();
    // switched off: no retry, the run says the collector is not running
    assert_eq!(run_at(8000), Err("not_running"));
    assert!(src.local_addr().is_none());
    // switched on again: a fresh start, no old backoff
    src.start_at(t0 + ms(9000));
    assert!(src.local_addr().is_some());
    src.stop();
}

#[test]
fn a_collector_that_was_never_started_is_not_a_bind_to_retry() {
    let src = statsd_source("");
    let mut em = Emitter::new("statsdapp", "inst", 50);
    assert_eq!(
        src.run(&mut em, Instant::now()).unwrap_err().0,
        "not_running"
    );
    assert!(
        src.local_addr().is_none(),
        "a run does not start a listener nobody switched on"
    );
}

// ── probes, run by hand: numbers for the record ──────────────────────────────────────────────────

/// CPU seconds (user + system) of the thread named `name` of this process, from /proc (Linux).
#[cfg(target_os = "linux")]
fn thread_cpu_secs(name: &str) -> Option<f64> {
    // SAFETY: sysconf has no preconditions.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    let mut total = 0.0;
    let mut found = false;
    for entry in std::fs::read_dir("/proc/self/task")
        .ok()?
        .filter_map(Result::ok)
    {
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if comm.trim() != name {
            continue;
        }
        let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
        let rest = &stat[stat.rfind(')')? + 2..];
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let (utime, stime): (f64, f64) =
            (fields.get(11)?.parse().ok()?, fields.get(12)?.parse().ok()?);
        total += (utime + stime) / ticks;
        found = true;
    }
    found.then_some(total)
}

/// `cargo test s4a_probe_statsd_flood -- --ignored --nocapture --test-threads 1`: what a flood costs the
/// listener, with the budget and without it (two sender threads, 5 s). Prints; asserts nothing about the
/// machine.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "a probe: measures this machine, run by hand with --test-threads 1"]
fn s4a_probe_statsd_flood() {
    use std::sync::atomic::AtomicBool;
    for (label, extra) in [
        ("budget 20000/s (the default)", ""),
        ("no budget (1 000 000/s)", "max_packets_per_sec = 1000000"),
        ("budget 2000/s", "max_packets_per_sec = 2000"),
    ] {
        let src = statsd_source(extra);
        src.start();
        let addr = src.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let sent = Arc::new(AtomicUsize::new(0));
        let senders: Vec<_> = (0..2)
            .map(|_| {
                let (stop, sent) = (Arc::clone(&stop), Arc::clone(&sent));
                std::thread::spawn(move || {
                    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                    let payload = b"app.hits:1|c|#route:/a\napp.queue:7|g\napp.latency:12|ms";
                    while !stop.load(Ordering::Relaxed) {
                        if s.send_to(payload, addr).is_ok() {
                            sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        let cpu0 = thread_cpu_secs("vezha-statsd").unwrap_or(0.0);
        let t0 = Instant::now();
        std::thread::sleep(Duration::from_secs(5));
        let wall = t0.elapsed().as_secs_f64();
        let cpu = thread_cpu_secs("vezha-statsd").unwrap_or(0.0) - cpu0;
        stop.store(true, Ordering::Relaxed);
        for s in senders {
            s.join().unwrap();
        }
        let read = src.datagrams.load(Ordering::SeqCst);
        let dropped = src.budget_dropped.load(Ordering::SeqCst);
        println!(
            "S4A-FLOOD {label}: sent {} ({:.0}/s), read {read} ({:.0}/s), parsed {} ({:.0}/s), dropped by the budget {dropped}, listener CPU {cpu:.2} s in {wall:.1} s = {:.0} % of one core",
            sent.load(Ordering::SeqCst),
            sent.load(Ordering::SeqCst) as f64 / wall,
            read as f64 / wall,
            read - dropped,
            (read - dropped) as f64 / wall,
            cpu / wall * 100.0
        );
        src.stop();
    }
}

/// `cargo test s4a_probe_hung_system_resolver -- --ignored --nocapture`, with `/etc/resolv.conf` naming a resolver
/// that reads and never answers (a UDP socket on 127.0.0.1:53 that is only read): the S2 QA F-8 measurement. The
/// OLD way is written out here (the client does its own lookup and the runtime is dropped, which waits for the
/// lookup thread: what `net::get` did); the NEW way is `net::get_with`.
#[test]
#[ignore = "a probe: needs a resolver that never answers"]
fn s4a_probe_hung_system_resolver() {
    let url = reqwest::Url::parse("http://hung-resolver-probe.invalid:9/x").unwrap();
    let t = Instant::now();
    let new_result = net::get_with(
        &Request {
            url: &url,
            auth: None,
            timeout: Duration::from_secs(1),
            max_bytes: 1024,
            insecure: false,
            want_cert: false,
            read_body: true,
            accept: "*/*",
        },
        &Lookups::system(),
    )
    .map(|_| ());
    let new_elapsed = t.elapsed();
    let t = Instant::now();
    let old_result = {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(1))
            .connect_timeout(Duration::from_secs(1))
            .build()
            .unwrap();
        let r = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(1), client.get(url.clone()).send())
                .await
                .is_err()
        });
        drop(runtime);
        r
    };
    println!(
        "S4A-HUNG-RESOLVER timeout 1 s: the old way came back after {:.2} s (timed out: {old_result}), the new way after {:.2} s ({new_result:?})",
        t.elapsed().as_secs_f64(),
        new_elapsed.as_secs_f64()
    );
}

/// `cargo test s4a_probe_text_cost -- --ignored --nocapture`: what mapping a page costs, per answer, for each
/// catalog definition (the sample answers; a release build for the real numbers).
#[test]
#[ignore = "a probe: measures this machine"]
fn s4a_probe_text_cost() {
    let csv = haproxy_csv();
    for (id, body) in [
        ("nginx_status", NGINX.to_string()),
        ("apache_status", APACHE.to_string()),
        ("php_fpm_status", PHP_FPM.to_string()),
        ("haproxy_stats", csv),
        ("redis_info", REDIS.to_string()),
        ("memcached_stats", MEMCACHED.to_string()),
    ] {
        let tcp = id == "redis_info" || id == "memcached_stats";
        let p = plan(
            builtin(id),
            if tcp {
                "target = \"127.0.0.1:1\""
            } else {
                "target = \"http://127.0.0.1:1/x\""
            },
        );
        let format = super::sources::text::TextFormat::of(&p.definition.source)
            .unwrap()
            .unwrap();
        let e = super::sources::text::TextEngine::new(&p, format).unwrap();
        let runs = 20_000;
        let t = Instant::now();
        for i in 0..runs {
            let mut em = Emitter::new(id, "inst", 400);
            let _ = e.map(body.as_bytes(), &mut em, t + Duration::from_secs(i));
        }
        println!(
            "S4A-TEXT-COST {id}: {:.1} us per answer of {} bytes ({} runs)",
            t.elapsed().as_secs_f64() * 1e6 / runs as f64,
            body.len(),
            runs
        );
    }
}
