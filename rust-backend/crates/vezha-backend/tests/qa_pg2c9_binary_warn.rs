//! VEZHA-35 PG2c-9 QA (F-2 of the PG2c-8 QA, the production half): the REAL binary, in every mode that starts an in-tree pool, over a
//! database it can reach, with a connection string whose `options` replace the pool's own: the process writes the start-up WARN for
//! the pool it starts (the label of the pool in the line), once, and no part of the string (a password, a database name, an application
//! name, a value inside `options`) is in anything the process writes. Database tier (`#[ignore]`).
//!
//! The alert evaluator's mode needs a TimescaleDB metrics database (its schema step creates a hypertable) and is not started here: its two
//! pools (`alert-business`, `alert-metrics`) are `PgPool::new` calls like the others and the QA ran the mode by hand on a TimescaleDB.

use std::io::Read;
use std::net::{Ipv4Addr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const PASSWORD: &str = "CanaryPass9c1e";
const APPLICATION: &str = "canaryapp2a5c";
const OPTION_VALUE: &str = "canaryoptv8d4b";

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind a probe port")
        .local_addr()
        .expect("probe address")
        .port()
}

/// A database of this test on the disposable server, dropped when the value is dropped.
struct Scratch {
    runtime: tokio::runtime::Runtime,
    admin: tokio_postgres::Client,
    name: String,
    prefix: String,
}

impl Scratch {
    fn create(tag: &str) -> Scratch {
        let admin_url = std::env::var("VEZHA_TEST_DATABASE_URL").expect("VEZHA_TEST_DATABASE_URL");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let name = format!(
            "vezha_qa_pg2c9_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let (admin, connection) = runtime
            .block_on(tokio_postgres::connect(&admin_url, tokio_postgres::NoTls))
            .expect("connect to the disposable Postgres");
        runtime.spawn(async move {
            let _ = connection.await;
        });
        runtime
            .block_on(admin.batch_execute(&format!("CREATE DATABASE {name}")))
            .expect("create the database of the test");
        let (prefix, _) = admin_url.rsplit_once('/').expect("a URL with a database");
        Scratch {
            runtime,
            admin,
            name,
            prefix: prefix.to_string(),
        }
    }

    /// The URL of this database whose `options` replace the pool's own (they disable its four dead-client settings), with a canary in the
    /// password, the application name and a value of `options`.
    fn url_that_disables_the_bounds(&self) -> String {
        let (scheme_and_user, host) = self.prefix.rsplit_once('@').expect("a URL with a user");
        let user = scheme_and_user
            .rsplit_once("://")
            .map(|(_, user)| user.split(':').next().unwrap_or("postgres"))
            .unwrap_or("postgres");
        let scheme = scheme_and_user.split("://").next().unwrap_or("postgres");
        format!(
            "{scheme}://{user}:{PASSWORD}@{host}/{}?application_name={APPLICATION}&options=-c%20application_name%3D{OPTION_VALUE}",
            self.name
        )
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = self.runtime.block_on(self.admin.batch_execute(&format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        )));
    }
}

/// A started process: the child, the file it writes, and the HTTP port it was told to bind.
struct Started {
    child: Child,
    log: std::path::PathBuf,
    port: u16,
}

fn spawn(mode: &str, business: &str, metrics: Option<&str>) -> Started {
    let log = std::env::temp_dir().join(format!(
        "qa_pg2c9_{mode}_{}_{}.log",
        std::process::id(),
        free_port()
    ));
    let file = std::fs::File::create(&log).expect("a log file");
    let port = free_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vezha-backend"));
    command
        .env_clear()
        .env("MODE", mode)
        .env("ConnectionStrings__BusinessDb", business)
        .env("ASPNETCORE_URLS", format!("http://127.0.0.1:{port}"))
        .env("VEZHA_GRPC_PORT", free_port().to_string())
        .env("OIDC_ISSUER_URL", "http://127.0.0.1:9/realms/vezha")
        .env("OIDC_CLIENT_ID", "vezha")
        .env("KEYCLOAK_ADMIN", "admin")
        .env("KEYCLOAK_ADMIN_PASSWORD", "placeholder")
        .env("REDIS_CONNECTION", "127.0.0.1:1")
        .env("NATS_URL", "nats://127.0.0.1:1")
        .env("RUST_LOG", "info")
        .stdout(Stdio::from(file.try_clone().expect("a clone")))
        .stderr(Stdio::from(file));
    if let Some(metrics) = metrics {
        command.env("ConnectionStrings__MetricsDb", metrics);
    }
    Started {
        child: command.spawn().expect("start the backend binary"),
        log,
        port,
    }
}

fn read(log: &std::path::Path) -> String {
    let mut text = String::new();
    if let Ok(mut file) = std::fs::File::open(log) {
        let _ = file.read_to_string(&mut text);
    }
    // (the tracing output may carry colour codes)
    let mut plain = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    plain
}

/// Starts `mode`, waits until its log holds a line for every label in `labels` (or the deadline: the assertions after it report the
/// failure), kills the process, and returns the whole log.
fn run_until_warned(mode: &str, business: &str, metrics: Option<&str>, labels: &[&str]) -> String {
    let Started { mut child, log, .. } = spawn(mode, business, metrics);
    let deadline = Instant::now() + Duration::from_secs(120);
    let text = loop {
        let text = read(&log);
        if labels
            .iter()
            .all(|label| text.contains(&format!("in-tree {label} pool would set")))
        {
            break text;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("{mode} ended ({status}) before it warned:\n{text}");
        }
        if Instant::now() >= deadline {
            break text;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // the rest of the start runs a moment longer, so that a second line (a start that warns twice) would be in the log too
    std::thread::sleep(Duration::from_secs(2));
    child.kill().ok();
    child.wait().ok();
    let after = read(&log);
    let _ = std::fs::remove_file(&log);
    if after.len() >= text.len() {
        after
    } else {
        text
    }
}

fn lines_for(text: &str, label: &str) -> usize {
    text.lines()
        .filter(|line| line.contains(&format!("in-tree {label} pool would set")))
        .count()
}

fn assert_no_canary(mode: &str, text: &str) {
    for canary in [PASSWORD, APPLICATION, OPTION_VALUE] {
        assert!(
            !text.contains(canary),
            "{mode}: the process wrote a canary of the connection string"
        );
    }
}

#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
fn qa_pg2c9_every_mode_that_starts_an_in_tree_pool_writes_the_warn_for_it_in_the_real_binary() {
    let business = Scratch::create("b");
    let metrics = Scratch::create("m");
    let business_url = business.url_that_disables_the_bounds();
    let metrics_url = metrics.url_that_disables_the_bounds();
    // the business API: the business pool, and the metrics pool when a metrics database is configured
    let text = run_until_warned(
        "business-api",
        &business_url,
        Some(&metrics_url),
        &["business", "metrics"],
    );
    assert_eq!(lines_for(&text, "business"), 1, "business-api");
    assert_eq!(lines_for(&text, "metrics"), 1, "business-api");
    assert_no_canary("business-api", &text);
    // the gRPC runtime's business pool, in both of its modes
    for mode in ["enrollment", "ingress"] {
        let text = run_until_warned(mode, &business_url, None, &["business"]);
        assert_eq!(lines_for(&text, "business"), 1, "{mode}");
        assert_no_canary(mode, &text);
    }
    // the notification worker's pool
    let text = run_until_warned("notifications", &business_url, None, &["notify-business"]);
    assert_eq!(lines_for(&text, "notify-business"), 1, "notifications");
    assert_no_canary("notifications", &text);
    drop((business, metrics));
}

/// The control: the same start with the `options` the pool sends itself writes no line for an in-tree pool, and the process gets as far
/// as listening.
#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
fn qa_pg2c9_a_string_with_the_pools_own_options_writes_no_in_tree_line_in_the_real_binary() {
    let business = Scratch::create("c");
    let own = "-c%20tcp_keepalives_idle%3D10%20-c%20tcp_keepalives_interval%3D5%20-c%20tcp_keepalives_count%3D3%20-c%20tcp_user_timeout%3D30000";
    let url = format!(
        "{}?options={own}",
        business
            .url_that_disables_the_bounds()
            .split('?')
            .next()
            .unwrap()
    );
    let Started {
        mut child,
        log,
        port,
    } = spawn("enrollment", &url, None);
    // the start is over when the process listens on its port
    let deadline = Instant::now() + Duration::from_secs(120);
    let listening = loop {
        if std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_millis(500),
        )
        .is_ok()
        {
            break true;
        }
        if child.try_wait().ok().flatten().is_some() || Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    child.kill().ok();
    child.wait().ok();
    let text = read(&log);
    let _ = std::fs::remove_file(&log);
    assert!(
        listening,
        "the process did not get as far as its port:\n{text}"
    );
    assert!(
        !text.contains("in-tree"),
        "a string with the pool's own options wrote an in-tree line:\n{text}"
    );
}
