//! VEZHA-35 PG2c-9 QA: the start-up WARN for the bounds an operator's connection string disables, held against what the REAL DRIVER, the
//! REAL SERVER and the REAL KERNEL do with a corpus of the QA's own (130+ shapes, none taken from the PG2c-8 QA's corpus).
//!
//! * plain tier: for every shape and every pool the client's half of the WARN against what `tokio_postgres::Config` reads out of the string
//!   the pool dials, and the presence of the operator's `options`.
//! * database tier (`#[ignore]`, `VEZHA_TEST_DATABASE_URL`): the in-tree pool's own dial (`connect_postgres_within`) of every shape through
//!   a forwarding listener of the test (so that the socket the connection really owns is found by its peer address), then
//!   - the SERVER: `SHOW` of the four settings the pool would send, against the value a connection with every one of them set to 0
//!     reports (the server shows the operating system's default for a zero);
//!   - the KERNEL: `getsockopt` on the connection's own socket for `SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT` and
//!     `TCP_USER_TIMEOUT`, against the kernel's defaults (read off a socket nobody configured);
//!     and asserts that the WARN names every bound that is really off (no false negative) and no bound that is really in force (no false
//!     positive). A string the server or the driver refuses is not a silent loss: it is counted and listed.
//!
//! No value, host, user, database or password of any shape is printed by a test line; the shapes are listed by label.

use std::collections::BTreeSet;
use std::str::FromStr;

use tokio_postgres::Config;
use vezha_adapter_postgres::{DisabledBound, PgConfig, SocketGuard, disabled_bounds};

use crate::bootstrap::config::{
    account_pool_config, favorites_pool_config, normalize_pg_connection_string,
    notification_pool_config, repository_pool_config,
};

type Names = BTreeSet<String>;

/// The four settings the in-tree pool puts in the startup `options` and the numbers it gives them (`ServerKeepalive::production`).
const FULL: &str = "-c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000";
const SERVER_NAMES: [&str; 4] = [
    "tcp_keepalives_idle",
    "tcp_keepalives_interval",
    "tcp_keepalives_count",
    "tcp_user_timeout",
];

fn enc(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `FULL` with the one setting `name` spelled `value` (a blank in the value is escaped for the server's splitter).
fn full_with(name: &str, value: &str) -> String {
    let spelled = format!("-c {name}={}", value.replace(' ', "\\ "));
    SERVER_NAMES
        .iter()
        .map(|n| {
            if *n == name {
                spelled.clone()
            } else {
                let default = FULL
                    .split(" -c ")
                    .map(|part| part.trim_start_matches("-c "))
                    .find(|part| part.starts_with(n))
                    .expect("the part");
                format!("-c {default}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The value spellings of the QA's family (none of them copied from the PG2c-8 QA's `VALUE_SPELLINGS`, though some coincide: every one is
/// asked of every one of the four settings).
const SPELLINGS: &[&str] = &[
    "0", "00", "0s", "0ms", "0min", "0h", "0d", "0us", "1us", "499us", "500us", "999us", "1500us",
    "0.4", "0.5", "0.6", "1.5", "2.5", "-0", "+0", "+5", "0x10", "0x0", "010", "08", "0e0", "1e0",
    ".5", ".4", "5.", "0.", "00.0", "0 s", "0S", "0MS", "0Min", "30s", "1min", "1h", "'0'", "",
    "0E0", "0e+0", "0e-3", "1e-1", ".0", "-.0", "+.0", "0.0e0", "0x1p-3", "0..0", "1e400", " 0",
    "0 ", "-0.4", "-0.6", "0.50", "0.5001",
];

/// `(label, query)` of the QA's shapes: the query is what follows `?` in a URL for a database.
fn query_shapes() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let mut add = |label: String, query: String| v.push((label, query));
    // family 1: every spelling for every one of the four settings (164)
    for name in SERVER_NAMES {
        for spelling in SPELLINGS {
            add(
                format!("{name} spelled {spelling:?}"),
                format!("options={}", enc(&full_with(name, spelling))),
            );
        }
    }
    // family 2: the structure of the string
    let full = enc(FULL);
    add("no options, no keys".into(), "sslmode=disable".into());
    add(
        "options as the pool sends them".into(),
        format!("options={full}"),
    );
    add("options empty".into(), "options=".into());
    add(
        "options of another kind".into(),
        "options=-c%20search_path%3Dpublic".into(),
    );
    add(
        "two options: the first full, the last another".into(),
        format!("options={full}&options=-c%20search_path%3Dpublic"),
    );
    add(
        "two options: the first another, the last full".into(),
        format!("options=-c%20search_path%3Dpublic&options={full}"),
    );
    add(
        "two options: both full".into(),
        format!("options={full}&options={full}"),
    );
    add(
        "three options, the middle one full".into(),
        format!(
            "options=-c%20application_name%3Da&options={full}&options=-c%20application_name%3Db"
        ),
    );
    add(
        "full, then user timeout 0".into(),
        format!("options={}", enc(&format!("{FULL} -c tcp_user_timeout=0"))),
    );
    add(
        "user timeout 0, then full".into(),
        format!("options={}", enc(&format!("-c tcp_user_timeout=0 {FULL}"))),
    );
    add(
        "double-dash spellings of all four, with dashes".into(),
        format!(
            "options={}",
            enc(
                "--tcp-keepalives-idle=10 --tcp-keepalives-interval=5 --tcp-keepalives-count=3 --tcp-user-timeout=30000"
            )
        ),
    );
    add(
        "double-dash idle zero".into(),
        format!(
            "options={}",
            enc(&format!("{FULL} --tcp_keepalives_idle=0"))
        ),
    );
    add(
        "no-space -c form of a zero".into(),
        format!("options={}", enc(&format!("{FULL} -ctcp_user_timeout=0"))),
    );
    add(
        "dashes percent-encoded (%2D%2D) zero".into(),
        format!("options={}%20%2D%2Dtcp_keepalives_idle%3D0", enc(FULL)),
    );
    add(
        "name in capitals".into(),
        format!(
            "options={}",
            enc(&format!("{FULL} -c TCP_KEEPALIVES_IDLE=0"))
        ),
    );
    add(
        "name with dashes through -c".into(),
        format!(
            "options={}",
            enc(&format!("{FULL} -c tcp-keepalives-idle=0"))
        ),
    );
    add(
        "blanks around the equals sign".into(),
        format!(
            "options={}",
            enc(&format!("{FULL} -c tcp_keepalives_idle = 0"))
        ),
    );
    add(
        "double-quoted zero".into(),
        format!(
            "options={}",
            enc(&format!("{FULL} -c tcp_keepalives_idle=\"0\""))
        ),
    );
    add(
        "a trailing blank and a tab".into(),
        format!(
            "options={}",
            enc(&format!("{FULL}\t -c tcp_keepalives_idle=0 "))
        ),
    );
    add(
        "plus for a blank (not a blank to the driver)".into(),
        "options=-c+tcp_keepalives_idle%3D0".into(),
    );
    add(
        "a doubled blank between the words".into(),
        format!(
            "options={}",
            enc(
                "-c  tcp_keepalives_idle=0  -c  tcp_keepalives_interval=5  -c tcp_keepalives_count=3  -c tcp_user_timeout=30000"
            )
        ),
    );
    add(
        "key spelled with a percent-encoded letter".into(),
        "%6Fptions=-c%20tcp_keepalives_idle%3D0".into(),
    );
    // family 3: the client's keys, alone and repeated, over the full server options
    let client_keys = [
        "tcp_user_timeout",
        "keepalives_idle",
        "keepalives_interval",
        "keepalives_retries",
    ];
    let client_values = [
        "0",
        "-1",
        "5",
        "05",
        "+5",
        "0x5",
        "5s",
        "abc",
        "",
        "00",
        "1",
        "-0",
        "99999999999",
    ];
    for key in client_keys {
        for value in client_values {
            add(
                format!("{key}={value:?} over full options"),
                format!("options={full}&{key}={value}"),
            );
        }
        for (a, b) in [
            ("5", "0"),
            ("0", "5"),
            ("-1", "5"),
            ("0", "-1"),
            ("5", "-1"),
            ("0", "0"),
        ] {
            add(
                format!("{key}={a} then {key}={b}"),
                format!("options={full}&{key}={a}&{key}={b}"),
            );
        }
    }
    for value in [
        "0", "00", "1", "2", "-1", "true", "false", "off", "on", "", "+0", "0x0",
    ] {
        add(
            format!("keepalives={value:?} over full options"),
            format!("options={full}&keepalives={value}"),
        );
    }
    add(
        "keepalives 0 then 1".into(),
        format!("options={full}&keepalives=0&keepalives=1"),
    );
    add(
        "keepalives 1 then 0".into(),
        format!("options={full}&keepalives=1&keepalives=0"),
    );
    add(
        "keepalives 0 and a positive idle".into(),
        format!("options={full}&keepalives=0&keepalives_idle=7"),
    );
    add(
        "every client key 0 and no options".into(),
        "tcp_user_timeout=0&keepalives_idle=0&keepalives_interval=0&keepalives_retries=0".into(),
    );
    add(
        "every client key positive and no options".into(),
        "tcp_user_timeout=11&keepalives_idle=12&keepalives_interval=13&keepalives_retries=14"
            .into(),
    );
    v
}

/// `(label, whole string)` of the shapes that are not a query of a database URL (a key/value string, a multi-host URL, the other scheme,
/// the .NET form). `{port}` is the port, `{db}` the database.
fn form_shapes() -> Vec<(String, String)> {
    let full = enc(FULL);
    let kv_full = format!("'{FULL}'");
    vec![
        (
            "multi-host URL, options as the pool sends them".into(),
            format!("postgres://postgres@127.0.0.1:{{port}},127.0.0.1:{{port}}/{{db}}?options={full}"),
        ),
        (
            "multi-host URL, a zero user timeout".into(),
            format!("postgres://postgres@127.0.0.1:{{port}},127.0.0.1:{{port}}/{{db}}?options={full}&tcp_user_timeout=0"),
        ),
        (
            "multi-host URL, options of another kind".into(),
            "postgres://postgres@127.0.0.1:{port},127.0.0.1:{port}/{db}?options=-c%20search_path%3Dpublic".into(),
        ),
        (
            "postgresql scheme, idle zero in options".into(),
            format!("postgresql://postgres@127.0.0.1:{{port}}/{{db}}?options={}", enc(&format!("{FULL} -c tcp_keepalives_idle=0"))),
        ),
        (
            "key/value string, options as the pool sends them".into(),
            format!("host=127.0.0.1 port={{port}} user=postgres dbname={{db}} options={kv_full}"),
        ),
        (
            "key/value string, options of another kind".into(),
            "host=127.0.0.1 port={port} user=postgres dbname={db} options='-c search_path=public'".into(),
        ),
        (
            "key/value string, no options".into(),
            "host=127.0.0.1 port={port} user=postgres dbname={db}".into(),
        ),
        (
            "key/value string, a zero user timeout".into(),
            format!("host=127.0.0.1 port={{port}} user=postgres dbname={{db}} options={kv_full} tcp_user_timeout=0"),
        ),
        (
            "key/value string, keepalives 0".into(),
            format!("host=127.0.0.1 port={{port}} user=postgres dbname={{db}} options={kv_full} keepalives=0"),
        ),
        (
            "key/value string, two options (the last wins)".into(),
            format!("host=127.0.0.1 port={{port}} user=postgres dbname={{db}} options={kv_full} options='-c search_path=public'"),
        ),
        (
            "key/value string, spaces around the equals signs".into(),
            format!("host = 127.0.0.1 port = {{port}} user = postgres dbname = {{db}} options = {kv_full} keepalives_idle = 0"),
        ),
        (
            "key/value string, an escaped quote in the options".into(),
            "host=127.0.0.1 port={port} user=postgres dbname={db} options='-c application_name=it\\'s -c tcp_keepalives_idle=0'".into(),
        ),
        (
            ".NET form with no options".into(),
            "Host=127.0.0.1;Port={port};Username=postgres;Database={db}".into(),
        ),
    ]
}

/// Every shape as a whole connection string for the database `db` on `port`.
fn all_shapes(port: u16, db: &str) -> Vec<(String, String)> {
    let mut shapes: Vec<(String, String)> = query_shapes()
        .into_iter()
        .map(|(label, query)| {
            (
                label,
                format!("postgres://postgres@127.0.0.1:{port}/{db}?{query}"),
            )
        })
        .collect();
    for (label, template) in form_shapes() {
        shapes.push((
            label,
            template
                .replace("{port}", &port.to_string())
                .replace("{db}", db),
        ));
    }
    shapes
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// plain tier: against the driver
// ---------------------------------------------------------------------------------------------------------------------------------------

/// What the DRIVER reads out of the string a pool dials, as the CLIENT's bounds that are off (the same reading the PG2c-8 QA's differential
/// makes, written again here from the getters of `tokio_postgres::Config`): no `tcp_user_timeout` set, the idle at the driver's own two
/// hours, no interval, no retries (or none above zero), no keepalive at all.
fn client_off_by_the_driver(config: &Config) -> Names {
    let mut off = Names::new();
    if config.get_tcp_user_timeout().is_none() {
        off.insert("tcp_user_timeout".into());
    }
    if config.get_keepalives_idle() == std::time::Duration::from_secs(2 * 60 * 60) {
        off.insert("keepalives_idle".into());
    }
    if config.get_keepalives_interval().is_none() {
        off.insert("keepalives_interval".into());
    }
    if config.get_keepalives_retries().is_none_or(|n| n == 0) {
        off.insert("keepalives_retries".into());
    }
    if !config.get_keepalives() {
        off.insert("keepalives".into());
    }
    off
}

fn client_said(bounds: &[DisabledBound]) -> Names {
    bounds
        .iter()
        .filter(|b| b.side == vezha_adapter_postgres::BoundSide::Client)
        .map(|b| b.name.to_string())
        .collect()
}

/// The client half of the WARN for every one of the QA's shapes and every pool (the four repositories' pools on the string as the operator
/// wrote it, the in-tree pool on the string it dials) against the driver. Zero disagreements.
#[test]
fn qa_pg2c9_the_clients_half_of_the_warn_is_what_the_driver_reads_for_the_qa_corpus() {
    let mut checked = 0;
    let mut disagreements: Vec<String> = Vec::new();
    for (label, operator) in all_shapes(5432, "db") {
        // the in-tree pool: the reader reads the normalised string and the driver reads it with the guard applied on top of the
        // operator's own keys (`guarded_config`)
        let mut subjects: Vec<(&str, Option<Config>, Vec<DisabledBound>)> = Vec::new();
        if let Ok(normalized) = normalize_pg_connection_string(&operator) {
            let said = disabled_bounds(&normalized, Some(&SocketGuard::production()), None, None);
            subjects.push((
                "in-tree",
                crate::pg_pool::guarded_config(&normalized).ok(),
                said,
            ));
        }
        let pools: [(&str, Result<PgConfig, _>); 4] = [
            ("directory", repository_pool_config(&operator, 10)),
            ("account", account_pool_config(&operator, 10)),
            ("favourites", favorites_pool_config(&operator, 10)),
            ("notification", notification_pool_config(&operator, 10)),
        ];
        for (kind, config) in pools {
            if let Ok(config) = config {
                let dial = config.dial_url().expect("a dial string");
                subjects.push((kind, Config::from_str(&dial).ok(), config.disabled_bounds()));
            }
        }
        for (kind, driver, said) in subjects {
            let Some(driver) = driver else {
                continue; // the driver refuses the string at the dial: refused, not silent
            };
            checked += 1;
            let real = client_off_by_the_driver(&driver);
            let said_client = client_said(&said);
            for name in real.difference(&said_client) {
                disagreements.push(format!("FN {label:<58} {kind:<12} client: {name}"));
            }
            for name in said_client.difference(&real) {
                disagreements.push(format!("FP {label:<58} {kind:<12} client: {name}"));
            }
        }
    }
    for line in &disagreements {
        eprintln!("{line}");
    }
    eprintln!(
        "qa_pg2c9 client differential: {checked} (shape x pool) pairs, {} disagreements",
        disagreements.len()
    );
    assert!(checked >= 400, "{checked}");
    assert!(
        disagreements.is_empty(),
        "the WARN disagrees with the driver:\n{}",
        disagreements.join("\n")
    );
}

/// The corpus is what it says it is: at least 130 shapes of the QA's own, every label distinct, none a copy of a string of the PG2c-8 QA's
/// corpus (which all carry the canaries of that file).
#[test]
fn qa_pg2c9_the_corpus_is_at_least_a_hundred_and_thirty_distinct_shapes() {
    let shapes = all_shapes(5432, "db");
    let labels: BTreeSet<&str> = shapes.iter().map(|(l, _)| l.as_str()).collect();
    let strings: BTreeSet<&str> = shapes.iter().map(|(_, s)| s.as_str()).collect();
    assert_eq!(labels.len(), shapes.len(), "labels are distinct");
    assert_eq!(strings.len(), shapes.len(), "strings are distinct");
    assert!(shapes.len() >= 130, "{}", shapes.len());
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// database tier: against the real server and the real kernel
// ---------------------------------------------------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod real {
    use super::*;
    use std::net::SocketAddr;
    use std::os::fd::BorrowedFd;
    use std::time::Duration;

    /// The kernel's defaults, read off a socket nobody configured.
    struct Defaults {
        idle: Duration,
        interval: Duration,
        retries: u32,
    }

    fn kernel_defaults() -> Defaults {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
            .expect("a socket");
        Defaults {
            idle: socket.tcp_keepalive_time().expect("the default idle"),
            interval: socket
                .tcp_keepalive_interval()
                .expect("the default interval"),
            retries: socket.tcp_keepalive_retries().expect("the default retries"),
        }
    }

    /// What the kernel holds for one open socket of this process.
    #[derive(Debug)]
    struct Kernel {
        keepalive: bool,
        idle: Duration,
        interval: Duration,
        retries: u32,
        user_timeout: Option<Duration>,
    }

    fn sockets_to(peer: SocketAddr) -> Vec<Kernel> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir("/proc/self/fd")
            .expect("the fd table")
            .flatten()
        {
            let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let Ok(target) = std::fs::read_link(entry.path()) else {
                continue;
            };
            if !target.to_string_lossy().starts_with("socket:") {
                continue;
            }
            // SAFETY: the descriptor was open when the table was read; the calls below only read options and fail cleanly on a closed or
            // reused descriptor (it is then not a socket to `peer` and is skipped)
            let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
            let socket = socket2::SockRef::from(&borrowed);
            let Ok(address) = socket.peer_addr() else {
                continue;
            };
            if address.as_socket() != Some(peer) {
                continue;
            }
            if let (Ok(keepalive), Ok(idle), Ok(interval), Ok(retries), Ok(user_timeout)) = (
                socket.keepalive(),
                socket.tcp_keepalive_time(),
                socket.tcp_keepalive_interval(),
                socket.tcp_keepalive_retries(),
                socket.tcp_user_timeout(),
            ) {
                found.push(Kernel {
                    keepalive,
                    idle,
                    interval,
                    retries,
                    user_timeout,
                });
            }
        }
        found
    }

    /// A forwarding listener: every accepted connection is relayed to `upstream`. Its address is the peer address of the client socket.
    async fn forwarder(upstream: SocketAddr) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a forwarder");
        let address = listener.local_addr().expect("its address");
        tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    if let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
            }
        });
        address
    }

    async fn setting(client: &tokio_postgres::Client, name: &str) -> String {
        client
            .query_one(&format!("SHOW {name}"), &[])
            .await
            .expect("SHOW")
            .get::<_, String>(0)
    }

    /// For one connected shape: the server's and the kernel's view of which bounds are OFF. `zero_shows` is what each setting SHOWs when
    /// it is set to 0 (the operating system's default for the keepalive settings).
    struct Truth {
        server_off: Names,
        client_off: Names,
    }

    fn client_truth(kernel: &Kernel, defaults: &Defaults) -> Names {
        let mut off = Names::new();
        if kernel.user_timeout.is_none_or(|t| t.is_zero()) {
            off.insert("tcp_user_timeout".into());
        }
        if !kernel.keepalive {
            // no keepalive at all: the three keys are moot and `keepalives` is the one that is off
            off.insert("keepalives".into());
        } else {
            if kernel.idle == defaults.idle {
                off.insert("keepalives_idle".into());
            }
            if kernel.interval == defaults.interval {
                off.insert("keepalives_interval".into());
            }
            if kernel.retries == defaults.retries {
                off.insert("keepalives_retries".into());
            }
        }
        off
    }

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn qa_pg2c9_the_warn_names_what_the_real_server_and_the_real_kernel_leave_off() {
        let db = crate::pg_test_harness::TestDb::create()
            .await
            .expect("a test database");
        let config = Config::from_str(db.url()).expect("the test database url");
        let upstream_port = *config.get_ports().first().expect("a port");
        let upstream: SocketAddr = format!("127.0.0.1:{upstream_port}").parse().unwrap();
        // the test database is on this host's loopback or on a host name: resolve the first address of the host
        let upstream = match config.get_hosts().first() {
            Some(tokio_postgres::config::Host::Tcp(host)) => {
                tokio::net::lookup_host((host.as_str(), upstream_port))
                    .await
                    .ok()
                    .and_then(|mut it| it.next())
                    .unwrap_or(upstream)
            }
            _ => upstream,
        };
        let proxy = forwarder(upstream).await;
        let database = config.get_dbname().expect("a database name").to_string();
        let user = config.get_user().expect("a user").to_string();
        let defaults = kernel_defaults();

        // what each of the four settings SHOWs when it is set to zero
        let zero_shows = {
            let mut dial = Config::new();
            dial.host("127.0.0.1")
                .port(proxy.port())
                .user(&user)
                .dbname(&database)
                .options("-c tcp_keepalives_idle=0 -c tcp_keepalives_interval=0 -c tcp_keepalives_count=0 -c tcp_user_timeout=0");
            let (client, connection) = dial
                .connect(tokio_postgres::NoTls)
                .await
                .expect("a control connection");
            tokio::spawn(connection);
            let mut shows = std::collections::BTreeMap::new();
            for name in SERVER_NAMES {
                shows.insert(name, setting(&client, name).await);
            }
            shows
        };

        let mut connected = 0;
        let mut refused: Vec<String> = Vec::new();
        let mut disagreements: Vec<String> = Vec::new();
        let mut silent_losses_said = 0;
        for (label, operator) in all_shapes(proxy.port(), &database) {
            // the user the test database has may not be `postgres`: the shapes name `postgres`; replace it (a trust-authenticated test server)
            let operator = operator
                .replace("postgres@", &format!("{user}@"))
                .replace("user=postgres", &format!("user={user}"));
            let operator = operator.replace("Username=postgres", &format!("Username={user}"));
            let normalized = match normalize_pg_connection_string(&operator) {
                Ok(n) => n,
                Err(_) => {
                    refused.push(format!("{label}: not a form the in-tree pool reads"));
                    continue;
                }
            };
            let said = disabled_bounds(&normalized, Some(&SocketGuard::production()), None, None);
            let client = match crate::pg_pool::connect_postgres_within(
                &operator,
                "qapg9",
                Duration::from_secs(10),
            )
            .await
            {
                Ok(client) => client,
                Err(e) => {
                    // not a silent loss: the start fails (the driver refuses the string, or the server refuses a value, or the kernel a number)
                    let reason = format!("{e:#}");
                    refused.push(format!(
                        "{label}: refused ({})",
                        reason.chars().take(110).collect::<String>()
                    ));
                    continue;
                }
            };
            connected += 1;
            let mut sockets = sockets_to(proxy);
            // (every connection this test opens is dropped before the next shape, so the one socket the forwarder has now is this one;
            // a socket left by a failed shape would show here and is refused as ambiguous)
            let kernel = if sockets.len() == 1 {
                sockets.pop()
            } else {
                None
            };
            let mut truth = Truth {
                server_off: Names::new(),
                client_off: Names::new(),
            };
            for name in SERVER_NAMES {
                if setting(&client, name).await == zero_shows[name] {
                    truth.server_off.insert(name.to_string());
                }
            }
            match &kernel {
                Some(kernel) => truth.client_off = client_truth(kernel, &defaults),
                None => {
                    disagreements.push(format!(
                        "{label}: {} sockets to the forwarder, expected one",
                        sockets.len() + 1
                    ));
                }
            }
            drop(client);
            if !said.is_empty() {
                silent_losses_said += 1;
            }
            // per side: the SERVER's four settings against what the server shows, the CLIENT's keys against what the kernel holds (the
            // three keepalive keys are moot when `keepalives` is off: the reader may name either)
            let said_server: Names = said
                .iter()
                .filter(|b| b.side == vezha_adapter_postgres::BoundSide::Server)
                .map(|b| b.name.to_string())
                .collect();
            let said_client = client_said(&said);
            let moot = truth.client_off.contains("keepalives");
            let is_moot = |name: &str| {
                moot && matches!(
                    name,
                    "keepalives_idle" | "keepalives_interval" | "keepalives_retries"
                )
            };
            for (side, said_side, real_side) in [
                ("server", &said_server, &truth.server_off),
                ("client", &said_client, &truth.client_off),
            ] {
                for name in real_side.difference(said_side) {
                    disagreements.push(format!(
                        "FALSE NEGATIVE {label}: {side} {name} is off and the WARN does not say it"
                    ));
                }
                for name in said_side.difference(real_side) {
                    if !is_moot(name) {
                        disagreements.push(format!(
                            "FALSE POSITIVE {label}: {side} {name} is said and is in force"
                        ));
                    }
                }
            }
            // the dropped connection closes its socket in the background: the next shape finds the forwarder with no socket of ours
            for _ in 0..500 {
                if sockets_to(proxy).is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        for line in &refused {
            eprintln!("qa_pg2c9 refused | {line}");
        }
        for line in &disagreements {
            eprintln!("qa_pg2c9 DISAGREEMENT | {line}");
        }
        eprintln!(
            "qa_pg2c9 real server and kernel: {} shapes, {connected} connected, {} refused (loud), {silent_losses_said} said at least one bound, {} disagreements",
            all_shapes(1, "d").len(),
            refused.len(),
            disagreements.len()
        );
        assert!(connected >= 100, "{connected}");
        assert!(
            disagreements.is_empty(),
            "the WARN disagrees with the real server or the real kernel:\n{}",
            disagreements.join("\n")
        );
    }

    /// The two settings only the repositories' pools send, `statement_timeout` and `lock_timeout` (milliseconds), in every spelling of the
    /// family, with the other settings in force: the WARN of a repositories' pool (`Some(15 s)`, `Some(2 s)`) against what the server shows
    /// for the connection the operator's `options` start (`0` is "no limit").
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn qa_pg2c9_the_statement_and_lock_bounds_against_the_real_server() {
        let db = crate::pg_test_harness::TestDb::create()
            .await
            .expect("a test database");
        let base = Config::from_str(db.url()).expect("the test database url");
        let mut connected = 0;
        let mut refused = 0;
        let mut disagreements: Vec<String> = Vec::new();
        for name in ["statement_timeout", "lock_timeout"] {
            for spelling in SPELLINGS {
                let replaced = format!("-c {name}={}", spelling.replace(' ', r"\ "));
                let other = if name == "statement_timeout" {
                    "-c lock_timeout=2000"
                } else {
                    "-c statement_timeout=15000"
                };
                let options = format!("{FULL} {other} {replaced}");
                // the same shapes with the spelled setting FIRST (the last of a name wins, so the order matters not here: the other is a
                // different name)
                let operator = format!("postgres://u@h/db?options={}", enc(&options));
                let said: Names = disabled_bounds(
                    &operator,
                    Some(&SocketGuard::production()),
                    Some(Duration::from_secs(15)),
                    Some(Duration::from_secs(2)),
                )
                .iter()
                .filter(|b| b.side == vezha_adapter_postgres::BoundSide::Server)
                .map(|b| b.name.to_string())
                .collect();
                let mut dial = base.clone();
                dial.options(&options);
                let (client, connection) = match dial.connect(tokio_postgres::NoTls).await {
                    Ok(pair) => pair,
                    Err(_) => {
                        refused += 1;
                        continue;
                    }
                };
                tokio::spawn(connection);
                connected += 1;
                // (a 1 ms statement bound would end the SHOW itself: that is the bound in force; a refusal here is "in force")
                let shown = client
                    .query_one(&format!("SHOW {name}"), &[])
                    .await
                    .map(|row| row.get::<_, String>(0));
                let off = matches!(shown.as_deref(), Ok("0"));
                if off != said.contains(name) {
                    disagreements.push(format!(
                        "{name} spelled {spelling:?}: the server shows {shown:?}, the WARN says it is off: {}",
                        said.contains(name)
                    ));
                }
                // the other settings are in force in this shape and must not be said
                for other_name in said.iter().filter(|n| n.as_str() != name) {
                    disagreements.push(format!(
                        "{name} spelled {spelling:?}: the WARN also says {other_name}"
                    ));
                }
            }
        }
        eprintln!(
            "qa_pg2c9 statement/lock: {connected} connected, {refused} refused (loud), {} disagreements",
            disagreements.len()
        );
        for line in &disagreements {
            eprintln!("qa_pg2c9 DISAGREEMENT | {line}");
        }
        assert!(connected >= 50, "{connected}");
        assert!(disagreements.is_empty(), "{disagreements:#?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// the in-tree pool's checkout counter (F-5 of the PG2c-8 QA, the in-tree half of the channel list's cost test)
// ---------------------------------------------------------------------------------------------------------------------------------------

/// `PgPool::checkouts` counts the connections a pool HANDED OUT and nothing else: per pool (no cross-talk), shared by the clones the app
/// state holds, exact under a crowd (no lost increment), not moved by a start or a warm-up, and NOT by a statement on a connection already
/// held (the documented limit of the channel list's cost test: that blind spot is pinned here, so the day it is closed this test says so).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c9_the_in_tree_checkout_counter_is_per_pool_and_counts_only_hand_outs() {
    use crate::pg_pool::{PgPool, PoolConfig};
    let db = crate::pg_test_harness::TestDb::create()
        .await
        .expect("a test database");
    let a = PgPool::with_config(db.url(), "qapg9-a", PoolConfig::new(8))
        .await
        .expect("pool a");
    let b = PgPool::with_config(db.url(), "qapg9-b", PoolConfig::new(2))
        .await
        .expect("pool b");
    assert_eq!(
        (a.checkouts(), b.checkouts()),
        (0, 0),
        "a start hands nothing out"
    );
    a.warm(3).await;
    assert_eq!(a.checkouts(), 0, "a warm-up hands nothing out");
    drop(a.get().await.expect("a checkout"));
    assert_eq!((a.checkouts(), b.checkouts()), (1, 0));
    // the app state holds clones of the pool: one counter
    let clone = a.clone();
    drop(clone.get().await.expect("a checkout through the clone"));
    assert_eq!(a.checkouts(), 2);
    for _ in 0..3 {
        drop(b.get().await.expect("a checkout of b"));
    }
    assert_eq!((a.checkouts(), b.checkouts()), (2, 3), "no cross-talk");
    // a crowd: every checkout is counted once (the pool is smaller than the crowd, so they queue)
    let mut crowd = Vec::new();
    for _ in 0..64 {
        let pool = a.clone();
        crowd.push(tokio::spawn(async move {
            let conn = pool.get().await.expect("a crowd checkout");
            conn.query("SELECT 1", &[]).await.expect("a statement");
        }));
    }
    for task in crowd {
        task.await.expect("a crowd task");
    }
    assert_eq!(a.checkouts(), 2 + 64, "no increment is lost");
    // the documented limit: statements on a connection that is already held are not checkouts
    let held = a.get().await.expect("a held connection");
    let before = a.checkouts();
    let calls_before = a.client_calls();
    for _ in 0..10 {
        held.query("SELECT 1", &[]).await.expect("a statement");
    }
    assert_eq!(
        a.checkouts(),
        before,
        "ten statements on one held connection are zero checkouts (the blind spot `s2b` of the channel list's cost test)"
    );
    // ... and they are ten client calls: what the cost test of the channel list reads beside the checkouts, so that blind spot is closed
    assert_eq!(
        a.client_calls() - calls_before,
        10,
        "one client call per statement"
    );
    // per pool: nothing moved on the other one
    let b_calls = b.client_calls();
    drop(b.get().await.expect("b"));
    assert_eq!(
        b.client_calls(),
        b_calls,
        "a checkout alone reaches no client"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// the harness warm-up (F-6 of the PG2c-8 QA, the test-harness half)
// ---------------------------------------------------------------------------------------------------------------------------------------

/// The warm-up is for FOUR pools (the dev's two database tests stall ONE connect, which only the first pool it asks meets, so a warm-up that
/// dropped the directory, favourites or notification pool stayed green): on a cold app every pool opens exactly one connection, counted at
/// the forwarding endpoint, and none is refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c9_the_harness_warm_up_opens_one_connection_on_each_of_the_four_pools() {
    use crate::db_fault_harness::FaultyPostgres;
    use crate::http_harness::{TestApp, warm_adapter_pools};
    let db = crate::pg_test_harness::TestDb::create()
        .await
        .expect("a test database");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    let before = endpoint.accepted();
    let refused = warm_adapter_pools(&app.state).await;
    assert_eq!(refused, 0, "a healthy database refuses no warm-up read");
    assert_eq!(
        endpoint.accepted() - before,
        4,
        "one first connection for each of the account, directory, favourites and notification pools"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// the gate the pool's start is given (plant N3 of the QA survived the dev's tests: `with_config_warning_to` ignoring its `gate` argument)
// ---------------------------------------------------------------------------------------------------------------------------------------

/// The gate handed to `PgPool::with_config_warning_to` is the gate it uses: the same label and set of settings through two gates writes
/// two lines, and through the first one again none. (Every test of the dev's uses labels and sets of its own, so a start that used the
/// process's gate for everything gave the same lines.)
#[tokio::test]
async fn qa_pg2c9_the_gate_given_to_a_pool_start_is_the_gate_it_uses() {
    use crate::auth_db_outage_tests::capture_warnings;
    use crate::pg_bounds_warning::{BoundsGate, KEYS, WARNING_INTERVAL};
    use crate::pg_pool::{PgPool, PoolConfig};
    let (log, _guard) = capture_warnings();
    // a port nobody listens on: the start fails at the dial, after the line
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        listener.local_addr().expect("its address").port()
    };
    let url = format!("postgres://u@127.0.0.1:{port}/d?options=-c%20search_path%3Dqapg9gate");
    let label = "qapg9-gate-label";
    let lines = || {
        log.text()
            .lines()
            .filter(|line| line.contains(&format!("in-tree {label} pool would set")))
            .count()
    };
    let (first, second) = (
        BoundsGate::new(WARNING_INTERVAL, KEYS),
        BoundsGate::new(WARNING_INTERVAL, KEYS),
    );
    for (gate, expected, why) in [
        (&first, 1, "the first gate has not seen it: written"),
        (&second, 2, "the second gate has not seen it: written too"),
        (&first, 2, "the first gate has: held back"),
        (&second, 2, "the second gate has: held back"),
    ] {
        assert!(
            PgPool::with_config_warning_to(&url, label, PoolConfig::new(1), gate)
                .await
                .is_err()
        );
        assert_eq!(lines(), expected, "{why}");
    }
}
