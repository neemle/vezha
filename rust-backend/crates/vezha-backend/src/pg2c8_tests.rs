//! VEZHA-35 PG2c-8: what the composition root says when the operator's connection string disables the bounds the pools set (the start-up
//! WARN), and that a `sslnegotiation` this build cannot run is refused before any dial. The adapter's own strings are
//! `vezha-adapter-postgres` `config::tests`; the application-level counter is `activity::tests` there and the channel list's test
//! (`s7d1`); the deterministic warm-pool crowd is `vezha33_f2_tests::warm`. Plain tier: no server, no sleeping; the clock of the gate is an
//! `Instant` the test moves.

use std::time::{Duration, Instant};

use vezha_adapter_postgres::{BoundCause, BoundSide, SocketGuard, disabled_bounds};

use crate::auth_db_outage_tests::capture_warnings;
use crate::bootstrap::config::{
    normalize_pg_connection_string, open_pg_adapters, open_pg_adapters_warning_to,
    repositories_disabled_bounds, warn_in_tree_disabled_bounds, warn_repositories_disabled_bounds,
};
use crate::pg_bounds_warning::{BoundsGate, KEYS, WARNING_INTERVAL, warn_disabled_bounds};

const SECRET: &str = "Pg2c8-S3cret-Pw";
const HOST: &str = "db.pg2c8.invalid";

/// A fresh gate: the production gate is the process's, shared by every test that builds the adapters.
fn gate() -> BoundsGate {
    BoundsGate::new(WARNING_INTERVAL, KEYS)
}

fn url_with(query: &str) -> String {
    format!("postgres://app:{SECRET}@{HOST}:5432/vezha?{query}")
}

/// The six names of a directory pool's server-side set, in the order the adapter sends them.
const SERVER_SIX: [&str; 6] = [
    "statement_timeout",
    "lock_timeout",
    "tcp_keepalives_idle",
    "tcp_keepalives_interval",
    "tcp_keepalives_count",
    "tcp_user_timeout",
];

fn lines_with(log: &crate::auth_db_outage_tests::LogBuffer, needle: &str) -> Vec<String> {
    log.text()
        .lines()
        .filter(|line| line.contains(needle))
        .map(str::to_string)
        .collect()
}

/// Item 1: a string that sets `options` still builds the four pools (a start that worked before the bounds existed keeps working), and
/// says so, ONCE, with every bound that is gone: the server's dead-client detection and the statement and lock bounds.
#[test]
fn a_connection_string_with_its_own_options_is_accepted_and_says_once_which_bounds_are_gone() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    let url = url_with("options=-c%20search_path%3Dpublic");
    assert!(open_pg_adapters_warning_to(&url, 10, &gate).is_ok());
    let lines = lines_with(&log, "disables");
    assert_eq!(lines.len(), 1, "one line for the four pools: {lines:?}");
    let line = &lines[0];
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("repositories' pools"), "{line}");
    for name in SERVER_SIX {
        let described =
            format!("{name} (server options: the connection string sets its own `options`)");
        assert!(line.contains(&described), "the line names {name}: {line}");
    }
    // a second start of the same configuration (a restart loop inside the process, a second composition) adds nothing
    assert!(open_pg_adapters_warning_to(&url, 10, &gate).is_ok());
    assert_eq!(lines_with(&log, "disables").len(), 1);
}

/// What the operator's string does not disable it does not hear about.
#[test]
fn a_connection_string_that_leaves_the_bounds_alone_says_nothing() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    for url in [
        url_with("sslmode=disable"),
        url_with("sslmode=disable&application_name=x&tcp_user_timeout=15"),
        // the operator's key with a value is the operator's: not a disabled bound
        url_with("keepalives_idle=20&keepalives_interval=3"),
    ] {
        assert!(
            open_pg_adapters_warning_to(&url, 10, &gate).is_ok(),
            "{url}"
        );
        assert!(repositories_disabled_bounds(&url).is_empty(), "{url}");
        assert!(!warn_repositories_disabled_bounds(
            &url,
            &gate,
            Instant::now()
        ));
    }
    // the .NET form carries no `options` and no kernel keys
    let dotnet = format!("Host={HOST};Database=vezha;Username=app;Password={SECRET}");
    assert!(open_pg_adapters_warning_to(&dotnet, 10, &gate).is_ok());
    assert!(!warn_in_tree_disabled_bounds(
        &dotnet,
        &gate,
        Instant::now()
    ));
    assert!(lines_with(&log, "disables").is_empty(), "{}", log.text());
}

/// The line holds setting names and causes and nothing of the connection string: no password, no host, no user, no database, no value
/// of the operator's `options`, whatever else the log says on the way.
#[test]
fn the_line_names_settings_and_causes_and_nothing_of_the_string() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    let url = url_with(
        "options=-c%20search_path%3Dsecret_schema%20-c%20tcp_keepalives_idle%3D0&application_name=pw-in-name&keepalives=0",
    );
    assert!(open_pg_adapters_warning_to(&url, 10, &gate).is_ok());
    assert!(warn_in_tree_disabled_bounds(&url, &gate, Instant::now()));
    let text = log.text();
    assert!(!lines_with(&log, "disables").is_empty(), "{text}");
    for forbidden in [
        SECRET,
        HOST,
        "app:",
        "@db",
        "5432",
        "/vezha",
        "search_path",
        "secret_schema",
        "pw-in-name",
        "postgres://",
    ] {
        assert!(
            !text.contains(forbidden),
            "the log must not hold `{forbidden}`: {text}"
        );
    }
    // the zero the operator wrote and the client's `keepalives=0` are named
    assert!(
        text.contains("tcp_keepalives_idle (server options: the connection string sets it to 0)"),
        "{text}"
    );
    assert!(
        text.contains("keepalives (client socket: the connection string sets it to 0)"),
        "{text}"
    );
}

/// The gate: the same line (same pool kind, same settings) is held back inside the interval and comes back after it carrying the count of
/// the lines held back; another pool kind or another set of settings is its own line.
#[test]
fn the_same_line_is_held_back_for_the_interval_and_a_different_one_is_its_own() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    let bounds = disabled_bounds(
        &url_with("options=x"),
        Some(&SocketGuard::production()),
        None,
        None,
    );
    assert_eq!(bounds.len(), 4);
    let start = Instant::now();
    assert!(warn_disabled_bounds(&gate, start, "pool a", &bounds));
    assert!(!warn_disabled_bounds(
        &gate,
        start + Duration::from_secs(1),
        "pool a",
        &bounds
    ));
    assert!(!warn_disabled_bounds(
        &gate,
        start + WARNING_INTERVAL - Duration::from_secs(1),
        "pool a",
        &bounds
    ));
    // another pool kind: its own line at once
    assert!(warn_disabled_bounds(
        &gate,
        start + Duration::from_secs(2),
        "pool b",
        &bounds
    ));
    // another set of settings for the same kind: its own line at once
    assert!(warn_disabled_bounds(
        &gate,
        start + Duration::from_secs(3),
        "pool a",
        &bounds[..2]
    ));
    // after the interval the first comes back, with the two it held back
    assert!(warn_disabled_bounds(
        &gate,
        start + WARNING_INTERVAL + Duration::from_secs(1),
        "pool a",
        &bounds
    ));
    let lines = lines_with(&log, "disables");
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(lines[3].contains("held_back=2"), "{}", lines[3]);
    // nothing to say, nothing written
    assert!(!warn_disabled_bounds(
        &gate,
        start + Duration::from_secs(5),
        "pool c",
        &[]
    ));
    assert_eq!(lines_with(&log, "disables").len(), 4);
}

/// The in-tree pool says the same for ITS bounds: the server's four (it has no statement or lock bound), and the kernel keys the operator
/// set to zero.
#[test]
fn the_in_tree_pool_says_the_same_for_its_own_bounds() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    assert!(warn_in_tree_disabled_bounds(
        &url_with("options=-c%20work_mem%3D1MB&tcp_user_timeout=0"),
        &gate,
        Instant::now()
    ));
    let lines = lines_with(&log, "disables");
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert!(line.contains("in-tree business pool"), "{line}");
    for name in &SERVER_SIX[2..] {
        let described =
            format!("{name} (server options: the connection string sets its own `options`)");
        assert!(line.contains(&described), "{name}: {line}");
    }
    for not_its_bound in ["statement_timeout", "lock_timeout"] {
        assert!(
            !line.contains(not_its_bound),
            "the in-tree pool sets no {not_its_bound}: {line}"
        );
    }
    assert!(
        line.contains("tcp_user_timeout (client socket: the connection string sets it to 0)"),
        "{line}"
    );
    // a string the normaliser refuses is not the place to say anything (the start fails with its own error)
    assert!(!warn_in_tree_disabled_bounds(
        "Host=h;Username=u",
        &gate,
        Instant::now()
    ));
}

/// The data under the line: which side and which cause, for a mix of the operator's choices.
#[test]
fn the_repositories_set_names_each_bound_with_its_side_and_cause() {
    let got: Vec<_> = repositories_disabled_bounds(&url_with(
        "options=-c%20tcp_keepalives_count%3D0%20-c%20statement_timeout%3D5000&keepalives_retries=0",
    ))
    .into_iter()
    .map(|b| (b.name, b.side, b.cause))
    .collect();
    assert_eq!(
        got,
        vec![
            (
                "lock_timeout",
                BoundSide::Server,
                BoundCause::NotInOperatorOptions
            ),
            (
                "tcp_keepalives_idle",
                BoundSide::Server,
                BoundCause::NotInOperatorOptions
            ),
            (
                "tcp_keepalives_interval",
                BoundSide::Server,
                BoundCause::NotInOperatorOptions
            ),
            (
                "tcp_keepalives_count",
                BoundSide::Server,
                BoundCause::SetToZero
            ),
            (
                "tcp_user_timeout",
                BoundSide::Server,
                BoundCause::NotInOperatorOptions
            ),
            // (VEZHA-29 S-RAW-2c: the plan cache mode, the pool's last server-side setting)
            (
                "plan_cache_mode",
                BoundSide::Server,
                BoundCause::NotInOperatorOptions
            ),
            (
                "keepalives_retries",
                BoundSide::Client,
                BoundCause::SetToZero
            ),
        ]
    );
}

/// The call sites: the production entry points use the process's own gate (a test that builds its own would not tell), and the in-tree
/// pool's start says it before it dials.
#[test]
fn the_production_entry_points_write_through_the_process_gate() {
    let main = crate::source_corpus::MAIN;
    let body = |signature: &str| {
        let at = main
            .find(signature)
            .unwrap_or_else(|| panic!("{signature}"));
        let body = &main[at..];
        body[..body.find("\n}\n").expect("the end of the function")].to_string()
    };
    let adapters = body("fn open_pg_adapters(");
    assert!(
        adapters.contains("open_pg_adapters_warning_to(")
            && adapters.contains("&crate::pg_bounds_warning::PROCESS_GATE"),
        "{adapters}"
    );
    let with_gate = body("fn open_pg_adapters_warning_to(");
    assert!(
        with_gate.contains("warn_repositories_disabled_bounds(connection, gate,"),
        "{with_gate}"
    );
    // (PG2c-9, F-2 of the PG2c-8 QA: the in-tree pool's WARN moved from `open_business_pool`, the business API's start alone, into the
    // pool's own start, `PgPool::with_config_warning_to`, so that all six starts of an in-tree pool write it; the property pinned here is
    // the same, the call is before the dial and uses the process's own gate. `qa_pg2c8_every_production_start_of_an_in_tree_pool_..`
    // pins the six starts and the chain `new` -> `with_config` -> this one, and `pg2c9_tests` the behaviour of every label.)
    // (`pg_pool.rs` is outside the corpus: read its production text itself)
    let pool_file = include_str!("pg_pool.rs").replace("\r\n", "\n");
    let pool_file = &pool_file[..crate::source_corpus::production_end(&pool_file)];
    let pool_body = |signature: &str| {
        let at = pool_file
            .find(signature)
            .unwrap_or_else(|| panic!("{signature}"));
        pool_file[at..]
            .split("\n    }\n")
            .next()
            .expect("the end of the method")
            .to_string()
    };
    let pool = pool_body("async fn with_config(");
    assert!(
        pool.contains("&crate::pg_bounds_warning::PROCESS_GATE"),
        "{pool}"
    );
    let start = pool_body("async fn with_config_warning_to(");
    let warned = start
        .find("warn_in_tree_pool_disabled_bounds(")
        .expect("the in-tree WARN");
    let dialled = start.find("connect_postgres(").expect("the pool's dial");
    assert!(
        warned < dialled,
        "the WARN is written before the pool dials: {start}"
    );
    let business = body("async fn open_business_pool(");
    assert!(
        !business.contains("warn_in_tree_disabled_bounds("),
        "the business pool's start does not write a second line of its own: {business}"
    );
    // the gate of the process outlives a start: one line per hour
    assert_eq!(WARNING_INTERVAL, Duration::from_secs(3600));
    // (the entry point itself still builds, with or without the WARN)
    assert!(open_pg_adapters(&url_with("sslmode=disable"), 10).is_ok());
}

/// Item 2: `sslnegotiation=direct` (and every other value but `postgres`) is refused BEFORE any dial, by every user of the string: the
/// normaliser of the in-tree pool, the in-tree connect and the start of the in-tree business pool, and the construction of the
/// repositories' pools; the text names the key and holds nothing of the string. The address answers nothing: a dial would say "connect".
#[tokio::test]
async fn sslnegotiation_other_than_postgres_is_refused_before_any_dial_by_every_pool() {
    for query in [
        "sslnegotiation=direct",
        "sslnegotiation=Direct",
        "sslnegotiation=%64irect",
        "sslnegotiation=direct%20",
        "sslnegotiation=",
        "sslmode=disable&sslnegotiation=postgres&sslnegotiation=direct",
        "SslNegotiation=direct",
        "ssl%6Eegotiation=direct",
    ] {
        let url = format!("postgres://app:{SECRET}@127.0.0.1:1/vezha?{query}");
        let refused = normalize_pg_connection_string(&url).expect_err(query);
        let text = format!("{refused:#}");
        assert!(text.contains("sslnegotiation"), "{query}: {text}");
        assert!(
            !text.contains(SECRET) && !text.contains("127.0.0.1"),
            "{query}: {text}"
        );
        // the in-tree connect: refused by the normaliser, not by a connect that failed
        let connect =
            crate::pg_pool::connect_postgres_within(&url, "pg2c8", Duration::from_secs(5))
                .await
                .expect_err(query);
        let text = format!("{connect:#}");
        assert!(
            text.contains("sslnegotiation") && !text.contains("failed to connect"),
            "{query}: {text}"
        );
        assert!(!text.contains(SECRET), "{query}: {text}");
        // the start of the in-tree business pool
        let start = crate::bootstrap::config::open_business_pool(&url)
            .await
            .map(|_| ())
            .expect_err(query);
        let text = format!("{start:#}");
        assert!(
            text.contains("sslnegotiation") && !text.contains(SECRET),
            "{query}: {text}"
        );
        // the repositories' pools: refused at the construction of the configuration
        let adapters = open_pg_adapters(&url, 10).map(|_| ()).expect_err(query);
        let text = format!("{adapters:#}");
        assert!(
            text.contains("sslnegotiation") && !text.contains(SECRET),
            "{query}: {text}"
        );
    }
    // `postgres` is the plain start: accepted (the address still answers nothing; only the construction is asked here)
    let ok = format!("postgres://app:{SECRET}@127.0.0.1:1/vezha?sslnegotiation=postgres");
    assert!(normalize_pg_connection_string(&ok).is_ok());
    assert!(open_pg_adapters(&ok, 10).is_ok());
}
