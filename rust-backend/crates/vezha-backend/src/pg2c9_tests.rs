//! VEZHA-35 PG2c-9: the start-up WARN of an operator's connection string that disables the bounds of a pool is written for EVERY start of an
//! in-tree pool (F-2 of the PG2c-8 QA); the other items of the slice have their tests where their code is (`vezha-adapter-postgres`
//! `bounds::tests` for the reader, `qa_pg2c8_tests` for the differential against the driver, `s7d1` for the channel list's cost and
//! `characterization` for the harness warm-up). Plain tier: no server, no sleeping; the gate of the WARN is the test's own.

use std::collections::BTreeSet;

use crate::auth_db_outage_tests::capture_warnings;
use crate::pg_bounds_warning::{BoundsGate, KEYS, WARNING_INTERVAL};
use crate::pg_pool::{PgPool, PoolConfig};

/// The labels the production starts of an in-tree pool give `PgPool::new` (the API's business and metrics pools, the gRPC runtime's business
/// pool, the alert evaluator's two and the notification worker's one): `qa_pg2c8_tests` pins that this is the set the source has.
pub(crate) const PRODUCTION_POOL_LABELS: [&str; 5] = [
    "business",
    "metrics",
    "alert-business",
    "alert-metrics",
    "notify-business",
];

const SECRET: &str = "Pg2c9-S3cret-Pw";
const DATABASE: &str = "pg2c9canarydb";

fn gate() -> BoundsGate {
    BoundsGate::new(WARNING_INTERVAL, KEYS)
}

/// A string for a port nobody listens on (the dial is refused at once): the start fails, and what it wrote before it dialled is what the
/// test reads. The `options` of the string replace the pool's own, so it disables the four dead-client settings.
fn refused_url(options: &str) -> String {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        listener.local_addr().expect("its address").port()
    };
    format!("postgres://app:{SECRET}@127.0.0.1:{port}/{DATABASE}?{options}")
}

fn lines(log: &crate::auth_db_outage_tests::LogBuffer) -> Vec<String> {
    log.text()
        .lines()
        .filter(|line| line.contains("disables"))
        .map(str::to_string)
        .collect()
}

/// F-2 of the PG2c-8 QA, the behaviour: every label production starts a pool with writes its own line (the pool kind in it is
/// `in-tree <label> pool`), before the dial (the start fails here, nothing listens, and the line is there), names the settings and the
/// cause, holds nothing of the string, and says it once per pool kind and set of settings inside the interval.
#[tokio::test]
async fn every_in_tree_pool_start_writes_the_warn_for_its_own_label_before_it_dials() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    let url = refused_url("options=-c%20search_path%3Dpublic");
    for label in PRODUCTION_POOL_LABELS {
        let before = lines(&log).len();
        let started = PgPool::with_config_warning_to(&url, label, PoolConfig::new(1), &gate).await;
        assert!(started.is_err(), "{label}: nothing listens");
        let all = lines(&log);
        assert_eq!(all.len(), before + 1, "{label}: one new line: {all:?}");
        let line = all.last().unwrap();
        assert!(
            line.contains(&format!("the in-tree {label} pool would set")),
            "{label}: {line}"
        );
        assert!(
            line.contains(
                "tcp_keepalives_idle (server options: the connection string sets its own `options`)"
            ),
            "{label}: {line}"
        );
        // the in-tree pool has no statement or lock bound of its own
        assert!(
            !line.contains("statement_timeout") && !line.contains("lock_timeout"),
            "{label}: {line}"
        );
        for forbidden in [SECRET, "127.0.0.1", "search_path", DATABASE, "app:"] {
            assert!(!line.contains(forbidden), "{label}: {line}");
        }
    }
    assert_eq!(lines(&log).len(), PRODUCTION_POOL_LABELS.len());
    // the same label and set again inside the interval: held back; a label that was never started is its own line
    let before = lines(&log).len();
    assert!(
        PgPool::with_config_warning_to(&url, "business", PoolConfig::new(1), &gate)
            .await
            .is_err()
    );
    assert_eq!(lines(&log).len(), before, "the second start is held back");
    assert!(
        PgPool::with_config_warning_to(&url, "a-seventh", PoolConfig::new(1), &gate)
            .await
            .is_err()
    );
    assert_eq!(
        lines(&log).len(),
        before + 1,
        "another pool kind is its own"
    );
    // the whole set is distinct lines: the labels are told apart
    let distinct: BTreeSet<String> = lines(&log)
        .iter()
        .map(|l| {
            l.split("the in-tree ")
                .nth(1)
                .unwrap()
                .split(" pool")
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(distinct.len(), PRODUCTION_POOL_LABELS.len() + 1);
}

/// A string that does not disable anything writes nothing, at any label (a start with no `options` and no zero key is silent).
#[tokio::test]
async fn a_string_that_disables_nothing_writes_no_line_at_any_label() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    let url = refused_url("sslmode=disable");
    for label in PRODUCTION_POOL_LABELS {
        assert!(
            PgPool::with_config_warning_to(&url, label, PoolConfig::new(1), &gate)
                .await
                .is_err()
        );
    }
    assert!(lines(&log).is_empty(), "{:?}", lines(&log));
}

/// The kernel keys count the same way: a zero client key is a disabled bound at every label too.
#[tokio::test]
async fn a_zero_kernel_key_is_said_at_every_label_too() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    let url = refused_url("tcp_user_timeout=0&keepalives_idle=-1");
    for label in ["metrics", "alert-metrics"] {
        assert!(
            PgPool::with_config_warning_to(&url, label, PoolConfig::new(1), &gate)
                .await
                .is_err()
        );
    }
    let all = lines(&log);
    assert_eq!(all.len(), 2, "{all:?}");
    for line in &all {
        assert!(
            line.contains("tcp_user_timeout (client socket: the connection string sets it to 0)"),
            "{line}"
        );
        assert!(
            line.contains(
                "keepalives_idle (client socket: the connection string sets it to a value the driver ignores (not above 0))"
            ),
            "{line}"
        );
    }
}

/// F-6: the harness warm-up asks a pool again while it refuses (the pool's hold-off after a failed connect is 1 to 3 s in the product's
/// own configuration, which the harness's apps use: a warm-up that gave up at the first refusal would leave the pool cooling down for the
/// test's first request, worse than no warm-up) and stops at the first answer; and it does not wait for ever on a pool that never answers.
#[tokio::test]
async fn the_warm_up_asks_again_while_a_pool_refuses_and_stops_at_the_first_answer() {
    use crate::http_harness::until_served;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    let calls = AtomicUsize::new(0);
    let mut refused = 0;
    until_served(
        Instant::now() + Duration::from_secs(60),
        &mut refused,
        || {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            async move { if call < 2 { Err("refused") } else { Ok(()) } }
        },
    )
    .await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "asked until the first answer"
    );
    assert_eq!(refused, 2);
    // a pool that never answers: asked once more after the deadline has passed, and no more
    let calls = AtomicUsize::new(0);
    let mut refused = 0;
    until_served(Instant::now(), &mut refused, || {
        calls.fetch_add(1, Ordering::SeqCst);
        async { Err::<(), _>("refused") }
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1, "given up at the deadline");
    assert_eq!(refused, 1);
}

/// F-6: every app the characterization harness builds on a database has its pools warmed before the test's first request, after the app is
/// built and before it is handed out (the source of the one builder, `build_database_app_in_zone`; `shared_db()` and `own_db()` cases both
/// come through it).
#[test]
fn the_characterization_builder_warms_the_adapter_pools_before_it_hands_the_app_out() {
    let source = include_str!("characterization.rs").replace("\r\n", "\n");
    let at = source
        .find("pub(crate) async fn build_database_app_in_zone(")
        .expect("the builder");
    let body = source[at..].split("\n}\n").next().expect("its end");
    let built = body
        .find("builder.build().await")
        .expect("the app is built");
    let warmed = body
        .find("crate::http_harness::warm_adapter_pools(&app.state).await")
        .expect("the pools are warmed");
    // (the LAST `Built {` is the value returned; the first is the signature's)
    let returned = body.rfind("Built {").expect("the app is handed out");
    assert!(built < warmed && warmed < returned, "{body}");
}

// ---- batch 15 integration (PG2c-9 x S-RAW-3, QF-6 of the S-RAW-3 QA): the MCP store of the standalone ingress ---------------------------
//
// S-RAW-3 gave `MODE=ingress` a store on the repositories' pools (`open_mcp_store`, through `lazy_repositories`) that skipped the start-up
// WARN of `open_pg_adapters_warning_to`. The tests below are ADDITIONS (no test of PG2c-8, PG2c-9 or S-RAW-3 was changed or weakened): the
// behaviour of the store's start, and the enumeration of the production starts of the repositories' pools, which turns red when a pool-like
// start of that family appears without the WARN in front of it.

/// A string that sets its own `options` (the four dead-client settings and the statement and lock bounds are then the operator's).
fn operator_url() -> String {
    format!(
        "postgres://app:{SECRET}@db.pg2c9.invalid:5432/{DATABASE}?options=-c%20search_path%3Dsecret_schema"
    )
}

/// The standalone ingress's MCP store says what the operator's string disables, once, in the words of the repositories' pools (the same line
/// `open_pg_adapters_warning_to` writes for the same string, which shares the gate and holds the second one back), and nothing of the string.
#[test]
fn the_standalone_mcp_store_writes_the_repositories_warn_once_and_nothing_of_the_string() {
    use crate::bootstrap::config::{open_mcp_store_warning_to, open_pg_adapters_warning_to};
    let url = operator_url();
    let (log, _guard) = capture_warnings();
    let gate = gate();
    assert!(open_mcp_store_warning_to(&url, 10, &gate).is_ok());
    let written = lines(&log);
    assert_eq!(written.len(), 1, "one line: {written:?}");
    let line = &written[0];
    assert!(line.contains("repositories' pools"), "{line}");
    for name in [
        "statement_timeout",
        "lock_timeout",
        "tcp_keepalives_idle",
        "tcp_keepalives_interval",
        "tcp_keepalives_count",
        "tcp_user_timeout",
    ] {
        assert!(line.contains(name), "the line names {name}: {line}");
    }
    for forbidden in [
        SECRET,
        "db.pg2c9.invalid",
        DATABASE,
        "search_path",
        "secret_schema",
        "app:",
        "postgres://",
    ] {
        assert!(!line.contains(forbidden), "`{forbidden}` in {line}");
    }
    // a second start of the store, and the business API's own start of the same pools, inside the interval: held back
    assert!(open_mcp_store_warning_to(&url, 10, &gate).is_ok());
    assert!(open_pg_adapters_warning_to(&url, 10, &gate).is_ok());
    assert_eq!(lines(&log).len(), 1, "{:?}", lines(&log));
    // the line is the line of the business API's start (same pool kind, same words): a fresh gate makes it write it too
    let other_gate = BoundsGate::new(WARNING_INTERVAL, KEYS);
    assert!(open_pg_adapters_warning_to(&url, 10, &other_gate).is_ok());
    let all = lines(&log);
    assert_eq!(all.len(), 2, "{all:?}");
    let words = |line: &str| line.split("WARN").nth(1).unwrap_or(line).to_string();
    assert_eq!(words(&all[0]), words(&all[1]));
}

/// What the operator's string leaves alone the store does not hear about, and a string the pools refuse is refused BEFORE the line is
/// written (the order of `open_pg_adapters_warning_to`: configuration, WARN, pools).
#[test]
fn the_standalone_mcp_store_is_silent_for_a_clean_string_and_refuses_before_it_writes() {
    use crate::bootstrap::config::open_mcp_store_warning_to;
    let (log, _guard) = capture_warnings();
    let gate = gate();
    for clean in [
        format!("postgres://app:{SECRET}@db.pg2c9.invalid:5432/{DATABASE}?sslmode=disable"),
        format!(
            "postgres://app:{SECRET}@db.pg2c9.invalid:5432/{DATABASE}?keepalives_idle=20&keepalives_interval=3"
        ),
    ] {
        assert!(
            open_mcp_store_warning_to(&clean, 10, &gate).is_ok(),
            "{clean}"
        );
    }
    assert!(lines(&log).is_empty(), "{:?}", lines(&log));
    let refused = format!(
        "postgres://app:{SECRET}@db.pg2c9.invalid:5432/{DATABASE}?options=-c%20search_path%3Dpublic&sslnegotiation=direct"
    );
    let error = open_mcp_store_warning_to(&refused, 10, &gate)
        .map(|_| ())
        .expect_err("a sslnegotiation this build cannot run");
    let text = format!("{error:#}");
    assert!(
        text.contains("sslnegotiation") && !text.contains(SECRET),
        "{text}"
    );
    assert!(lines(&log).is_empty(), "{:?}", lines(&log));
}

/// The enumeration of the production starts of the repositories' pools (the in-tree pools' is
/// `qa_pg2c8_every_production_start_of_an_in_tree_pool_is_known_and_says_whether_it_warns`): `PgRepositories` is built in ONE helper
/// (`lazy_repositories`), the production callers of the helper are exactly the two that write the WARN first (the business API's pools,
/// the standalone ingress's MCP store), the production callers of `open_pg_adapters_on` are the one that writes it, `open_mcp_store` is
/// reached from the gRPC runtime's start alone, and in both entry points the WARN is in front of the pools. A third start of the family
/// (a store of another module on a lazy pool, a standalone mode with a repository) is a decision: change the list, and say in the same
/// commit where its WARN is.
#[test]
fn every_production_start_of_the_repositories_pools_writes_the_warn_before_it_builds_them() {
    let main = crate::source_corpus::MAIN;
    // the top-level function that holds `at` (the nearest `fn` that starts a line before it) and whether that item is test-only
    let enclosing = |at: usize| -> (String, bool) {
        let before = &main[..at];
        let start = before
            .rfind("\nfn ")
            .into_iter()
            .chain(before.rfind("\nasync fn "))
            .max()
            .expect("a top-level function")
            + 1;
        let name: String = main[start..]
            .trim_start_matches("async ")
            .trim_start_matches("fn ")
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let test_only = main[..start]
            .trim_end_matches('\n')
            .lines()
            .next_back()
            .is_some_and(|line| line.trim() == "#[cfg(test)]");
        (name, test_only)
    };
    let callers = |needle: &str, definition: &str| -> BTreeSet<(String, bool)> {
        main.match_indices(needle)
            .map(|(at, _)| enclosing(at))
            .filter(|(name, _)| name != definition)
            .collect()
    };
    let production = |set: BTreeSet<(String, bool)>| -> BTreeSet<String> {
        set.into_iter()
            .filter(|(_, test_only)| !test_only)
            .map(|(name, _)| name)
            .collect()
    };
    let named = |names: &[&str]| -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    };
    assert_eq!(
        production(callers("lazy_repositories(", "lazy_repositories")),
        named(&[
            "open_mcp_store_warning_to",
            "open_pg_adapters_on",
            // VEZHA-29 S-RAW-12: the notification worker's store of the dead letters and the link tokens (checked below: the WARN first)
            "open_personal_channels",
        ]),
        "a production start of the repositories' pools appeared or went: update the list on purpose, with its WARN"
    );
    assert_eq!(
        production(callers("open_pg_adapters_on(", "open_pg_adapters_on")),
        named(&["open_pg_adapters_warning_to"]),
        "`open_pg_adapters_on` is reached from the one start that writes the WARN (the test-only seams are `#[cfg(test)]`)"
    );
    assert_eq!(
        production(callers("open_mcp_store(", "open_mcp_store")),
        named(&["build_grpc_runtime_state"]),
        "the standalone store is built by the gRPC runtime's start alone"
    );
    assert_eq!(
        main.matches("PgRepositories::lazy(").count(),
        1,
        "`lazy_repositories` is the one place"
    );
    // the order inside both entry points: the WARN, then the pools
    let body = |signature: &str| {
        let at = main
            .find(signature)
            .unwrap_or_else(|| panic!("{signature}"));
        main[at..]
            .split("\n}\n")
            .next()
            .expect("the end of the function")
            .to_string()
    };
    let mcp = body("fn open_mcp_store_warning_to(");
    let warned = mcp
        .find("warn_repositories_disabled_bounds(connection, gate,")
        .expect("the store writes the WARN through the gate it is given");
    let built = mcp.find("lazy_repositories(").expect("it builds the pools");
    assert!(warned < built, "{mcp}");
    let adapters = body("fn open_pg_adapters_warning_to(");
    let warned = adapters
        .find("warn_repositories_disabled_bounds(connection, gate,")
        .expect("the business API writes the WARN");
    let built = adapters
        .find("open_pg_adapters_on(")
        .expect("it builds the pools");
    assert!(warned < built, "{adapters}");
    // VEZHA-29 S-RAW-12: the third start, the notification worker's `PersonalChannels` store: the WARN through the process's gate, then the pools
    let personal = body("fn open_personal_channels(");
    let warned = personal
        .find("warn_repositories_disabled_bounds(")
        .expect("the worker's store writes the WARN");
    let built = personal
        .find("lazy_repositories(")
        .expect("it builds the pools");
    assert!(warned < built, "{personal}");
    assert!(
        personal.contains("&crate::pg_bounds_warning::PROCESS_GATE"),
        "the worker's store uses the process's own gate: {personal}"
    );
    let entry = body("fn open_mcp_store(");
    assert!(
        entry.contains("open_mcp_store_warning_to(")
            && entry.contains("&crate::pg_bounds_warning::PROCESS_GATE"),
        "the production entry point uses the process's own gate: {entry}"
    );
}
