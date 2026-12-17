//! VEZHA-29 S-RAW-13c (the two MEDIUM findings of the S-RAW-13b QA and the lower ones that are cheap): the tests of what changed.
//!
//! * QF-2 (the audit write is never answered, in a network black hole, within the verify window of its connection, and the session paths
//!   write the `TerminalClose` row before they release the socket): the adapter gives up at the pool's statement bound plus a grace, the
//!   connection is thrown away, and the row is a counted loss like every other; no retry (a duplicate row at every answer-lost cut). The
//!   plain tier pins the bound to the pool ladder, the database tier runs the REAL write into the repository's fault endpoint on the
//!   production configuration, moving the clock instead of waiting for it.
//! * QF-5 (the cluster audit READ shared the audit class's eight connections with the audit writes): a gate of one place in front of
//!   the pages; the database tier proves it with the composition root's own ports and a lock that keeps the pages in flight.
//! * QF-1 (the per-replica connection budget is a number the owner must set against the server's `max_connections`): the doc that says
//!   it is derived from the constants and pinned here.
//! * QF-7 (one ERROR line per lost row, 1,000 lines a second in a storm): one line per kind per window, with the number held back; the
//!   counters stay exact.
//!
//! Nothing here asserts a wall-clock threshold: the clock is paused or moved, and every real wait is the net of a loop that ends on a
//! condition.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditWindow};

use super::auth_db_outage_tests::capture_warnings;
use super::*;
use crate::bootstrap::config::{
    AUDIT_PAGE_CONCURRENCY, AUDIT_POOL_MAX_SIZE, REPOSITORY_STATEMENT_TIMEOUT, audit_pool_config,
};
use crate::db_fault_harness::FaultyPostgres;
use crate::http::audit::{
    AUDIT_LOSS_LOG_INTERVAL, record_audit_write_failure_gated, record_audit_write_unavailable_gated,
};
use crate::log_gate::KeyedGate;
use crate::pg_test_harness::TestDb;

const URL: &str = "postgres://app:pw@db.invalid:5432/vezha?sslmode=disable";

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-2: the bound sits on the pool ladder
// ---------------------------------------------------------------------------------------------------------------------------------

/// The client-side bound of the audit write is DERIVED, not typed: the audit pool's own statement bound plus the grace of the adapter, so
/// it moves only with the ladder of the pool deadlines (`pg2c6_tests`). It is above everything the server may legitimately take (the
/// repositories' `statement_timeout`: the server's cancellation, a precise error, comes first on a healthy network, so no statement the
/// server would have let finish is cut), above the checkout's own bound (the pool says "no connection" first when that is the trouble), and
/// below the kernel's `tcp_user_timeout`, the rung it exists to beat. An infinite bound, or none, is a number that is not below 30 s.
#[tokio::test]
async fn the_client_bound_of_the_audit_write_sits_between_the_statement_bound_and_the_kernel_guard()
{
    use vezha_adapter_postgres::SocketGuard;
    use vezha_adapter_postgres::config::{
        DEFAULT_ACQUIRE_TIMEOUT, DEFAULT_STATEMENT_BOUND, STATEMENT_GRACE,
    };
    let pool = PgPool::build(&audit_pool_config(URL, 10).expect("the audit class"))
        .expect("a lazy pool dials nothing");
    let bound = pool.statement_bound();
    assert_eq!(
        bound,
        REPOSITORY_STATEMENT_TIMEOUT + STATEMENT_GRACE,
        "derived from the pool's own statement bound"
    );
    assert_eq!(
        DEFAULT_STATEMENT_BOUND, REPOSITORY_STATEMENT_TIMEOUT,
        "the adapter's default is the repositories' bound: a pool with none is held to the same one"
    );
    assert!(
        bound > REPOSITORY_STATEMENT_TIMEOUT,
        "the server's own cancellation comes first on a healthy network"
    );
    assert!(
        bound > pool.acquire_bound() && pool.acquire_bound() == DEFAULT_ACQUIRE_TIMEOUT,
        "the checkout has its own, shorter, bound"
    );
    let kernel = SocketGuard::production().tcp_user_timeout;
    assert!(
        bound < kernel,
        "{bound:?} must end the wait before the kernel's {kernel:?}, or it bounds nothing"
    );
    assert_eq!(
        bound,
        Duration::from_millis(15_100),
        "the figure of the record (the QA measured the hang at 30 s)"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-2 on the real write path: a black hole, the production configuration, a moved clock
// ---------------------------------------------------------------------------------------------------------------------------------

/// Moves the clock forward without waiting for it (the pool's checks that count real time are not moved).
async fn jump(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

/// Polls `condition` until it holds; the real wait is a net (10 s) around a loop that ends on the condition, not a threshold.
async fn poll_until(what: &str, mut condition: impl FnMut() -> bool) {
    let net = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < net, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn seeded(db: &TestDb) -> (tokio_postgres::Client, Uuid, Uuid) {
    let probe = crate::connect_postgres(db.url(), "sraw13c-probe")
        .await
        .expect("probe");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .expect("seed");
    (probe, owner, cluster)
}

async fn rows_of(probe: &tokio_postgres::Client, action: &str) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM audit_log WHERE action = $1",
            &[&action],
        )
        .await
        .expect("count")
        .get(0)
}

fn entry(cluster: Uuid, actor: Uuid, action: &str) -> AuditEntry {
    AuditEntry {
        cluster_id: cluster,
        actor_id: actor,
        action: action.to_string(),
        resource_type: "Server".to_string(),
        resource_id: None,
        metadata_json: None,
        ip: None,
    }
}

/// QF-2, through the policy function the session paths call (`write_audit_log`), on the REAL audit pool of the production configuration
/// behind the repository's fault endpoint: a write issued within the verify window of its connection and swallowed by a black hole
///
/// 1. is still waiting just before the bound (so nothing ends it earlier than the ladder says) and ends once the clock passes it, by itself
///    (no peer closes anything: the hole stays up);
/// 2. is counted exactly like every other fail-open loss: one ERROR line with the platform's words, `failures_total` up, and NOT the
///    pool's own symptom (`unavailable_total`: a refusal to give a connection is another cause);
/// 3. leaves no row, and its connection is THROWN AWAY: the pool is empty, and the first write after the network is back is served by a
///    NEW connection (a plant that gives the cut connection back reuses a socket the hole has swallowed for good).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_write_into_a_black_hole_ends_at_the_client_bound_is_counted_and_its_connection_is_never_reused()
 {
    let (log, _guard) = capture_warnings();
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let mut config = audit_pool_config(endpoint.url(), 10).expect("the audit class");
    // (the 3 s hold-off of a failed connect is production's; the fault harnesses remove it, as `http_harness` does for every pool)
    config.reconnect_backoff = Duration::ZERO;
    let pool = PgPool::build(&config).expect("the audit pool");
    let bound = pool.statement_bound();
    let port: Arc<dyn AuditLog> = Arc::new(PgAuditLog::new(pool.clone()));

    // the warm write: the connection is open and was handed out a moment ago, inside the 1 s verify window of the class
    write_audit_log(
        &*port, cluster, owner, "SrawWarm", "Server", None, None, None,
    )
    .await;
    assert_eq!(rows_of(&probe, "SrawWarm").await, 1);
    assert_eq!(pool.stats().size, 1);

    endpoint.blackhole();
    let lost_before = metrics::audit_write_failures().get();
    let finished = Arc::new(AtomicBool::new(false));
    let write = {
        let (port, finished) = (port.clone(), finished.clone());
        async move {
            write_audit_log(
                &*port,
                cluster,
                owner,
                "SrawClose",
                "Server",
                None,
                None,
                None,
            )
            .await;
            finished.store(true, Ordering::SeqCst);
        }
    };
    let driver = async {
        poll_until("the statement to be swallowed by the hole", || {
            endpoint.swallowed() >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "a write that is not answered waits for its bound"
        );
        jump(bound - Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "a second before the bound the write still waits: nothing ends it earlier than the ladder says"
        );
        jump(Duration::from_secs(2)).await;
        poll_until("the write to end at the bound, the hole still up", || {
            finished.load(Ordering::SeqCst)
        })
        .await;
    };
    tokio::join!(write, driver);

    // counted like every other fail-open loss, ONCE, with the platform's words, and not as a refusal of the pool
    assert!(metrics::audit_write_failures().get() > lost_before);
    let text = log.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("audit row NOT written") && l.contains("SrawClose"))
        .collect();
    assert_eq!(lines.len(), 1, "one ERROR line for the lost row: {text}");
    assert!(
        lines[0].contains("insert failed: the database connection was lost under the statement")
            && lines[0].contains("failures_total=")
            && !lines[0].contains("unavailable_total"),
        "a cut statement is a failed write, not the pool's symptom: {}",
        lines[0]
    );
    assert_eq!(rows_of(&probe, "SrawClose").await, 0, "the hole ate it");
    assert_eq!(
        pool.stats().size,
        0,
        "the connection of a call that was cut is thrown away, not given back"
    );

    // the network is back: the next write is served by a NEW connection (the swallowed one is dead for good)
    endpoint.restore();
    let accepted = endpoint.accepted();
    tokio::time::timeout(
        Duration::from_secs(30),
        port.append(&entry(cluster, owner, "SrawAfter")),
    )
    .await
    .expect("the pool must not wait on the connection that was cut")
    .expect("a write after the heal is stored");
    assert_eq!(endpoint.accepted(), accepted + 1, "on a new connection");
    assert_eq!(rows_of(&probe, "SrawAfter").await, 1);
    assert_eq!(
        rows_of(&probe, "SrawClose").await,
        0,
        "never written twice either: the cut write is not retried"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-5: the pages of the audit read do not take the connections of the audit writes
// ---------------------------------------------------------------------------------------------------------------------------------

/// The policy numbers: the pages take a fraction of the class, the writes keep the rest, and the harness the other tests build the audit
/// pool with has the same gate as the composition root.
#[test]
fn the_pages_of_the_audit_read_take_a_pinned_part_of_the_class_and_the_writes_keep_the_rest() {
    // one place, by measurement (`## VEZHA-29 S-RAW-13c`, section 3): two slow pages already cost the database server's CPU enough to
    // take the write p95 up by 121 % on the QA's 1.2 million row cell, one holds it (+0.3 %)
    assert_eq!(AUDIT_PAGE_CONCURRENCY, 1);
    assert!(
        std::hint::black_box(AUDIT_PAGE_CONCURRENCY) * 4 <= AUDIT_POOL_MAX_SIZE,
        "the pages never hold more than a quarter of the class: the writes keep at least {} of {AUDIT_POOL_MAX_SIZE}",
        AUDIT_POOL_MAX_SIZE - AUDIT_PAGE_CONCURRENCY
    );
    assert_eq!(
        AUDIT_PAGE_CONCURRENCY,
        vezha_adapter_postgres::DEFAULT_PAGE_CONCURRENCY,
        "the test harnesses build the audit log with the adapter's default: it is the product's number"
    );
    // the composition root applies the policy (a source pin: the gate is built on the ports the process runs on)
    let config = include_str!("bootstrap/config.rs").replace("\r\n", "\n");
    let composed = config
        .split("fn open_pg_adapters_on(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("open_pg_adapters_on");
    // S-RAW-13d: the policy (the page gate and the write bound) is ONE function, `audit_log_policy`, which the wiring and the tests call
    assert!(
        composed.contains("audit_log_policy(audit_repositories.audit)"),
        "open_pg_adapters_on must put the audit log through the policy (the page gate, the write bound)"
    );
    let policy = config
        .split("pub(crate) fn audit_log_policy(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("audit_log_policy");
    assert!(
        policy.contains(".with_page_concurrency(AUDIT_PAGE_CONCURRENCY)")
            && policy.contains(".with_write_bound(AUDIT_WRITE_BOUND)"),
        "the policy must pass the page gate and the write bound of the audit log"
    );
}

/// QF-5 on a real server, with the composition root's own ports: eight pages are asked at once while a lock on `app_users` keeps the rows
/// query of every page in flight (the page joins `app_users`; the audit write does not touch it). The server must see exactly
/// [`AUDIT_PAGE_CONCURRENCY`] pages holding a connection, an audit WRITE made meanwhile must be stored at once (before the fix eight pages
/// held the class's eight connections and the write waited for the 5 s acquire bound and was lost), and once the lock is gone every page
/// ends (or was refused, as a pool that gave no connection, when the lock was held longer than its place can wait: never hung).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_eight_slow_pages_hold_the_places_of_the_gate_and_an_audit_write_is_stored_beside_them()
{
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let ports = crate::bootstrap::config::open_pg_adapters(db.url(), 10).expect("the adapters");
    let audit = ports.audit_log.clone();
    // the lock: another session holds ACCESS EXCLUSIVE on app_users
    let locker = crate::connect_postgres(db.url(), "sraw13c-locker")
        .await
        .expect("locker");
    locker
        .batch_execute("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let pages: Vec<_> = (0..8)
        .map(|_| {
            let audit = audit.clone();
            tokio::spawn(async move {
                audit
                    .page(
                        cluster,
                        &AuditWindow {
                            from: None,
                            to: None,
                        },
                        50,
                        0,
                    )
                    .await
            })
        })
        .collect();
    let blocked = || async {
        probe
            .query_one(
                "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() \
                 AND state = 'active' AND wait_event_type = 'Lock'",
                &[],
            )
            .await
            .expect("count")
            .get::<_, i64>(0)
    };
    let net = Instant::now() + Duration::from_secs(10);
    while blocked().await < AUDIT_PAGE_CONCURRENCY as i64 {
        assert!(Instant::now() < net, "the pages never reached the lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // the others are NOT given a connection to wait on: give them every chance to show up
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        blocked().await,
        AUDIT_PAGE_CONCURRENCY as i64,
        "the pages hold {AUDIT_PAGE_CONCURRENCY} connections of the class, not the whole class"
    );
    // the audit write beside them is served at once (the class has connections for it)
    let written = tokio::time::timeout(
        Duration::from_secs(4),
        audit.append(&entry(cluster, owner, "SrawBeside")),
    )
    .await;
    assert!(
        matches!(written, Ok(Ok(()))),
        "an audit write beside slow pages must find a connection: {written:?}"
    );
    assert_eq!(rows_of(&probe, "SrawBeside").await, 1);
    // the lock goes: the pages end
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    let mut answered = 0;
    for page in pages {
        match page.await.expect("a page task") {
            Ok(_) => answered += 1,
            Err(failure) => assert!(
                failure.error.is_unavailable()
                    && failure
                        .error
                        .to_string()
                        .contains("places of the audit read"),
                "a page that was not admitted is the pool's refusal, never another failure: {failure:?}"
            ),
        }
    }
    assert!(
        answered >= AUDIT_PAGE_CONCURRENCY,
        "{answered} pages answered"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-7: one ERROR line per kind per window; the counters are exact
// ---------------------------------------------------------------------------------------------------------------------------------

fn lines_of(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|l| l.contains("audit row NOT written"))
        .collect()
}

fn field(line: &str, name: &str) -> u64 {
    let at = line
        .find(&format!("{name}="))
        .unwrap_or_else(|| panic!("no {name} in {line}"))
        + name.len()
        + 1;
    line[at..]
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|digits| digits.parse().ok())
        .unwrap_or_else(|| panic!("no number after {name}= in {line}"))
}

/// A storm of lost rows writes ONE line per kind per window, carrying the rows whose lines were swallowed; the next window opens with a
/// line that says how many; the two kinds (a failed statement, a pool that gave no connection) each have their own window; and EVERY row
/// is counted whatever the log did (the counters are process-wide, other tests move them too: the assertions are lower bounds, and the
/// storm is large enough that a counter that only counted the logged lines could not reach them).
#[test]
fn a_storm_of_lost_rows_is_one_error_line_per_kind_per_window_and_every_row_is_counted() {
    const STORM: u64 = 300;
    let (log, _guard) = capture_warnings();
    let gate: KeyedGate<&'static str> = KeyedGate::new(AUDIT_LOSS_LOG_INTERVAL, 2);
    let start = Instant::now();
    let (failures_before, unavailable_before) = (
        metrics::audit_write_failures().get(),
        metrics::audit_write_pool_unavailable().get(),
    );
    for i in 0..STORM {
        record_audit_write_failure_gated(
            &gate,
            start + Duration::from_millis(i),
            "TerminalCommand",
            "insert failed: planted",
        );
    }
    for i in 0..STORM {
        record_audit_write_unavailable_gated(
            &gate,
            start + Duration::from_millis(i),
            "TerminalCommand",
            "no database connection (code 0x00090001)",
        );
    }
    let text = log.text();
    let lines = lines_of(&text);
    assert_eq!(lines.len(), 2, "one line per kind in the window: {text}");
    assert!(lines[0].contains("insert failed: planted") && !lines[0].contains("unavailable_total"));
    assert!(lines[1].contains("no database connection") && lines[1].contains("unavailable_total="));
    assert!(lines.iter().all(|l| field(l, "held_back") == 0));
    // the counters are exact: every row of both storms, not the two lines
    assert!(metrics::audit_write_failures().get() >= failures_before + 2 * STORM);
    assert!(metrics::audit_write_pool_unavailable().get() >= unavailable_before + STORM);

    // the next window opens with a line that says how many were held back, and carries the running totals
    record_audit_write_failure_gated(
        &gate,
        start + AUDIT_LOSS_LOG_INTERVAL,
        "TerminalCommand",
        "insert failed: planted",
    );
    record_audit_write_unavailable_gated(
        &gate,
        start + AUDIT_LOSS_LOG_INTERVAL,
        "TerminalCommand",
        "no database connection (code 0x00090001)",
    );
    let text = log.text();
    let lines = lines_of(&text);
    assert_eq!(lines.len(), 4, "{text}");
    assert_eq!(field(lines[2], "held_back"), STORM - 1);
    assert_eq!(field(lines[3], "held_back"), STORM - 1);
    assert!(field(lines[2], "failures_total") >= field(lines[0], "failures_total") + STORM);
    assert!(field(lines[3], "unavailable_total") >= field(lines[1], "unavailable_total") + STORM);
}

/// The production gate is the one the wrappers use, and its window is the constant (the tests' gate is zero by design, like `BUSY_LOG_GATE`,
/// so a source pin holds the wiring: the seam above cannot).
#[test]
fn the_lines_of_the_production_path_go_through_the_one_gate_of_a_pinned_window() {
    assert_eq!(AUDIT_LOSS_LOG_INTERVAL, Duration::from_secs(10));
    let source = include_str!("http/audit.rs").replace("\r\n", "\n");
    assert!(
        source.contains("record_audit_write_failure_gated(&AUDIT_LOSS_LOG_GATE, Instant::now(),")
            && source.contains(
                "record_audit_write_unavailable_gated(&AUDIT_LOSS_LOG_GATE, Instant::now(),"
            ),
        "both public recorders pass the process's gate"
    );
    assert!(
        source.contains("} else {\n            AUDIT_LOSS_LOG_INTERVAL\n        },"),
        "outside the tests the gate's window is the constant"
    );
    let gated = source
        .split("pub(crate) fn record_audit_write_failure_gated(")
        .nth(1)
        .expect("the gated recorder");
    assert!(
        gated
            .find("audit_write_failures().inc()")
            .unwrap_or(usize::MAX)
            < gated.find("gate.due(").unwrap_or(0),
        "the COUNT is made before the gate is asked: the gate decides the line, never the counter"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-1: the doc of the budget says what the constants make it
// ---------------------------------------------------------------------------------------------------------------------------------

/// The doc of `REPOSITORY_POOL_MAX_SIZE` states the per-replica total and what it means for the server's `max_connections` (QF-1 of the
/// S-RAW-13b QA: it still said 22 after the audit class made it 30). S-RAW-13d (QC-F4 of the S-RAW-13c QA): every figure is DERIVED from the
/// constants and the list of the modes (`sraw13d_tests::connection_budget`), none is typed here (the first pin typed `31 + 20` and 51, so a
/// mode whose default grew left it green with the doc wrong, and the standalone containers' MCP stores were missing: 55, not 51).
#[test]
fn the_doc_of_the_pool_budget_states_the_budget_the_constants_make() {
    crate::sraw13d_tests::the_budget_doc_states_what_the_constants_make();
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-10 and the pins of the adapter's side
// ---------------------------------------------------------------------------------------------------------------------------------

/// The text of every `.rs` file of the Postgres adapter's `src`, by file name (comment lines removed: a doc that quotes a statement is not one).
fn adapter_sources() -> Vec<(String, String)> {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vezha-adapter-postgres/src");
    let mut files: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
        .map(|e| {
            let text = std::fs::read_to_string(e.path()).expect("a source file");
            let code: String = text
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            (e.file_name().to_string_lossy().into_owned(), code)
        })
        .collect();
    files.sort();
    files
}

/// QF-10 of the S-RAW-13b QA: the inventory of free-text audit writers (`qa_the_only_free_text_key_in_an_audit_row_is_the_terminal_command`)
/// reads statement TEXT, and the adapter's typed inserts are not text: a second typed `insert_into(audit_log::table)` would pass it
/// unseen. They are counted here, per file: the audit port's one writer (`insert_row!`), the notification channel log's three rows, the
/// favourites' two, the MCP store's two. A new one is a new thing to read for unbounded text (what the metadata of the row is made of),
/// and a decision to make about its pool.
#[test]
fn the_typed_inserts_into_the_audit_table_of_the_adapter_are_counted_per_file() {
    let mut found: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (name, code) in adapter_sources() {
        let mut count = 0;
        for (at, _) in code.match_indices("insert_into(") {
            // the table is named inside the call, whatever the path to it (`audit_log::table`, `schema::audit_log::table`)
            let named: String = code[at..].chars().take(80).collect();
            if named.contains("audit_log") {
                count += 1;
            }
        }
        if count > 0 {
            found.insert(name, count);
        }
    }
    let expected: std::collections::BTreeMap<String, usize> = [
        ("audit_log.rs", 1),
        ("channels.rs", 3),
        ("favorites.rs", 2),
        // VEZHA-29 S-RAW-11: the licence port's one writer (the `LicenseIssue` and `LicenseAssign` rows of `PgLicences`, metadata of ids
        // and the validated level; read for unbounded text in `audit_retention_qa_tests`), on the favourites pool like the port's other units
        ("licences.rs", 1),
        ("mcp_store.rs", 2),
    ]
    .into_iter()
    .map(|(name, count)| (name.to_string(), count))
    .collect();
    assert_eq!(
        found, expected,
        "the typed writers of audit rows changed: read the new one for unbounded text and decide its pool"
    );
}

/// The adapter's two bounds are in the code they were made for: the insert of the audit port waits for its answer through the pool's
/// statement bound (the database tier proves the behaviour; this is the plain tier's pin that the call is not made without it), and the
/// pages pass the gate BEFORE they take a connection.
#[test]
fn the_audit_port_bounds_its_insert_and_gates_its_pages_before_the_connection() {
    let sources = adapter_sources();
    let (_, code) = sources
        .iter()
        .find(|(name, _)| name == "audit_log.rs")
        .expect("audit_log.rs");
    let append = code
        .split("async fn append(")
        .nth(1)
        .and_then(|rest| rest.split("async fn page(").next())
        .expect("append");
    // S-RAW-13d (QC-F3): the insert is awaited through the WRITE bound, which is the pool's statement bound unless the composition root
    // tightened it (`PgAuditLog::write_bound`: never above the pool's); the pin is the same fact in the new shape
    assert!(
        append.contains("within(self.write_bound(),"),
        "the insert is awaited through the write bound of the port"
    );
    assert!(
        append.find("checkout(").unwrap_or(usize::MAX)
            < append.find("within(self.write_bound(),").unwrap_or(0),
        "the checkout has its own bound; the write bound starts after it"
    );
    assert!(
        !append.contains("retry") && append.matches(".execute(").count() == 1,
        "one attempt: a retry after a lost answer would be a second row"
    );
    // S-RAW-13d (QC-F1): the connection is taken by `run_page`, in the TASK that owns the place; the pin is the same fact in the new shape:
    // `page` takes the place, hands it to the task (`owned_by_a_task(place, ..`) and takes no connection itself, and the task is the only
    // place that checks one out for a page
    let page = code
        .split("async fn page(")
        .nth(1)
        .and_then(|rest| rest.split("#[cfg(test)]").next())
        .expect("page");
    assert!(
        page.find(".admit(").unwrap_or(usize::MAX)
            < page.find("owned_by_a_task(place,").unwrap_or(0)
            && !page.contains("checkout("),
        "a page has its place before it takes a connection, and hands it to the task that takes the connection"
    );
    let run_page = code
        .split("async fn run_page(")
        .nth(1)
        .and_then(|rest| rest.split("#[async_trait]").next())
        .expect("run_page");
    assert!(
        run_page.contains("checkout(&pool)") && !run_page.contains(".admit("),
        "the task takes the connection; the place came with it"
    );
    let (_, call) = sources
        .iter()
        .find(|(name, _)| name == "call.rs")
        .expect("call.rs");
    assert!(
        call.contains("tokio::time::timeout(bound, statement)")
            && call.contains("Unavailable::Unanswered"),
        "the helper cuts the wait and says why"
    );
}
