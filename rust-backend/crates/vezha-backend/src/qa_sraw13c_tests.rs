//! VEZHA-29 S-RAW-13c QA: the client bound of the audit write (QF-2), the gate of the audit read (QF-5), the rate-limited lost-row
//! lines (QF-7), attacked from outside the developer's tests.
//!
//! Nothing asserts a wall-clock threshold. Where a time is the point (a hung write, a page that holds the place) the test MOVES the clock
//! (`jump`), steps it one second at a time and records the step at which the call ended; the lab lines the real-time runs print
//! (`QAC-LAB ...`) are read by a human and written into `rust-backend/TESTING.md`, never asserted. The real network black hole (an
//! `iptables` DROP) runs only where `QAC_IPTABLES=1` says the process may change its own container's packet filter.
//!
//! Plain tier: the line accounting under 10,000 failures (one thread, then eight), the content of the cause of a lost row.
//! Database tier: the black hole at every idle gap, the pool's recovery after N black-hole events, the server's cancellation against the
//! client's bound at the boundary, the accounting (stored / counted / returned) of 64 writers through black-hole flaps, cancellation at
//! every instant, the page gate under cancellation (the leak, and what the SERVER keeps running), a page in a black hole, the real
//! network black hole.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::RepoError as PortError;
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditWindow};

use super::auth_db_outage_tests::{LogBuffer, capture_warnings};
use super::*;
use crate::bootstrap::config::{audit_pool_config, audit_pool_config_with};
use crate::db_fault_harness::FaultyPostgres;
use crate::http::audit::{
    AUDIT_LOSS_KINDS as AUDIT_LOSS_KINDS_FOR_QA, AUDIT_LOSS_LOG_INTERVAL,
    record_audit_write_failure_gated, record_audit_write_unavailable_gated,
};
use crate::log_gate::KeyedGate;
use crate::pg_test_harness::TestDb;

// ---------------------------------------------------------------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------------------------------------------------------------

/// Moves the clock forward without waiting for it (current-thread tests only: the pool's checks that count real time are not moved).
async fn jump(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

/// Steps the clock one second at a time (a real moment between the steps for the tasks to run) until `finished` is set; the number of
/// virtual seconds at which the call was seen finished, or `None` at the horizon.
async fn ladder_until(finished: &AtomicBool, horizon_secs: u64) -> Option<u64> {
    for second in 1..=horizon_secs {
        jump(Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        if finished.load(Ordering::SeqCst) {
            return Some(second);
        }
    }
    None
}

async fn seeded(db: &TestDb) -> (tokio_postgres::Client, Uuid, Uuid) {
    let probe = crate::connect_postgres(db.url(), "qac13c-probe")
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

fn lines_with<'a>(log: &'a str, action: &str) -> Vec<&'a str> {
    log.lines()
        .filter(|l| l.contains("audit row NOT written") && l.contains(action))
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

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-7: the lines of lost rows, 10,000 failures, exact accounting
// ---------------------------------------------------------------------------------------------------------------------------------

/// What one storm of `failed` and `unavailable` rows made of the log: per kind, the number of lines, the sum of `held_back`, and whether
/// `failures_total` / `unavailable_total` only ever grew along the lines of a kind.
struct Accounting {
    lines: u64,
    held_back: u64,
    totals_monotonic: bool,
}

fn account(log: &str, kind_marker: &str, total_field: &str) -> Accounting {
    let mut accounting = Accounting {
        lines: 0,
        held_back: 0,
        totals_monotonic: true,
    };
    let mut last = 0;
    for line in log
        .lines()
        .filter(|l| l.contains("audit row NOT written") && l.contains(kind_marker))
    {
        accounting.lines += 1;
        accounting.held_back += field(line, "held_back");
        let total = field(line, total_field);
        accounting.totals_monotonic &= total >= last;
        last = total;
    }
    accounting
}

/// 10,000 lost rows (6,000 failed statements, 4,000 refusals of the pool) in a storm that spans ~30 virtual seconds through a gate of the
/// production window, one thread: for each kind `lines + sum(held_back)` is exactly the number of rows of the kind once a last row after a
/// full window flushes the tail; the totals along the lines never go back; the words of the cause are the caller's, whole.
#[test]
fn qac_ten_thousand_failures_are_lines_plus_held_back_exactly_one_thread() {
    const FAILED: u64 = 6_000;
    const UNAVAILABLE: u64 = 4_000;
    let (log, _guard) = capture_warnings();
    let gate: KeyedGate<&'static str> =
        KeyedGate::new(AUDIT_LOSS_LOG_INTERVAL, AUDIT_LOSS_KINDS_FOR_QA);
    let start = Instant::now();
    let mut clock = 0u64;
    let (mut failed, mut unavailable) = (0u64, 0u64);
    while failed < FAILED || unavailable < UNAVAILABLE {
        clock += 3; // ms per row: 10,000 rows = 30 s
        let now = start + Duration::from_millis(clock);
        if failed < FAILED && (!clock.is_multiple_of(5) || unavailable >= UNAVAILABLE) {
            record_audit_write_failure_gated(
                &gate,
                now,
                "QacStormFailed",
                "insert failed: planted",
            );
            failed += 1;
        } else if unavailable < UNAVAILABLE {
            record_audit_write_unavailable_gated(
                &gate,
                now,
                "QacStormUnavailable",
                "no database connection (code 0x00090001)",
            );
            unavailable += 1;
        }
    }
    // a last row of each kind after a full window flushes what the gate still holds back
    let flush = start + Duration::from_millis(clock) + AUDIT_LOSS_LOG_INTERVAL * 2;
    record_audit_write_failure_gated(&gate, flush, "QacStormFailed", "insert failed: planted");
    record_audit_write_unavailable_gated(
        &gate,
        flush,
        "QacStormUnavailable",
        "no database connection (code 0x00090001)",
    );
    let text = log.text();
    let f = account(&text, "QacStormFailed", "failures_total");
    let u = account(&text, "QacStormUnavailable", "unavailable_total");
    eprintln!(
        "QAC-LAB storm: failed lines {} held_back {} (rows {}), unavailable lines {} held_back {} (rows {})",
        f.lines,
        f.held_back,
        FAILED + 1,
        u.lines,
        u.held_back,
        UNAVAILABLE + 1
    );
    assert_eq!(
        f.lines + f.held_back,
        FAILED + 1,
        "every failed row is a line or held back"
    );
    assert_eq!(
        u.lines + u.held_back,
        UNAVAILABLE + 1,
        "every refused row is a line or held back"
    );
    // ~30 s of storm and a 10 s window: a handful of lines, not thousands
    assert!(
        f.lines <= 6 && u.lines <= 6,
        "{} / {} lines",
        f.lines,
        u.lines
    );
    assert!(f.totals_monotonic && u.totals_monotonic);
    assert!(
        text.lines()
            .filter(|l| l.contains("audit row NOT written"))
            .all(|l| l.contains("held_back=") && l.contains("failures_total=")),
        "every line carries held_back and failures_total"
    );
}

/// The same storm from eight threads (each with the capture installed on its own thread), the clock a shared counter: the identity holds
/// whatever the interleaving of the threads, because the count is made before the gate and the gate's window is under one lock.
#[test]
fn qac_ten_thousand_failures_are_lines_plus_held_back_exactly_eight_threads() {
    const PER_THREAD: u64 = 1_250;
    let (log, _guard) = capture_warnings();
    let gate: Arc<KeyedGate<&'static str>> = Arc::new(KeyedGate::new(
        AUDIT_LOSS_LOG_INTERVAL,
        AUDIT_LOSS_KINDS_FOR_QA,
    ));
    let start = Instant::now();
    let tick = Arc::new(AtomicU64::new(0));
    let handles: Vec<_> = (0..8)
        .map(|thread| {
            let (gate, tick, log): (_, _, LogBuffer) = (gate.clone(), tick.clone(), log.clone());
            std::thread::spawn(move || {
                let subscriber = tracing_subscriber::fmt()
                    .with_writer(log)
                    .with_ansi(false)
                    .with_max_level(tracing::Level::WARN)
                    .finish();
                let _guard = tracing::subscriber::set_default(subscriber);
                for i in 0..PER_THREAD {
                    let now = start + Duration::from_millis(tick.fetch_add(3, Ordering::SeqCst));
                    if (i + thread).is_multiple_of(2) {
                        record_audit_write_failure_gated(
                            &gate,
                            now,
                            "QacStormThreadsFailed",
                            "insert failed: planted",
                        );
                    } else {
                        record_audit_write_unavailable_gated(
                            &gate,
                            now,
                            "QacStormThreadsUnavailable",
                            "no database connection (code 0x00090001)",
                        );
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("a storm thread");
    }
    let flush =
        start + Duration::from_millis(tick.load(Ordering::SeqCst)) + AUDIT_LOSS_LOG_INTERVAL * 2;
    record_audit_write_failure_gated(
        &gate,
        flush,
        "QacStormThreadsFailed",
        "insert failed: planted",
    );
    record_audit_write_unavailable_gated(
        &gate,
        flush,
        "QacStormThreadsUnavailable",
        "no database connection (code 0x00090001)",
    );
    let text = log.text();
    let f = account(&text, "QacStormThreadsFailed", "failures_total");
    let u = account(&text, "QacStormThreadsUnavailable", "unavailable_total");
    eprintln!(
        "QAC-LAB storm x8: failed lines {} held_back {}, unavailable lines {} held_back {}",
        f.lines, f.held_back, u.lines, u.held_back
    );
    assert_eq!(
        f.lines + f.held_back + u.lines + u.held_back,
        8 * PER_THREAD + 2
    );
    assert_eq!(f.lines + f.held_back, 4 * PER_THREAD + 1);
    assert_eq!(u.lines + u.held_back, 4 * PER_THREAD + 1);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the cause of a lost row holds no secret
// ---------------------------------------------------------------------------------------------------------------------------------

/// A row whose insert fails in the database (metadata that is not JSON, text the server refuses) is logged with the platform's words and
/// NOTHING of the row: not the marker typed into the metadata, the action or the address, not the server's own message or detail.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_the_line_of_a_lost_row_holds_nothing_of_the_row() {
    let (log, _guard) = capture_warnings();
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let pool =
        PgPool::build(&audit_pool_config(db.url(), 10).expect("the audit class")).expect("pool");
    let port: Arc<dyn AuditLog> = Arc::new(PgAuditLog::new(pool));
    let marker = "QAC-SECRET-MARKER-7f3a";
    let cases: Vec<(&str, AuditEntry)> = vec![
        (
            "bad-json",
            AuditEntry {
                metadata_json: Some(format!("{{\"typed\":\"{marker}\" not json")),
                ..entry(cluster, owner, "QacLeakJson")
            },
        ),
        (
            "nul-in-text",
            AuditEntry {
                ip: Some(format!("{marker}\u{0}{marker}")),
                ..entry(cluster, owner, "QacLeakNul")
            },
        ),
        (
            "unknown-cluster",
            AuditEntry {
                metadata_json: Some(format!("{{\"typed\":\"{marker}\"}}")),
                ..entry(Uuid::new_v4(), owner, "QacLeakFk")
            },
        ),
        (
            "unknown-actor",
            AuditEntry {
                metadata_json: Some(format!("{{\"typed\":\"{marker}\"}}")),
                ..entry(cluster, Uuid::new_v4(), "QacLeakActor")
            },
        ),
    ];
    for (label, e) in &cases {
        write_audit_log(
            &*port,
            e.cluster_id,
            e.actor_id,
            &e.action,
            &e.resource_type,
            e.resource_id,
            e.metadata_json.as_deref(),
            e.ip.as_deref(),
        )
        .await;
        let text = log.text();
        let lines = lines_with(&text, &e.action);
        eprintln!(
            "QAC-LAB cause {label}: {}",
            lines.first().copied().unwrap_or("(no line: stored)")
        );
        assert!(
            !text.contains(marker),
            "{label}: the marker of the row is in the log: {text}"
        );
    }
    let _ = &probe;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-2: the black hole, at every idle gap, then N times; the pool recovers
// ---------------------------------------------------------------------------------------------------------------------------------

/// A write into a black hole, after an idle gap of 0.1 / 0.3 / 0.9 / 1.3 / 5 s (real) since the connection was last handed out, ends INSIDE
/// the ladder (by itself, the hole still up), is counted as ONE lost row with one ERROR line (a statement cut by the bound, or the pool's
/// refusal when its verification found the connection dead), leaves no row, and after the network is back the next write is stored on a
/// connection that was not the one the hole swallowed. The virtual second at which each call ended is printed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_a_black_hole_at_every_idle_gap_ends_inside_the_ladder_is_counted_once_and_the_pool_recovers()
 {
    let (log, _guard) = capture_warnings();
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let mut config = audit_pool_config(endpoint.url(), 10).expect("the audit class");
    config.reconnect_backoff = Duration::ZERO;
    let pool = PgPool::build(&config).expect("the audit pool");
    let bound = pool.statement_bound();
    assert_eq!(bound, Duration::from_millis(15_100));
    let port: Arc<dyn AuditLog> = Arc::new(PgAuditLog::new(pool.clone()));
    for (n, gap_ms) in [100u64, 300, 900, 1300, 5000].into_iter().enumerate() {
        write_audit_log(
            &*port,
            cluster,
            owner,
            &format!("QacWarm{n}"),
            "Server",
            None,
            None,
            None,
        )
        .await;
        assert_eq!(rows_of(&probe, &format!("QacWarm{n}")).await, 1);
        tokio::time::sleep(Duration::from_millis(gap_ms)).await;
        endpoint.blackhole();
        let action = format!("QacGap{gap_ms}");
        let finished = Arc::new(AtomicBool::new(false));
        let write = {
            let (port, finished, action) = (port.clone(), finished.clone(), action.clone());
            async move {
                write_audit_log(&*port, cluster, owner, &action, "Server", None, None, None).await;
                finished.store(true, Ordering::SeqCst);
            }
        };
        let driver = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            ladder_until(&finished, 20).await
        };
        // (the outer timeout is the net of the test: a write that nothing bounds never ends, and must fail the test, not hang the run)
        let (_, ended) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(write, driver)
        })
        .await
        .expect("the write and the ladder end inside the net: an unbounded write never does");
        let ended =
            ended.expect("the write ends by itself inside 20 virtual seconds, the hole still up");
        let text = log.text();
        let lines = lines_with(&text, &action);
        eprintln!(
            "QAC-LAB gap {gap_ms} ms: ended at virtual +{ended} s (bound {bound:?}), line: {}",
            lines.first().copied().unwrap_or("(none)")
        );
        assert!(
            ended <= 16,
            "gap {gap_ms}: ended at +{ended} s, past the bound of {bound:?} + a step"
        );
        // (the steps carry the real time of the sleeps between them, a little under a second in all: a write cut by the STATEMENT bound
        // is seen at the 15th step, never before the 14th; one that the pool refused at its verification, at the acquire bound, by the 6th)
        if gap_ms <= 900 {
            assert!(
                ended >= 14,
                "gap {gap_ms}: inside the verify window the write is held to the statement bound ({bound:?}), not to a shorter one: ended at +{ended} s"
            );
        } else {
            assert!(
                ended <= 6,
                "gap {gap_ms}: past the window the pool's own bound answers: ended at +{ended} s"
            );
        }
        assert_eq!(lines.len(), 1, "gap {gap_ms}: ONE counted loss: {text}");
        assert_eq!(rows_of(&probe, &action).await, 0, "the hole ate it");
        // the network is back: the next write is stored, and the pool did not shrink for good
        endpoint.restore();
        let after = format!("QacAfter{n}");
        tokio::time::timeout(
            Duration::from_secs(30),
            port.append(&entry(cluster, owner, &after)),
        )
        .await
        .expect("the pool must not wait on a connection that was cut")
        .expect("a write after the heal is stored");
        assert_eq!(rows_of(&probe, &after).await, 1);
        assert_eq!(
            rows_of(&probe, &action).await,
            0,
            "never written twice either"
        );
        assert!(
            pool.stats().size <= 2,
            "gap {gap_ms}: pool {}",
            pool.stats().size
        );
    }
}

/// N = 20 black-hole events on a pool of 4, four writers in each: every write of every event ends by itself, is counted once, leaves no
/// row; every connection that was cut is gone (the pool is empty after each event); and after the 20th the pool still serves a burst
/// of 8 writers on its 4 places (no place leaked, no permit lost).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_after_twenty_black_hole_events_the_pool_has_all_its_places() {
    let (log, _guard) = capture_warnings();
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let mut config = audit_pool_config(endpoint.url(), 4).expect("the audit class");
    config.reconnect_backoff = Duration::ZERO;
    let pool = PgPool::build(&config).expect("the audit pool");
    let port = PgAuditLog::new(pool.clone());
    let mut sizes = Vec::new();
    for event in 0..20 {
        // four connections, warm and just handed out (inside the verify window)
        let warm: Vec<_> = (0..4)
            .map(|k| {
                let port = port.clone();
                let action = format!("QacRecW{event}-{k}");
                async move { port.append(&entry(cluster, owner, &action)).await }
            })
            .collect();
        for result in futures_util::future::join_all(warm).await {
            result.expect("a warm write");
        }
        endpoint.blackhole();
        let done = Arc::new(AtomicU64::new(0));
        let writers: Vec<_> = (0..4)
            .map(|k| {
                let (port, done) = (port.clone(), done.clone());
                let action = format!("QacRecH{event}-{k}");
                async move {
                    write_audit_log(&port, cluster, owner, &action, "Server", None, None, None)
                        .await;
                    done.fetch_add(1, Ordering::SeqCst);
                }
            })
            .collect();
        let driver = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            for _ in 0..20 {
                jump(Duration::from_secs(1)).await;
                tokio::time::sleep(Duration::from_millis(40)).await;
                if done.load(Ordering::SeqCst) == 4 {
                    return true;
                }
            }
            false
        };
        let (_, ended) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(futures_util::future::join_all(writers), driver)
        })
        .await
        .expect("the four writes and the ladder end inside the net");
        assert!(ended, "event {event}: the four writes end by themselves");
        endpoint.restore();
        sizes.push(pool.stats().size);
        assert!(pool.stats().size <= 4);
    }
    let text = log.text();
    assert_eq!(
        text.lines()
            .filter(|l| l.contains("audit row NOT written") && l.contains("QacRecH"))
            .count(),
        80,
        "every one of the 80 rows is ONE counted loss"
    );
    let stored: i64 = probe
        .query_one(
            "SELECT count(*)::BIGINT FROM audit_log WHERE action LIKE 'QacRecH%'",
            &[],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(stored, 0, "the hole ate every row of every event");
    eprintln!("QAC-LAB pool size after each of 20 events: {sizes:?}");
    // the pool still has all its four places: a burst of eight on four is all stored
    let burst: Vec<_> = (0..8)
        .map(|k| {
            let port = port.clone();
            let action = format!("QacBurst{k}");
            async move { port.append(&entry(cluster, owner, &action)).await }
        })
        .collect();
    let results = tokio::time::timeout(
        Duration::from_secs(60),
        futures_util::future::join_all(burst),
    )
    .await
    .expect("the burst ends");
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert!(pool.stats().size <= 4, "{}", pool.stats().size);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-2: the boundary between the server's cancellation and the client's bound (real time, a 1 s server bound)
// ---------------------------------------------------------------------------------------------------------------------------------

/// An audit insert that waits for a lock of the table is cancelled by the SERVER at its `statement_timeout` (here 1 s: the client's bound
/// is 1.1 s). A lock that is gone before the server's bound: the row is stored and the call is Ok. A lock held past it: the SERVER's
/// cancellation is what the caller sees (`Timeout`), the connection is NOT thrown away (it is reused), and the client's bound did not
/// fire on a healthy network. The rounds at the instant of the boundary are printed: whichever of the two wins, the call has ONE outcome,
/// an `Ok` is a stored row exactly once, a `Timeout` a row never stored.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_the_servers_cancellation_comes_before_the_clients_bound_and_the_boundary_has_one_outcome()
 {
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "qac13c-locker")
        .await
        .expect("locker");
    // `QAC_STATEMENT_SECS=15` runs the production bound (the server's 15 s, the client's 15.1 s) in real time, six rounds around it
    let secs: u64 = std::env::var("QAC_STATEMENT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let bound_ms = secs * 1000;
    let config =
        audit_pool_config_with(db.url(), 8, Duration::from_secs(secs)).expect("the audit class");
    let pool = PgPool::build(&config).expect("pool");
    assert_eq!(
        pool.statement_bound(),
        Duration::from_millis(bound_ms + 100)
    );
    let port = PgAuditLog::new(pool.clone());
    port.append(&entry(cluster, owner, "QacBoundWarm"))
        .await
        .expect("warm");
    let (mut ok, mut timeout, mut lost) = (0, 0, 0);
    let holds: Vec<u64> = if secs == 1 {
        [
            200u64, 600, 900, 950, 990, 1000, 1010, 1050, 1090, 1150, 1300, 1600,
        ]
        .into_iter()
        .cycle()
        .take(24)
        .collect()
    } else {
        vec![
            bound_ms - 1000,
            bound_ms - 100,
            bound_ms,
            bound_ms + 50,
            bound_ms + 200,
            bound_ms + 1000,
        ]
    };
    for (round, hold_ms) in holds.into_iter().enumerate() {
        let action = format!("QacBound{round}-{hold_ms}");
        locker
            .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
            .await
            .expect("lock");
        let row = entry(cluster, owner, &action);
        let write = port.append(&row);
        let driver = async {
            // the insert is waiting for the lock on the server
            let net = Instant::now() + Duration::from_secs(10);
            loop {
                let waiting: i64 = probe
                    .query_one(
                        "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() \
                         AND wait_event_type = 'Lock' AND query ILIKE 'insert into%audit_log%'",
                        &[],
                    )
                    .await
                    .expect("count")
                    .get(0);
                if waiting > 0 {
                    break;
                }
                assert!(Instant::now() < net, "the insert never waited");
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            tokio::time::sleep(Duration::from_millis(hold_ms.saturating_sub(10))).await;
            locker.batch_execute("ROLLBACK").await.expect("unlock");
        };
        let (result, ()) = tokio::join!(write, driver);
        let stored = rows_of(&probe, &action).await;
        eprintln!("QAC-LAB boundary hold {hold_ms} ms: {result:?}, stored rows {stored}");
        match &result {
            Ok(()) => {
                ok += 1;
                assert_eq!(stored, 1, "an Ok is a stored row, exactly once");
            }
            Err(PortError::Timeout) => {
                timeout += 1;
                assert_eq!(stored, 0, "the server cancelled it: nothing stored");
            }
            Err(PortError::ConnectionLost) => {
                lost += 1;
                assert!(stored <= 1, "never twice");
            }
            other => panic!("hold {hold_ms}: {other:?}"),
        }
        if hold_ms + 400 <= bound_ms {
            assert!(
                result.is_ok(),
                "a lock gone long before the bounds is waited out: {result:?}"
            );
        }
        if hold_ms >= bound_ms + 300 {
            assert_eq!(
                result,
                Err(PortError::Timeout),
                "the server's cancellation comes first: the client's bound must not fire on a healthy network"
            );
        }
        assert!(pool.stats().size <= 2, "{}", pool.stats().size);
    }
    eprintln!("QAC-LAB boundary: ok {ok}, server timeout {timeout}, client-cut {lost}");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-2: accounting of every call through black-hole flaps, 64 writers on a pool of 8
// ---------------------------------------------------------------------------------------------------------------------------------

/// 64 writers loop on a pool of 8 for ~22 s while the network flaps (a black hole of 2.5 s, back for 2 s, five times). The audit class's
/// bound is shortened to 1 s (client 1.1 s) so the run is real time. Every call has a unique action and ends as exactly one of: stored
/// and told so, a counted failure (told so; stored or not), never "told stored, absent" (a silent loss), never two rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_sixty_four_writers_through_black_hole_flaps_lose_nothing_silently_and_duplicate_nothing()
 {
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let mut config =
        audit_pool_config_with(endpoint.url(), 8, Duration::from_secs(1)).expect("class");
    config.reconnect_backoff = Duration::ZERO;
    let pool = PgPool::build(&config).expect("pool");
    let port = PgAuditLog::new(pool.clone());
    let stop = Arc::new(AtomicBool::new(false));
    let writers: Vec<_> = (0..64)
        .map(|w| {
            let (port, stop) = (port.clone(), stop.clone());
            tokio::spawn(async move {
                let mut calls: Vec<(String, bool)> = Vec::new();
                let mut seq = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    let action = format!("QacF{w}-{seq}");
                    let ok = port.append(&entry(cluster, owner, &action)).await.is_ok();
                    calls.push((action, ok));
                    seq += 1;
                }
                calls
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(2)).await;
    for _ in 0..5 {
        endpoint.blackhole();
        tokio::time::sleep(Duration::from_millis(2500)).await;
        endpoint.restore();
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    stop.store(true, Ordering::SeqCst);
    let mut calls = Vec::new();
    for writer in writers {
        calls.extend(writer.await.expect("a writer task"));
    }
    let stored: HashMap<String, i64> = probe
        .query(
            "SELECT action, count(*)::BIGINT FROM audit_log WHERE action LIKE 'QacF%' GROUP BY action",
            &[],
        )
        .await
        .expect("stored")
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let (mut ok_present, mut err_absent, mut err_present, mut silent, mut duplicate) =
        (0, 0, 0, 0, 0);
    for (action, ok) in &calls {
        let n = stored.get(action).copied().unwrap_or(0);
        if n > 1 {
            duplicate += 1;
        }
        match (*ok, n >= 1) {
            (true, true) => ok_present += 1,
            (true, false) => silent += 1,
            (false, false) => err_absent += 1,
            (false, true) => err_present += 1,
        }
    }
    eprintln!(
        "QAC-LAB flaps: {} calls: ok/present {ok_present}, err/absent {err_absent}, err/present {err_present}, SILENT {silent}, DUPLICATE {duplicate}",
        calls.len()
    );
    assert_eq!(silent, 0, "a call told it stored a row that is not there");
    assert_eq!(duplicate, 0, "a row stored twice");
    assert!(
        err_absent > 0,
        "the hole must have cost rows, or the test tested nothing"
    );
    assert!(ok_present > 0);
    assert!(pool.stats().size <= 8);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// cancellation at every instant: the call has one outcome, the pool serves the next
// ---------------------------------------------------------------------------------------------------------------------------------

/// The write is dropped after a NUMBER OF POLLS (VEZHA-29 S-RAW-13f, QE-F6 of the S-RAW-13e QA: it used to be dropped by a `timeout` of 50
/// microseconds to 5 milliseconds, which on a loaded host completed none of the 400 and failed "the sweep must cover both sides"; a
/// threshold in time is a flake by construction). The future is polled `n` times by hand, the task yielding between the polls so that the
/// connection and the server make progress, and dropped if it has not ended: `n` = 0 drops it before its first poll (a call dropped
/// unstarted: ALWAYS dropped, never stored), a few polls drop it at one await point after another of the checkout, the prepare, the bind
/// and the answer, and the rounds that poll to the end are ALWAYS completed, so the sweep covers both sides on any host, by
/// construction and not by luck. A call that returned Ok is stored once; a dropped call is stored zero or one time, never two (the insert of
/// a dropped call is a task of its own since S-RAW-13e and may still finish: it is counted at the end, after the pool is quiet); and the
/// pool serves the very next call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_a_write_dropped_at_any_instant_is_stored_at_most_once_and_the_pool_serves_the_next()
{
    use std::future::Future;
    use std::task::Poll;
    /// Polls `call` at most `polls` times (`None`: to the end), a yield between two polls; `Some(result)` if it ended, `None` if it
    /// was dropped. The only net is a 60 s `timeout` around the whole call (a call that never ends fails instead of hanging the tier).
    async fn polled<T>(polls: Option<usize>, call: impl Future<Output = T>) -> Option<T> {
        let mut call = std::pin::pin!(call);
        tokio::time::timeout(Duration::from_secs(60), async {
            let mut polled = 0usize;
            loop {
                if polls.is_some_and(|limit| polled >= limit) {
                    return None;
                }
                polled += 1;
                if let Poll::Ready(result) =
                    std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx))).await
                {
                    return Some(result);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a call that was polled to the end never ended")
    }

    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let pool = PgPool::build(&audit_pool_config(db.url(), 4).expect("class")).expect("pool");
    let port = PgAuditLog::new(pool.clone());
    let (mut done, mut dropped, mut stored_after_drop) = (0u32, 0u32, 0u32);
    const ROUNDS: usize = 400;
    for round in 0..ROUNDS {
        let action = format!("QacCancel{round}");
        // 0 polls (dropped unstarted), 1 to 39 polls, and every 40th round to the end
        let polls = match round % 40 {
            39 => None,
            n => Some(n),
        };
        let outcome = polled(polls, port.append(&entry(cluster, owner, &action))).await;
        let present = rows_of(&probe, &action).await;
        match outcome {
            Some(Ok(())) => {
                done += 1;
                assert_eq!(present, 1, "round {round}: told stored");
            }
            Some(Err(error)) => panic!("round {round}: {error:?}"),
            None => {
                dropped += 1;
                assert!(
                    present <= 1,
                    "round {round}: dropped but stored {present} times"
                );
                stored_after_drop += u32::from(present == 1);
                if polls == Some(0) {
                    assert_eq!(
                        present, 0,
                        "round {round}: a call dropped before its first poll stored a row"
                    );
                }
            }
        }
        // the very next call is served, on whatever connection the pool has
        tokio::time::timeout(
            Duration::from_secs(60),
            port.append(&entry(cluster, owner, &format!("QacCancelNext{round}"))),
        )
        .await
        .expect("the pool serves the next call")
        .expect("and stores it");
    }
    eprintln!(
        "QAC-LAB cancel sweep: completed {done}, dropped {dropped} (of which stored {stored_after_drop})"
    );
    // by construction: 10 rounds poll to the end, 10 are dropped before their first poll
    assert!(
        done >= (ROUNDS / 40) as u32 && dropped >= (ROUNDS / 40) as u32,
        "the sweep must cover both sides"
    );
    // the inserts of dropped calls are tasks of their own: once the pool is quiet, no action was stored twice
    let mut polls = 0;
    while pool.stats().idle < pool.stats().size {
        polls += 1;
        assert!(polls < 1_500, "the pool never went quiet");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let twice: i64 = probe
        .query_one(
            "SELECT count(*)::BIGINT FROM (SELECT action FROM audit_log WHERE action LIKE 'QacCancel%' GROUP BY action HAVING count(*) > 1) t",
            &[],
        )
        .await
        .expect("duplicates")
        .get(0);
    assert_eq!(twice, 0, "a row stored twice");
    assert!(pool.stats().size <= 4);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-5: the page gate under cancellation, what the SERVER keeps running, a page in a black hole
// ---------------------------------------------------------------------------------------------------------------------------------

async fn pages_blocked_on_the_server(probe: &tokio_postgres::Client) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() \
             AND state = 'active' AND wait_event_type = 'Lock' AND query ILIKE '%count(*)%audit_log%'",
            &[],
        )
        .await
        .expect("count")
        .get(0)
}

fn all_rows() -> AuditWindow {
    AuditWindow {
        from: None,
        to: None,
    }
}

/// 1,000 pages are asked at once while a lock keeps the first in flight, and are all cancelled (the clients went away): the gate leaks no
/// place (the next page is served as soon as the lock is gone), and no page of the 1,000 is lost to the pool. Then eight pages in a row
/// are cancelled while in flight, each after the SERVER was seen running its count: how many pages the server runs at once is printed.
/// A cancelled page gives its place back at once, but its statement is still running on the server (no cancel request is sent; the
/// connection is closed): the number of server-side pages after eight cancellations is the measure of what the gate does NOT bound.
///
/// FLIPPED by S-RAW-13d (QC-F1; it was `qac_db_cancelled_pages_leak_no_place_and_the_servers_statements_outlive_their_clients`, which
/// recorded `[1, 2, 3, 4, 5, 6, 7, 8]`): the place is owned by the task that runs the page, so a cancelled page keeps its place until its
/// statement has ended and the pages behind it WAIT: the server runs exactly one page statement after each of the eight cancellations,
/// and the next page is served as soon as the abandoned statement ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_cancelled_pages_keep_their_place_and_the_servers_statements_never_outnumber_the_places()
 {
    let db = TestDb::create().await.expect("a test database");
    let (probe, _owner, cluster) = seeded(&db).await;
    let ports = crate::bootstrap::config::open_pg_adapters(db.url(), 10).expect("the adapters");
    let audit = ports.audit_log.clone();
    let locker = crate::connect_postgres(db.url(), "qac13c-locker")
        .await
        .expect("locker");

    // (1) 1,000 asked, all cancelled
    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let pages: Vec<_> = (0..1000)
        .map(|_| {
            let audit = audit.clone();
            tokio::spawn(async move { audit.page(cluster, &all_rows(), 50, 0).await })
        })
        .collect();
    let net = Instant::now() + Duration::from_secs(20);
    while pages_blocked_on_the_server(&probe).await < 1 {
        assert!(Instant::now() < net, "no page reached the lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for page in &pages {
        page.abort();
    }
    for page in pages {
        let _ = page.await;
    }
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    // the place is free: eight pages in a row are served
    for round in 0..8 {
        let served = tokio::time::timeout(
            Duration::from_secs(20),
            audit.page(cluster, &all_rows(), 50, 0),
        )
        .await
        .unwrap_or_else(|_| panic!("round {round}: the gate leaked its place"));
        served.unwrap_or_else(|e| panic!("round {round}: {e:?}"));
    }

    // (2) eight cancelled in flight, one after the other: the server's view
    let net = Instant::now() + Duration::from_secs(20);
    while pages_blocked_on_the_server(&probe).await > 0 {
        assert!(
            Instant::now() < net,
            "the zombies of the first part never ended"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let mut seen_on_the_server = Vec::new();
    for round in 1..=8i64 {
        let audit = audit.clone();
        let page = tokio::spawn(async move { audit.page(cluster, &all_rows(), 50, 0).await });
        let net = Instant::now() + Duration::from_secs(20);
        // the first page reaches the lock; the pages after it cannot be admitted while the abandoned one holds the place (they are
        // given a moment to be admitted wrongly: the invariant asserted below is what the server runs, never a time)
        while round == 1 && pages_blocked_on_the_server(&probe).await < 1 {
            assert!(
                Instant::now() < net,
                "round {round}: the first page did not reach the lock"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if round > 1 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        page.abort();
        let _ = page.await;
        seen_on_the_server.push(pages_blocked_on_the_server(&probe).await);
    }
    eprintln!(
        "QAC-LAB gate=1 and after each of 8 cancellations the server runs this many pages: {seen_on_the_server:?}"
    );
    assert_eq!(
        seen_on_the_server,
        vec![1; 8],
        "the place stays owned until the abandoned statement ends: one page statement on the server, never more"
    );
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    let net = Instant::now() + Duration::from_secs(20);
    while pages_blocked_on_the_server(&probe).await > 0 {
        assert!(
            Instant::now() < net,
            "the server's pages never ended after the lock went"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    audit
        .page(cluster, &all_rows(), 50, 0)
        .await
        .expect("a page after it all");
}

/// A page in a network black hole has NO bound of the client's own: `page_on` runs its three statements bare (the bound of S-RAW-13c is
/// on `append` only), so the page holds the one place and its connection until the kernel's `tcp_user_timeout` ends the socket (30 s;
/// 15 minutes where an operator's connection string removes the guard). Here the endpoint is a user-space proxy whose sockets never
/// close, so nothing ends it: an hour of virtual time later the page is still waiting, and every other reader of the replica is refused
/// at the acquire bound (the pool's 503). THIS TEST RECORDS THE LIMIT (finding QF-C1 of the S-RAW-13c QA) and is to be flipped, with the
/// bound added to `page_on`, to "the page ends at the statement bound".
///
/// FLIPPED by S-RAW-13d (QC-F2; it was `qac_db_a_page_in_a_black_hole_has_no_client_bound_and_holds_the_only_place`): each statement of a
/// page is held to the pool's client bound, so the first page ENDS inside the virtual horizon (at the bound, `ConnectionLost`, one
/// statement counted, its connection thrown away), a second reader that asked meanwhile is refused as BUSY (the place was taken), and
/// once the bound has fired the place is free again: a reader after the network is back is served.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_a_page_in_a_black_hole_ends_at_the_statement_bound_and_gives_the_place_back() {
    let db = TestDb::create().await.expect("a test database");
    let (_probe, _owner, cluster) = seeded(&db).await;
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let mut config = audit_pool_config(endpoint.url(), 10).expect("class");
    config.reconnect_backoff = Duration::ZERO;
    let pool = PgPool::build(&config).expect("pool");
    let log = PgAuditLog::new(pool.clone());
    log.page(cluster, &all_rows(), 50, 0)
        .await
        .expect("a warm page");
    endpoint.blackhole();
    let window = all_rows();
    let first = log.page(cluster, &window, 50, 0);
    tokio::pin!(first);
    // the first page is swallowed; a second reader asks for the place
    let second_finished = Arc::new(AtomicBool::new(false));
    let second = {
        let (log, finished) = (log.clone(), second_finished.clone());
        async move {
            let outcome = log.page(cluster, &all_rows(), 50, 0).await;
            finished.store(true, Ordering::SeqCst);
            outcome
        }
    };
    tokio::pin!(second);
    // drive both: poll the first for a moment (it goes into the hole), then the second (it waits for the place)
    let _ = tokio::time::timeout(Duration::from_millis(300), &mut first).await;
    let waiter = async {
        let mut stepped = 0;
        while !second_finished.load(Ordering::SeqCst) && stepped < 10 {
            jump(Duration::from_secs(1)).await;
            tokio::time::sleep(Duration::from_millis(40)).await;
            stepped += 1;
        }
        stepped
    };
    let (outcome, stepped) = tokio::join!(&mut second, waiter);
    let refused = outcome.expect_err("the second reader is refused");
    eprintln!(
        "QAC-LAB second reader refused after {stepped} virtual s: {:?}",
        refused.error
    );
    assert!(refused.error.is_unavailable(), "{:?}", refused.error);
    assert!(
        refused
            .error
            .to_string()
            .contains("places of the audit read")
    );
    assert_eq!(
        refused.step,
        vezha_application::audit_log::PageStep::Busy,
        "a reader that found the place taken is told BUSY, not that the database is down (QC-F5)"
    );
    // the first page ends by itself, at the client's bound, inside the horizon of the ladder (the virtual seconds it was seen finished at
    // are printed: the bound is 15.1 s, the second reader's wait was part of them)
    let mut ended = None;
    for step in 1..=25u64 {
        jump(Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        if let Ok(done) = tokio::time::timeout(Duration::from_millis(100), &mut first).await {
            ended = Some((step, done));
            break;
        }
    }
    let (step, done) = ended.expect("the page ends at the client's bound: it has one now");
    eprintln!(
        "QAC-LAB first page ended {step} virtual s after the second reader's refusal: {done:?}"
    );
    let failed = done.expect_err("a page into a black hole fails");
    assert_eq!(
        failed.error,
        PortError::ConnectionLost,
        "cut at the bound: the connection was lost under the statement"
    );
    assert_eq!(
        log.unanswered_page_statements(),
        1,
        "the statement that was cut is counted, once"
    );
    // the place came back with the end of the page: once the network is back a reader is served (the pool was emptied by the cut, the
    // next page opens a new connection)
    endpoint.restore();
    tokio::time::sleep(Duration::from_millis(100)).await;
    log.page(cluster, &all_rows(), 50, 0)
        .await
        .expect("the place is free and the pool serves again");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the REAL network black hole (iptables), only where QAC_IPTABLES=1
// ---------------------------------------------------------------------------------------------------------------------------------

/// Drops every packet between this container and the database host while it lives; removes the rules when dropped.
struct PacketFilter {
    rules: Vec<Vec<String>>,
}

impl PacketFilter {
    fn drop_all_to(host: &str) -> Self {
        let rules: Vec<Vec<String>> = vec![
            [
                "OUTPUT", "-d", host, "-p", "tcp", "--dport", "5432", "-j", "DROP",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            [
                "INPUT", "-s", host, "-p", "tcp", "--sport", "5432", "-j", "DROP",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        ];
        for rule in &rules {
            let status = std::process::Command::new("iptables")
                .arg("-I")
                .args(rule)
                .status()
                .expect("iptables must be runnable (QAC_IPTABLES=1 says it is)");
            assert!(status.success(), "iptables -I {rule:?}");
        }
        Self { rules }
    }
}

impl Drop for PacketFilter {
    fn drop(&mut self) {
        for rule in &self.rules {
            let _ = std::process::Command::new("iptables")
                .arg("-D")
                .args(rule)
                .status();
        }
    }
}

fn database_address(url: &str) -> String {
    use std::net::ToSocketAddrs;
    let host = url
        .split('@')
        .nth(1)
        .and_then(|rest| rest.split(['/', ':']).next())
        .expect("a host in the url");
    (host, 5432)
        .to_socket_addrs()
        .expect("resolve the database host")
        .find(|a| a.is_ipv4())
        .expect("an IPv4 address")
        .ip()
        .to_string()
}

/// The REAL black hole: an `iptables` DROP between the worker and the database while a write (and then a page) is in flight on a warm
/// connection, in real time, production configuration. The wall-clock figures are PRINTED, not asserted (the lab lines are the record).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and, for the real hole, QAC_IPTABLES=1 (a container with NET_ADMIN)"]
async fn qac_db_the_real_network_black_hole_with_iptables() {
    if std::env::var("QAC_IPTABLES").as_deref() != Ok("1") {
        eprintln!("QAC-LAB iptables: skipped (QAC_IPTABLES is not 1)");
        return;
    }
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let address = database_address(db.url());
    let pool = PgPool::build(&audit_pool_config(db.url(), 8).expect("class")).expect("pool");
    let log = PgAuditLog::new(pool.clone());
    for (n, gap_ms) in [0u64, 300, 900, 1300, 5000].into_iter().enumerate() {
        log.append(&entry(cluster, owner, &format!("QacRealWarm{n}")))
            .await
            .expect("warm");
        tokio::time::sleep(Duration::from_millis(gap_ms)).await;
        let action = format!("QacReal{gap_ms}");
        let started = Instant::now();
        let outcome = {
            let _hole = PacketFilter::drop_all_to(&address);
            tokio::time::timeout(
                Duration::from_secs(90),
                log.append(&entry(cluster, owner, &action)),
            )
            .await
        };
        let elapsed = started.elapsed();
        eprintln!(
            "QAC-LAB real hole, gap {gap_ms} ms: write ended after {elapsed:?} with {outcome:?}; pool size {}",
            pool.stats().size
        );
        // the next write after the heal: stored on a NEW connection. A pool whose connect timed out in the hole holds callers off for the
        // 3 s of its single-flight gate (production's, the same on every class): those refusals are counted and printed, then it is stored
        let mut refused = 0;
        let next = loop {
            let attempt = tokio::time::timeout(
                Duration::from_secs(60),
                log.append(&entry(cluster, owner, &format!("QacRealNext{n}-{refused}"))),
            )
            .await;
            match attempt {
                Ok(Err(PortError::Unavailable(_))) if refused < 6 => {
                    refused += 1;
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                }
                other => break other,
            }
        };
        eprintln!(
            "QAC-LAB real hole, gap {gap_ms} ms: the next write {next:?} after {refused} held-off refusals, stored rows of the cut one {}",
            rows_of(&probe, &action).await
        );
        assert!(
            matches!(next, Ok(Ok(()))),
            "the next write is stored on a new connection: {next:?}"
        );
        assert_eq!(rows_of(&probe, &action).await, 0);
    }
    // a page in the real hole: how long is the only place held, and what does a second reader see
    log.page(cluster, &all_rows(), 50, 0)
        .await
        .expect("a warm page");
    let _hole = PacketFilter::drop_all_to(&address);
    let started = Instant::now();
    let first = {
        let log = log.clone();
        tokio::spawn(async move {
            let outcome = log.page(cluster, &all_rows(), 50, 0).await;
            (
                outcome.map(|_| ()).map_err(|e| format!("{:?}", e.error)),
                Instant::now(),
            )
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let asked = Instant::now();
    let second = log.page(cluster, &all_rows(), 50, 0).await;
    let second = second.map(|_| ()).map_err(|e| (e.step, e.error));
    eprintln!(
        "QAC-LAB real hole, page: second reader answered after {:?}: {second:?}",
        asked.elapsed(),
    );
    // FLIPPED by S-RAW-13d (QC-F2: the first page held the place for the kernel's 30.36 s and nothing of the client's ended it): the
    // second reader is told BUSY, and what ends the first page is the CLIENT's bound (one statement counted as unanswered), not the
    // kernel's `tcp_user_timeout` (which would count none); no wall-clock threshold is asserted, the durations are printed
    assert_eq!(
        second.expect_err("a second reader is refused").0,
        vezha_application::audit_log::PageStep::Busy
    );
    let (outcome, ended) = tokio::time::timeout(Duration::from_secs(150), first)
        .await
        .expect("the first page ends")
        .expect("task");
    eprintln!(
        "QAC-LAB real hole, page: the first page held the place for {:?}: {outcome:?}",
        ended.duration_since(started)
    );
    assert_eq!(outcome, Err("ConnectionLost".to_string()));
    assert_eq!(
        log.unanswered_page_statements(),
        1,
        "the client's bound ended the page, not the kernel's guard"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-1: the budget figures are DERIVED (the dev's pin types 31 and 20 as literals)
// ---------------------------------------------------------------------------------------------------------------------------------

/// The per-replica figure, the one-container-per-mode figure and the replicas a default server carries are derived here from the enum of the
/// modes, the constants and the two registries, with no number typed (VEZHA-29 S-RAW-13f: this test typed 30, 31 and 55 from its own list of
/// constants, which did not hold the agent pool of S-RAW-7b nor the pools of the standalone containers; it now reads the ONE derivation,
/// `sraw13d_tests::connection_budget`, and compares it with the pin that sits next to it, `PINNED_BUDGET`). `the_doc_of_the_pool_budget_...`
/// types no number either, so a mode whose in-tree default grows (the ingress from 6 to 10) cannot leave a pin green and a doc wrong.
#[test]
fn qac_the_connection_budget_is_derived_from_the_modes_and_the_constants() {
    use crate::bootstrap::config::{
        ACCOUNT_POOL_MAX_SIZE, FAVORITES_POOL_MAX_SIZE, REPOSITORY_POOL_MAX_SIZE,
    };
    use crate::sraw13d_tests::{DEFAULT_SERVER_USABLE, PINNED_BUDGET, connection_budget, modes};
    let b = connection_budget();
    // the pieces are the constants' own: the business API's classes are the registry's six, and a class changed in its constant moves the sum
    let adapter_pools_by_constant = REPOSITORY_POOL_MAX_SIZE
        + ACCOUNT_POOL_MAX_SIZE
        + FAVORITES_POOL_MAX_SIZE
        + vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE
        + crate::bootstrap::config::AUDIT_POOL_MAX_SIZE
        + vezha_adapter_postgres::AGENT_POOL_MAX_SIZE;
    assert_eq!(
        b.business_api_adapter_pools, adapter_pools_by_constant,
        "the registry's six classes are the six constants"
    );
    assert_eq!(
        b.in_tree_all_modes,
        modes()
            .into_iter()
            .map(crate::pg_pool::PoolConfig::default_max_size)
            .sum::<usize>()
    );
    assert_eq!(
        b, PINNED_BUDGET,
        "the budget the constants make is the one the owner was told"
    );
    // what a default server (100, 3 kept for superusers) carries
    let replicas_that_fit = 1 + (DEFAULT_SERVER_USABLE - b.one_per_mode) / b.replica;
    assert_eq!(
        replicas_that_fit, 1,
        "ONE business-api replica fits (the stack once, every pool full), the second does not"
    );
    assert!(
        b.one_per_mode + b.replica > DEFAULT_SERVER_USABLE,
        "two replicas ({}) do not",
        b.one_per_mode + b.replica
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-5: the place comes back after a page that FAILS, and a second reader waits for it and is served
// ---------------------------------------------------------------------------------------------------------------------------------

/// A page whose statement fails (the rows query: a column of the table is not there) ends with the failure and gives its place back: the
/// pages that follow are served as soon as the table is whole again, not refused after the 5 s wait of a place that never returned. (The
/// pages run one after the other here: a leaked place shows as the second page being refused or hanging.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_a_page_that_fails_gives_its_place_back() {
    let db = TestDb::create().await.expect("a test database");
    let (probe, _owner, cluster) = seeded(&db).await;
    let ports = crate::bootstrap::config::open_pg_adapters(db.url(), 10).expect("the adapters");
    let audit = ports.audit_log.clone();
    probe
        .batch_execute("ALTER TABLE audit_log RENAME COLUMN ip TO qa_ip")
        .await
        .expect("break the table");
    for round in 0..3 {
        let failed = tokio::time::timeout(
            Duration::from_secs(3),
            audit.page(cluster, &all_rows(), 50, 0),
        )
        .await
        .unwrap_or_else(|_| {
            panic!("round {round}: the page waited for a place that never came back")
        });
        let failure = failed.expect_err("the rows query fails on the broken table");
        assert!(
            !failure.error.is_unavailable(),
            "round {round}: a failed statement is not the gate's refusal: {failure:?}"
        );
    }
    probe
        .batch_execute("ALTER TABLE audit_log RENAME COLUMN qa_ip TO ip")
        .await
        .expect("mend the table");
    for round in 0..3 {
        tokio::time::timeout(
            Duration::from_secs(3),
            audit.page(cluster, &all_rows(), 50, 0),
        )
        .await
        .unwrap_or_else(|_| panic!("round {round}: the place was never given back"))
        .unwrap_or_else(|e| panic!("round {round}: {e:?}"));
    }
}

/// A second reader that comes while the first page is in flight WAITS for the place (up to the pool's acquire bound) and is served when
/// the first ends: the refusal is for a place that stays taken, not for any reader that arrives while one page is running. (A gate with
/// a wait of zero is a gate that turns every second reader into a 503.) The two pages are held by a lock for a second and a half.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_a_second_reader_waits_for_the_place_and_is_served() {
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let ports = crate::bootstrap::config::open_pg_adapters(db.url(), 10).expect("the adapters");
    let audit = ports.audit_log.clone();
    let locker = crate::connect_postgres(db.url(), "qac13c-locker")
        .await
        .expect("locker");
    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let first = {
        let audit = audit.clone();
        tokio::spawn(async move { audit.page(cluster, &all_rows(), 50, 0).await })
    };
    let net = Instant::now() + Duration::from_secs(20);
    while pages_blocked_on_the_server(&probe).await < 1 {
        assert!(
            Instant::now() < net,
            "the first page never reached the lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let second = {
        let audit = audit.clone();
        tokio::spawn(async move { audit.page(cluster, &all_rows(), 50, 0).await })
    };
    // the second page is NOT on the server: it waits for the place
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(pages_blocked_on_the_server(&probe).await, 1);
    let _ = owner;
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    first
        .await
        .expect("task")
        .expect("the first page is served");
    second
        .await
        .expect("task")
        .expect("the second reader waited for the place and is served, not refused");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-2 residual, from the user's side: how long a session end is held in a black hole
// ---------------------------------------------------------------------------------------------------------------------------------

/// The end of a terminal session, step by step as `ws.rs` runs it: `finish()` (the queue of typed-line rows is drained, for at most
/// `TERMINAL_AUDIT_DRAIN_LIMIT`), THEN the `TerminalClose` row, and only then the socket is released. In a black hole that follows a warm
/// write, each row is held to the client's bound (15.1 s) one after the other, so a session with typed lines still queued is held by the
/// drain (30 s) AND by the close row (15.1 s): the virtual second at which the whole end was seen finished is printed. (The developer's
/// note says "a session end can still be held 15.1 s": that is the session with nothing queued.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_the_end_of_a_session_in_a_black_hole_is_held_by_the_drain_and_the_close_row() {
    let db = TestDb::create().await.expect("a test database");
    let (_probe, owner, cluster) = seeded(&db).await;
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    // (queued typed lines, the production hold-off of 3 s after a failed connect kept: the fault harnesses remove it)
    for (queued, production_hold_off) in [
        (0usize, false),
        (3, false),
        (10, false),
        (0, true),
        (3, true),
        (10, true),
    ] {
        let mut config = audit_pool_config(endpoint.url(), 10).expect("class");
        if !production_hold_off {
            config.reconnect_backoff = Duration::ZERO;
        }
        let pool = PgPool::build(&config).expect("pool");
        // (FLIPPED by S-RAW-13d, QC-F3: the port the composition root builds, with its write bound: `audit_log_policy`)
        let port: Arc<dyn AuditLog> = Arc::new(crate::bootstrap::config::audit_log_policy(
            PgAuditLog::new(pool.clone()),
        ));
        write_audit_log(
            &*port,
            cluster,
            owner,
            "QacSessionWarm",
            "Server",
            None,
            None,
            None,
        )
        .await;
        let mut audit = crate::TerminalAuditCtx {
            pool: Some(port.clone()),
            cluster_id: cluster,
            user_id: owner,
            server_id: Uuid::new_v4(),
            ip: None,
            user_email: "op@vezha.test".to_string(),
            cmd_buf: String::new(),
            cmd_over: Default::default(),
            in_escape: false,
            writer: None,
            input: Default::default(),
        };
        endpoint.blackhole();
        for n in 0..queued {
            audit.feed(format!("echo line{n}\r").as_bytes());
        }
        let finished = Arc::new(AtomicBool::new(false));
        let end = {
            let (port, finished) = (port.clone(), finished.clone());
            async move {
                audit.finish().await;
                write_audit_log_on_pool(
                    &*port,
                    cluster,
                    owner,
                    "TerminalClose",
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
            tokio::time::sleep(Duration::from_millis(200)).await;
            ladder_until(&finished, 70).await
        };
        let (_, seen) =
            tokio::time::timeout(Duration::from_secs(90), async { tokio::join!(end, driver) })
                .await
                .expect("the end of the session ends inside the net");
        let seen = seen.expect("the end of the session is bounded");
        eprintln!(
            "QAC-LAB session end in a black hole with {queued} typed lines queued, production hold-off {production_hold_off}: finished at virtual +{seen} s (drain limit {:?}, close-row bound {:?})",
            crate::http::ws_terminal::TERMINAL_AUDIT_DRAIN_LIMIT,
            crate::bootstrap::config::AUDIT_WRITE_BOUND
        );
        assert!(seen <= 50, "{queued} queued: {seen} s");
        // FLIPPED by S-RAW-13d (QC-F3: 15 s with nothing queued, 20 s typed-ahead with the production hold-off, 34 s without it): the close row
        // is held to the WRITE bound (`AUDIT_WRITE_BOUND`), and with typed lines queued the one connect the next row attempts is held to the
        // pool's acquire bound; the figures are derived from the constants, with a step or two of slack for the one-second ladder
        let write = crate::bootstrap::config::AUDIT_WRITE_BOUND.as_secs();
        let acquire = pool.acquire_bound().as_secs();
        if queued == 0 {
            assert!(
                (write.saturating_sub(1)..=write + 2).contains(&seen),
                "nothing queued: the end of the session is held to the write bound ({write} s), not the statement bound: {seen} s"
            );
        } else if production_hold_off {
            assert!(
                seen <= write + acquire + 2,
                "{queued} queued with the production hold-off: one write bound and one acquire bound ({write} + {acquire} s), the rest refused at once: {seen} s"
            );
        }
        endpoint.restore();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-1 on a real server: every adapter class of the composition root saturated at once
// ---------------------------------------------------------------------------------------------------------------------------------

/// The directory, account, favourites and audit classes of `open_pg_adapters` are driven past their sizes AT ONCE (the notification
/// class has no port that is cheap to saturate here and is counted in the budget by its constant; the agent class is not driven by this
/// crowd): the sessions of the database, sampled every 5 ms, never exceed the sum of those four sizes (their constants', no figure is typed
/// here: VEZHA-29 S-RAW-11b), which with the in-tree pool and the notification class is a business-api replica less its agent class. A slow
/// trigger keeps the audit inserts in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_db_every_adapter_class_saturated_at_once_stays_inside_the_budget() {
    use crate::bootstrap::config::{
        ACCOUNT_POOL_MAX_SIZE, AUDIT_POOL_MAX_SIZE, FAVORITES_POOL_MAX_SIZE,
        REPOSITORY_POOL_MAX_SIZE,
    };
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let ports = crate::bootstrap::config::open_pg_adapters(db.url(), 10).expect("the adapters");
    probe
        .batch_execute(
            "CREATE FUNCTION qac_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.25); RETURN NEW; END $$; \
             CREATE TRIGGER qac_slow BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qac_slow()",
        )
        .await
        .expect("slow trigger");
    let sampler = crate::connect_postgres(db.url(), "qac13c-sampler")
        .await
        .expect("sampler");
    // the sessions that are there before any pool has been used (the harness's own; the adapters' pools are lazy)
    let resting: i64 = sampler
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() \
             AND backend_type = 'client backend' AND pid <> pg_backend_pid() \
             AND application_name NOT IN ('qac13c-probe', 'qac13c-sampler')",
            &[],
        )
        .await
        .expect("count")
        .get(0);
    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(0));
    let sample = {
        let (stop, peak) = (stop.clone(), peak.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                if let Ok(row) = sampler
                    .query_one(
                        "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() \
                         AND backend_type = 'client backend' AND pid <> pg_backend_pid() \
                         AND application_name NOT IN ('qac13c-probe', 'qac13c-sampler')",
                        &[],
                    )
                    .await
                {
                    peak.fetch_max(row.get::<_, i64>(0).max(0) as u64, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };
    let mut crowd = Vec::new();
    for n in 0..64 {
        let audit = ports.audit_log.clone();
        let e = entry(cluster, owner, &format!("QacSat{n}"));
        crowd.push(tokio::spawn(async move {
            for _ in 0..3 {
                let _ = audit.append(&e).await;
            }
        }));
    }
    for _ in 0..8 {
        let audit = ports.audit_log.clone();
        crowd.push(tokio::spawn(async move {
            for _ in 0..20 {
                let _ = audit.page(cluster, &all_rows(), 50, 0).await;
            }
        }));
    }
    for _ in 0..40 {
        let access = ports.cluster_access.clone();
        crowd.push(tokio::spawn(async move {
            for _ in 0..200 {
                let _ = access.owner(cluster).await;
                let _ = access.member_role(cluster, owner).await;
            }
        }));
    }
    for _ in 0..20 {
        let access = ports.cluster_access.clone();
        crowd.push(tokio::spawn(async move {
            for _ in 0..300 {
                let _ = access.account_standing(owner).await;
            }
        }));
    }
    for _ in 0..20 {
        let store = ports.mcp_store.clone();
        crowd.push(tokio::spawn(async move {
            for _ in 0..300 {
                let _ = store.is_explicit_owner(cluster, owner).await;
            }
        }));
    }
    for task in crowd {
        task.await.expect("a crowd task");
    }
    stop.store(true, Ordering::SeqCst);
    sample.await.ok();
    let adapters = REPOSITORY_POOL_MAX_SIZE
        + ACCOUNT_POOL_MAX_SIZE
        + FAVORITES_POOL_MAX_SIZE
        + AUDIT_POOL_MAX_SIZE;
    let peak = peak.load(Ordering::SeqCst).saturating_sub(resting as u64);
    eprintln!(
        "QAC-LAB budget: peak sessions of the four saturated classes {peak} beyond the {resting} resting session(s) of the harness (the sum of their sizes is {adapters}; with the in-tree pool 10 and notification 2 a replica is {})",
        adapters + 12
    );
    assert!(
        peak <= adapters as u64,
        "{peak} sessions against four classes that add up to {adapters}"
    );
    assert!(
        peak >= AUDIT_POOL_MAX_SIZE as u64,
        "the crowd must have saturated at least the audit class: {peak}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// per-caller identity: every caller of the audit write is fail-open, whatever the port answers (the new `Unanswered` path included)
// ---------------------------------------------------------------------------------------------------------------------------------

/// A port whose every write ends as `error`.
struct Failing(PortError);

#[async_trait::async_trait]
impl AuditLog for Failing {
    async fn append(&self, _entry: &AuditEntry) -> Result<(), PortError> {
        Err(self.0.clone())
    }
    async fn page(
        &self,
        _cluster_id: Uuid,
        _window: &AuditWindow,
        _limit: i64,
        _offset: i64,
    ) -> Result<vezha_application::audit_log::AuditPage, vezha_application::audit_log::PageError>
    {
        unreachable!("no page in this test")
    }
}

/// What the callers of the audit write do with the port's answer: nothing that can fail them. `write_audit_log` (the clusters, server
/// operations and OTP callers) and `write_audit_log_on_pool` (the terminal rows) return `()` for EVERY error the port can answer, the
/// connection lost under the statement (what an unanswered statement is mapped to) included; each lost row is ONE counted line of its
/// kind (a refusal of the pool says so, anything else is a failed write); and the row's own content is never in the line. A fail-closed
/// caller of the audit table does not exist behind this port: the MCP intent row goes through the store (`McpStore::insert_audit_row`,
/// a different adapter, untouched by the bound) and keeps its own 503.
#[tokio::test]
async fn qac_every_caller_of_the_audit_write_stays_fail_open_for_every_answer_of_the_port() {
    let (log, _guard) = capture_warnings();
    let answers: Vec<(&str, PortError, &str)> = vec![
        (
            "connection-lost",
            PortError::ConnectionLost,
            "insert failed: the database connection was lost under the statement",
        ),
        (
            "timeout",
            PortError::Timeout,
            "insert failed: the database gave up on the statement",
        ),
        (
            "unavailable",
            PortError::Unavailable("pool exhausted".into()),
            "no database connection (code 0x",
        ),
        (
            "overloaded",
            PortError::Overloaded,
            "no database connection (code 0x",
        ),
        ("lock", PortError::LockNotAvailable, "insert failed"),
        (
            "internal",
            PortError::Internal("sqlstate 22P02".into()),
            "insert failed: database error: sqlstate 22P02",
        ),
    ];
    for (label, answer, words) in answers {
        let port = Failing(answer);
        let (cluster, actor) = (Uuid::new_v4(), Uuid::new_v4());
        let marker = "QAC-ROW-CONTENT-MARKER";
        let plain = format!("QacCallerPlain-{label}");
        let on_pool = format!("QacCallerPool-{label}");
        // both spellings return the unit: nothing to fail the action over
        let () = write_audit_log(
            &port,
            cluster,
            actor,
            &plain,
            "Server",
            None,
            Some(&format!("{{\"typed\":\"{marker}\"}}")),
            None,
        )
        .await;
        let () = write_audit_log_on_pool(
            &port,
            cluster,
            actor,
            &on_pool,
            "Server",
            None,
            Some(&format!("{{\"typed\":\"{marker}\"}}")),
            None,
        )
        .await;
        let text = log.text();
        for action in [&plain, &on_pool] {
            let lines = lines_with(&text, action);
            assert_eq!(
                lines.len(),
                1,
                "{label}: one counted line for {action}: {text}"
            );
            assert!(lines[0].contains(words), "{label}: {}", lines[0]);
        }
        assert!(
            !text.contains(marker),
            "{label}: the row's content is in the log"
        );
    }
}
