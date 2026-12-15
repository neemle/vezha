//! VEZHA-29 S-RAW-13d, database tier: the page of the audit read against a reader that goes away (QC-F1), a statement that is never
//! answered (QC-F2) and a gate that is full (QC-F5), on the composition root's own audit port and on the audit class's own pool.
//!
//! No wall-clock threshold is asserted. Where a time is the point (a page into a black hole) the clock is MOVED, one second at a time, and
//! the step at which the call was seen finished is printed; everything else is an invariant sampled from the server (`pg_stat_activity`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::RepoError as PortError;
use vezha_application::audit_log::{AuditLog, AuditWindow, PageStep};

use crate::bootstrap::config::audit_pool_config;
use crate::db_fault_harness::FaultyPostgres;
use crate::pg_test_harness::TestDb;

async fn jump(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

fn all_rows() -> AuditWindow {
    AuditWindow {
        from: None,
        to: None,
    }
}

async fn seeded(db: &TestDb) -> (tokio_postgres::Client, Uuid) {
    let probe = crate::connect_postgres(db.url(), "s13d-probe")
        .await
        .expect("probe");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300); \
             INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip) \
             SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL FROM generate_series(1, 120)"
        ))
        .await
        .expect("seed");
    (probe, cluster)
}

/// Page statements the server is running right now (client backends, active, reading the audit table or the users it joins): the number
/// the gate is to bound.
async fn page_statements_on_the_server(probe: &tokio_postgres::Client) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' \
             AND state = 'active' AND pid <> pg_backend_pid() AND (query ILIKE '%count(*)%audit_log%' OR query ILIKE '%left outer join \"app_users\"%')",
            &[],
        )
        .await
        .expect("count")
        .get(0)
}

/// QC-F2: EVERY statement of a page is held to the client's bound, not only the first. A lock keeps the statement under test in flight on
/// the server (`exists` needs no lock: it is the plain hole; the count waits for a lock on `audit_log`; the rows query joins `app_users`
/// and waits for a lock on it), the network then goes black, and the page must end by itself with `ConnectionLost` at the bound, with that
/// ONE statement counted, its connection thrown away (the pool is empty) and its place back (a page after the heal is served). A page
/// whose statement has no bound never ends here (the ladder's horizon fails the test).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw13d_db_every_statement_of_a_page_is_held_to_the_client_bound_and_gives_the_place_back()
{
    let db = TestDb::create().await.expect("a test database");
    let (probe, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "s13d-locker")
        .await
        .expect("locker");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let mut config = audit_pool_config(endpoint.url(), 10).expect("class");
    config.reconnect_backoff = Duration::ZERO;
    let pool = PgPool::build(&config).expect("pool");
    let log = PgAuditLog::new(pool.clone());
    log.page(cluster, &all_rows(), 50, 0)
        .await
        .expect("a warm page");
    for (step, lock) in [
        (PageStep::Exists, None),
        (
            PageStep::Count,
            Some("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE"),
        ),
        (
            PageStep::Rows,
            Some("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE"),
        ),
    ] {
        let before = log.unanswered_page_statements();
        if let Some(lock) = lock {
            locker.batch_execute(lock).await.expect("lock");
        }
        let finished = Arc::new(AtomicBool::new(false));
        if lock.is_none() {
            // the first statement is the one under test: the hole is there before the page is asked for
            endpoint.blackhole();
        }
        let page = {
            let (log, finished) = (log.clone(), finished.clone());
            tokio::spawn(async move {
                let outcome = log.page(cluster, &all_rows(), 50, 0).await;
                finished.store(true, Ordering::SeqCst);
                outcome
            })
        };
        if lock.is_some() {
            // the statement under test is on the server, waiting for the lock; THEN the network goes black
            let net = Instant::now() + Duration::from_secs(20);
            while page_statements_on_the_server(&probe).await < 1 {
                assert!(
                    Instant::now() < net,
                    "{step:?}: the statement never reached the lock"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            endpoint.blackhole();
        } else {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut seen = None;
        for second in 1..=25u64 {
            jump(Duration::from_secs(1)).await;
            tokio::time::sleep(Duration::from_millis(40)).await;
            if finished.load(Ordering::SeqCst) {
                seen = Some(second);
                break;
            }
        }
        let seen = seen.unwrap_or_else(|| panic!("{step:?}: the page has no client bound"));
        let failed = page
            .await
            .expect("the page task")
            .expect_err("a page into a black hole fails");
        eprintln!(
            "S13D-LAB {step:?} statement cut: the page ended at virtual +{seen} s, {failed:?}"
        );
        assert_eq!(failed.step, step, "the step that was in flight");
        assert_eq!(failed.error, PortError::ConnectionLost);
        assert_eq!(
            log.unanswered_page_statements(),
            before + 1,
            "{step:?}: exactly one statement counted"
        );
        assert_eq!(
            pool.stats().size,
            0,
            "{step:?}: its connection was thrown away"
        );
        if lock.is_some() {
            locker.batch_execute("ROLLBACK").await.expect("unlock");
        }
        // the network is back; the place is free and the pool opens a new connection
        endpoint.restore();
        tokio::time::sleep(Duration::from_millis(100)).await;
        log.page(cluster, &all_rows(), 50, 0)
            .await
            .unwrap_or_else(|e| panic!("{step:?}: after the heal the page is served: {e:?}"));
    }
}

/// QC-F1: a page whose reader has gone does not start its NEXT statement. A lock on the audit table keeps the page's count in flight, the
/// reader goes away, the lock is released: the count ends, and the rows query is never sent (the statements the pool's connections
/// started are one fewer than for a page that is read to its end), while the place stays owned until that count has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw13d_db_a_page_whose_reader_has_gone_does_not_start_its_next_statement() {
    let db = TestDb::create().await.expect("a test database");
    let (probe, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "s13d-locker")
        .await
        .expect("locker");
    // (no verifying `SELECT 1` of an idle connection in the statement counts below: the verify window is an hour)
    let config = audit_pool_config(db.url(), 10)
        .expect("class")
        .with_verify_idle_after(Duration::from_secs(3600));
    let pool = PgPool::build(&config).expect("pool");
    let log = PgAuditLog::new(pool.clone());
    // the cost of a page that is read to its end, in statements started on this pool (the warm-up pays for the connection)
    log.page(cluster, &all_rows(), 50, 0).await.expect("warm");
    let activity = pool.activity();
    let at = activity.counts();
    log.page(cluster, &all_rows(), 50, 0).await.expect("a page");
    let whole_page = activity.counts().since(at).statements;
    assert!(whole_page >= 3, "exists, count and rows: {whole_page}");
    // the abandoned page
    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let at = activity.counts();
    let page = {
        let log = log.clone();
        tokio::spawn(async move { log.page(cluster, &all_rows(), 50, 0).await })
    };
    let net = Instant::now() + Duration::from_secs(20);
    while page_statements_on_the_server(&probe).await < 1 {
        assert!(Instant::now() < net, "the count never reached the lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    page.abort();
    let _ = page.await;
    // the place is still owned: a second page waits for it behind the abandoned count (it is cancelled again, it only proves the wait)
    let second = {
        let log = log.clone();
        tokio::spawn(async move { log.page(cluster, &all_rows(), 50, 0).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        page_statements_on_the_server(&probe).await,
        1,
        "one page statement on the server: the abandoned count"
    );
    second.abort();
    let _ = second.await;
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    let net = Instant::now() + Duration::from_secs(20);
    while page_statements_on_the_server(&probe).await > 0 {
        assert!(Instant::now() < net, "the abandoned count never ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // a page that is asked for now is served (the place came back when the count ended), and costs a whole page
    log.page(cluster, &all_rows(), 50, 0)
        .await
        .expect("the place came back");
    let abandoned_and_the_next = activity.counts().since(at).statements;
    assert_eq!(
        abandoned_and_the_next,
        (whole_page - 1) + whole_page,
        "the abandoned page ran its exists and its count and NOT its rows query; the page after it ran all {whole_page}"
    );
}

/// QC-F5 on the route's own answer is in `http_audit_busy` below; here, on the port: the pages that find the place taken wait for it and
/// are refused as BUSY (and only those: a reader that is served is served).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw13d_db_a_page_behind_a_full_gate_is_busy_not_a_database_outage() {
    let db = TestDb::create().await.expect("a test database");
    let (probe, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "s13d-locker")
        .await
        .expect("locker");
    let mut config = audit_pool_config(db.url(), 10).expect("class");
    // a short acquire bound: the refusal is the property under test, not the 5 s
    // bound-alone: the page is refused at the gate before any connection is asked for, the pool's connect bound is not in play
    config.acquire_timeout = Duration::from_millis(300);
    let pool = PgPool::build(&config).expect("pool");
    let log = PgAuditLog::new(pool);
    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let holder = {
        let log = log.clone();
        tokio::spawn(async move { log.page(cluster, &all_rows(), 50, 0).await })
    };
    let net = Instant::now() + Duration::from_secs(20);
    while page_statements_on_the_server(&probe).await < 1 {
        assert!(
            Instant::now() < net,
            "the first page never reached the lock"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let refused = log
        .page(cluster, &all_rows(), 50, 0)
        .await
        .expect_err("the only place is taken");
    assert_eq!(refused.step, PageStep::Busy);
    assert!(refused.error.is_unavailable());
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    holder
        .await
        .expect("task")
        .expect("the holder is served when the lock goes");
    log.page(cluster, &all_rows(), 50, 0)
        .await
        .expect("and the place is free");
}
