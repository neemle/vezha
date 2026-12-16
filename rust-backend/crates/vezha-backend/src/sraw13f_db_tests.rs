//! VEZHA-29 S-RAW-13f, database tier: the two plants of the S-RAW-13e QA that no test of the slice could see (QE-F7), on a real server, with
//! no assertion on a duration: **M9** (the page's deadline taken AFTER the wait for the connection, so that a page that waited owns the place
//! for up to the acquire bound plus a whole statement bound) and **M7** (the task of a cut write gives up at a constant of 3 s instead of
//! the pool's statement bound: the churn of S-RAW-13d back inside the task, which `sraw13e_db_tests` cannot see because its bounds are
//! shorter than the constant). Every wait here is for an EVENT (a caller that is waiting in the pool, a statement that waits for the lock
//! on the server) with a bound counted in polls; the two sleeps only let a bound pass, and nothing asserts how long anything took.
//! (The plants M5 and M19 are killed in the adapter, plain tier, by `audit_log::tests::the_task_of_a_write_ends_the_call_as_what_it_answered..`.)

use std::time::Duration;

use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::RepoError as PortError;
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditWindow, PageStep};

use crate::bootstrap::config::audit_pool_config_with;
use crate::pg_test_harness::TestDb;

/// Polls of 20 ms at most for an event: a bound counted in polls, which only says "never".
const POLLS: u32 = 1_500;

async fn seeded(db: &TestDb) -> (tokio_postgres::Client, Uuid, Uuid) {
    let probe = crate::connect_postgres(db.url(), "s13f-probe")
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

/// QE-F7, plant **M9**: the deadline of a page is taken BEFORE its wait for the connection ("the wait for the connection is inside it", the
/// doc of `run_page`). The only connection of the pool is held; a page asks for it and waits (an event: the pool counts a waiter); the
/// client bound of the pool (1.1 s here: the server's `statement_timeout` of 1 s plus the grace) is then let pass, and the connection
/// is handed back. The page owned a deadline that is over: it ends as a connection lost at its FIRST step without sending a statement, and
/// the pool serves the next page. With the deadline taken after the wait (the plant) the page has a whole bound of its own, runs its three
/// statements against a healthy server and is answered. The assertion is the outcome, never a duration: whatever the host's load, a
/// deadline taken before the wait has passed when the wait ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw13f_db_a_page_that_waited_for_its_connection_has_spent_its_deadline_waiting() {
    let db = TestDb::create().await.expect("a test database");
    let (_probe, owner, cluster) = seeded(&db).await;
    let mut config = audit_pool_config_with(db.url(), 1, Duration::from_secs(1)).expect("class");
    assert_eq!(config.max_size, 1);
    // (the wait for the connection is far above the bound the page is held to, so the page is never refused by the pool)
    // bound-alone: the connection is open (warm) and handed back by the test itself, so the pool's connect bound is not in play
    config.acquire_timeout = Duration::from_secs(30);
    let pool = PgPool::build(&config).expect("pool");
    let bound = pool.statement_bound();
    assert_eq!(bound, Duration::from_millis(1_100));
    let log = PgAuditLog::new(pool.clone());
    // the pool's one connection is open (a warm write), so what the page waits for after the release is a free connection, not a dial
    log.append(&entry(cluster, owner, "S13fWarm"))
        .await
        .expect("a warm write");
    assert_eq!(pool.stats().size, 1);

    let held = pool.get().await.expect("the only connection of the pool");
    let page = {
        let log = log.clone();
        tokio::spawn(async move {
            log.page(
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
    };
    // the page waits for the connection: an event the pool counts
    let mut polls = 0;
    while pool.stats().waiters == 0 {
        polls += 1;
        assert!(polls < POLLS, "the page never reached the pool");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // let the page's deadline pass (a whole client bound and a margin), then give the connection back
    tokio::time::sleep(bound + Duration::from_millis(150)).await;
    drop(held);
    let outcome = page.await.expect("the page task");
    let error = outcome.expect_err(
        "the page's deadline was spent waiting for the connection: it must end, not run its statements on a bound of their own",
    );
    assert_eq!(
        error.step,
        PageStep::Exists,
        "the page ends at its first statement, which the passed deadline does not send"
    );
    assert_eq!(error.error, PortError::ConnectionLost);
    assert_eq!(
        log.unanswered_page_statements(),
        1,
        "counted once, as every statement a page gave up on"
    );
    // and the pool serves the next page, on the connection it opens in place of the one that was thrown away
    let next = log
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
        .expect("the next page is served");
    assert_eq!(next.total, 1, "the warm write's row");
}

/// QE-F7, plant **M7**: the task of a cut write gives up at a constant of 3 s (the write bound of the composition root) and not at the pool's
/// STATEMENT bound, so a lock on `audit_log` that lasts longer than the constant throws the connection away at 3 s and the pool dials a
/// replacement (the churn of S-RAW-13d inside the task). A write bound of 300 ms, a pool whose statement bound is 20.1 s, a `SHARE` lock held
/// for 3.4 s (a sleep that lets the plant's constant pass: nothing asserts how long anything took): the cut write's connection is STILL the
/// pool's when the lock ends, no replacement was dialled, the statement stored its row, and the pool serves the next write on the same
/// connection. (`sraw13e_db_tests` cuts at 300 ms and looks for a few polls: shorter than the constant, so the plant is invisible to it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw13f_db_the_task_of_a_cut_write_keeps_its_connection_past_the_write_bound_until_the_statement_bound()
 {
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "s13f-locker")
        .await
        .expect("locker");
    let config = audit_pool_config_with(db.url(), 1, Duration::from_secs(20)).expect("class");
    assert_eq!(config.max_size, 1);
    let pool = PgPool::build(&config).expect("pool");
    assert_eq!(pool.statement_bound(), Duration::from_millis(20_100));
    let log = PgAuditLog::new(pool.clone()).with_write_bound(Duration::from_millis(300));
    PgAuditLog::new(pool.clone())
        .append(&entry(cluster, owner, "S13fWarm"))
        .await
        .expect("a warm write");
    assert_eq!(pool.stats().size, 1);
    let attempts_before = pool.connect_attempts();

    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
        .await
        .expect("lock");
    let cut = log.append(&entry(cluster, owner, "S13fCut")).await;
    assert_eq!(
        cut,
        Err(PortError::ConnectionLost),
        "the caller is released at the write bound"
    );
    assert_eq!(log.cut_writes(), 1);
    // the statement is on the server, waiting for the lock
    let mut polls = 0;
    while waiting_inserts(&probe).await < 1 {
        polls += 1;
        assert!(polls < POLLS, "the statement never reached the lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // let the constant of the plant pass: 34 sleeps of 100 ms (each lasts at least that long), the statement still waits for the lock
    for _ in 0..34 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        waiting_inserts(&probe).await,
        1,
        "the statement of the cut write is still on the server, waiting"
    );
    assert_eq!(
        pool.stats().size,
        1,
        "the cut write's connection is still the pool's: its task has not given it up"
    );
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    let mut polls = 0;
    while waiting_inserts(&probe).await > 0 || pool.stats().idle < 1 {
        polls += 1;
        assert!(polls < POLLS, "the cut write never ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        stored(&probe, "S13fCut").await,
        1,
        "the row of the cut write is stored once, when the lock ends"
    );
    log.append(&entry(cluster, owner, "S13fAfter"))
        .await
        .expect("the pool serves the next write");
    assert_eq!(
        pool.connect_attempts(),
        attempts_before,
        "no replacement connection was dialled at any point: the task kept the connection to the end of the statement"
    );
}

async fn waiting_inserts(probe: &tokio_postgres::Client) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND state = 'active' \
             AND wait_event_type = 'Lock' AND pid <> pg_backend_pid() AND query ILIKE 'INSERT INTO%audit_log%'",
            &[],
        )
        .await
        .expect("count")
        .get(0)
}

async fn stored(probe: &tokio_postgres::Client, action: &str) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM audit_log WHERE action = $1",
            &[&action],
        )
        .await
        .expect("stored")
        .get(0)
}
