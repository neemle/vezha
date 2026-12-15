//! VEZHA-29 S-RAW-13e, database tier: the audit WRITE cut at its bound against a LOCK on `audit_log` (QD-F1 of the S-RAW-13d QA).
//!
//! The write bound releases the CALLER and not the statement: the insert runs in a task that owns its connection until the server answers
//! or the pool's statement bound ends it. These tests pin it on a real server with the lock of a `CREATE INDEX` / `VACUUM FULL` (a `SHARE`
//! lock on the table), counting what the pool and the server hold, never reading a clock for an assertion: every wait is for an EVENT
//! (a statement that is waiting for the lock on the server, a connection that was thrown away) with a bound counted in polls.

use std::time::Duration;

use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::RepoError as PortError;
use vezha_application::audit_log::{AuditEntry, AuditLog};

use crate::bootstrap::config::{audit_pool_config, audit_pool_config_with};
use crate::db_fault_harness::FaultyPostgres;
use crate::pg_test_harness::TestDb;

/// Polls of 20 ms at most for an event of the server: a bound counted in polls, which only says "never".
const POLLS: u32 = 1_500;

async fn seeded(db: &TestDb) -> (tokio_postgres::Client, Uuid, Uuid) {
    let probe = crate::connect_postgres(db.url(), "s13e-probe")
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

/// Inserts of the audit table that the server is running and that wait for a lock.
async fn inserts_waiting_for_the_lock(probe: &tokio_postgres::Client) -> i64 {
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

/// Sessions of the pool under test: every client backend of this database but the probe's and the locker's.
async fn pool_sessions(probe: &tokio_postgres::Client) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' \
             AND application_name NOT IN ('s13e-probe', 's13e-locker')",
            &[],
        )
        .await
        .expect("sessions")
        .get(0)
}

async fn stored(probe: &tokio_postgres::Client, prefix: &str) -> (i64, i64) {
    let row = probe
        .query_one(
            "SELECT count(*)::BIGINT, count(DISTINCT action)::BIGINT FROM audit_log WHERE action LIKE $1",
            &[&format!("{prefix}%")],
        )
        .await
        .expect("stored");
    (row.get(0), row.get(1))
}

/// A lock on `audit_log` that outlasts the write bound (what a non-concurrent `CREATE INDEX`, a `VACUUM FULL` or an `ACCESS EXCLUSIVE`
/// queued behind a long reader does to the inserts): the callers are released at the bound, **the pool's connections are not thrown away**
/// (no replacement is dialled, the pool keeps its size, the server its sessions), the rows of the writes that were sent are stored when the
/// lock ends (each ONCE: an over-count of the callers' accounting, never a duplicate), the writes that found no connection are refused and
/// never stored, and the pool serves the next write. The tree of S-RAW-13d threw the connection away at every cut (the pool dialled a
/// replacement whose first statement waited for the same lock, and so on: 27 to 43 sessions against 11 in the QA's lab).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw13e_db_a_write_cut_at_its_bound_keeps_its_connection_and_its_row_is_stored_when_the_lock_ends()
 {
    const POOL: usize = 3;
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "s13e-locker")
        .await
        .expect("locker");
    let mut config = audit_pool_config(db.url(), POOL).expect("class");
    assert_eq!(config.max_size, POOL);
    // short bounds so that the events come at once; the numbers are not asserted, the bound's job is: a write bound well under the
    // pool's statement bound (15.1 s: the server's own cancellation of a lock wait) and an acquire bound under it too
    // bound-alone: the writes that find the pool taken are refused at the acquire bound, the pool's connect bound is not in play
    config.acquire_timeout = Duration::from_millis(400);
    let pool = PgPool::build(&config).expect("pool");
    let log = PgAuditLog::new(pool.clone()).with_write_bound(Duration::from_millis(300));
    // every connection of the pool open and its insert prepared (the warm writes), so that the writes below wait in the EXECUTE
    // (through a port with the pool's own bound: a first connect under load must not be cut by the short bound of the test)
    let warming = PgAuditLog::new(pool.clone());
    for round in 0..20 {
        let warm: Vec<_> = (0..POOL * 4)
            .map(|i| {
                let log = warming.clone();
                tokio::spawn(async move {
                    log.append(&entry(cluster, owner, &format!("S13eWarm{round}-{i}")))
                        .await
                })
            })
            .collect();
        for w in warm {
            w.await.expect("task").expect("a warm write");
        }
        if pool.stats().size == POOL {
            break;
        }
    }
    let size_before = pool.stats().size;
    assert_eq!(size_before, POOL, "the pool is warm: every connection open");
    let attempts_before = pool.connect_attempts();
    // (the sessions the warm pool makes on the server, with whatever else the harness holds: the cut must not add one)
    let sessions_before = pool_sessions(&probe).await;
    assert!(
        sessions_before >= POOL as i64,
        "the pool's own sessions: {sessions_before}"
    );

    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
        .await
        .expect("lock");
    // one write for each connection: each takes a connection and waits for the lock on the server
    let cut: Vec<_> = (0..POOL)
        .map(|i| {
            let log = log.clone();
            tokio::spawn(async move {
                log.append(&entry(cluster, owner, &format!("S13eCut{i}")))
                    .await
            })
        })
        .collect();
    let mut polls = 0;
    while inserts_waiting_for_the_lock(&probe).await < POOL as i64 {
        polls += 1;
        assert!(polls < POLLS, "the writes never reached the lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // writes behind them: the pool is taken, they wait for a connection and are refused at the acquire bound
    let refused: Vec<_> = (0..POOL)
        .map(|i| {
            let log = log.clone();
            tokio::spawn(async move {
                log.append(&entry(cluster, owner, &format!("S13eRefused{i}")))
                    .await
            })
        })
        .collect();
    for call in cut {
        // the caller is released at the write bound: the answer of a cut write
        assert_eq!(
            call.await.expect("task"),
            Err(PortError::ConnectionLost),
            "a write whose statement waits for the lock is released at the write bound"
        );
    }
    for call in refused {
        let outcome = call.await.expect("task");
        assert!(
            outcome.as_ref().is_err_and(PortError::is_unavailable),
            "a write that finds no connection is refused as unavailable, not sent: {outcome:?}"
        );
    }
    assert_eq!(log.cut_writes(), POOL as u64, "each cut is counted once");
    // THE PROPERTY: the cut threw nothing away
    assert_eq!(
        pool.connect_attempts(),
        attempts_before,
        "no replacement connection was dialled: the cut connections are still the pool's"
    );
    assert_eq!(pool.stats().size, size_before, "the pool kept its size");
    assert_eq!(
        pool_sessions(&probe).await,
        sessions_before,
        "the server holds no session more than the warm pool had: the cuts opened none"
    );
    assert_eq!(
        inserts_waiting_for_the_lock(&probe).await,
        POOL as i64,
        "the statements of the cut writes are still on the server, waiting"
    );

    // the lock ends: the statements that were cut for their callers are stored, once each
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    let mut polls = 0;
    while inserts_waiting_for_the_lock(&probe).await > 0 || pool.stats().idle < POOL {
        polls += 1;
        assert!(polls < POLLS, "the cut writes never ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        stored(&probe, "S13eCut").await,
        (POOL as i64, POOL as i64),
        "every write that was sent is stored when the lock ends, once: an over-count of the callers, never a duplicate"
    );
    assert_eq!(
        stored(&probe, "S13eRefused").await,
        (0, 0),
        "a write that was refused a connection was never sent, so it is not stored"
    );
    assert_eq!(
        pool.connect_attempts(),
        attempts_before,
        "still no replacement connection"
    );
    assert_eq!(pool.stats().size, size_before);
    log.append(&entry(cluster, owner, "S13eAfter"))
        .await
        .expect("the pool serves the next write on a connection it kept");
    assert_eq!(stored(&probe, "S13eAfter").await, (1, 1));
}

/// The task of a cut write ends at the pool's STATEMENT bound when the server never answers (a black hole: the server's own cancellation
/// cannot reach the client): it throws its connection away then, so a stuck connection is held for one statement bound and not for ever, and
/// the pool serves the writes once the network is back. A task with no bound of its own would hold the connection to the kernel's guard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw13e_db_the_task_of_a_cut_write_ends_at_the_statement_bound_in_a_black_hole() {
    let db = TestDb::create().await.expect("a test database");
    let (_probe, owner, cluster) = seeded(&db).await;
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    // a short statement bound (2 s: the server's own `statement_timeout`, and the client's 2.1 s) so that the bound comes in a test's time
    let mut config =
        audit_pool_config_with(endpoint.url(), 2, Duration::from_secs(2)).expect("class");
    config.reconnect_backoff = Duration::ZERO;
    // (no verifying `SELECT 1` of the idle connection: the write must be SENT into the hole, not refused by a verify that cannot be answered)
    let config = config.with_verify_idle_after(Duration::from_secs(3600));
    let pool = PgPool::build(&config).expect("pool");
    assert_eq!(pool.statement_bound(), Duration::from_millis(2_100));
    let log = PgAuditLog::new(pool.clone()).with_write_bound(Duration::from_millis(300));
    PgAuditLog::new(pool.clone())
        .append(&entry(cluster, owner, "S13eWarm"))
        .await
        .expect("a warm write");
    assert_eq!(pool.stats().size, 1);
    endpoint.blackhole();
    let cut = log.append(&entry(cluster, owner, "S13eHole")).await;
    assert_eq!(
        cut,
        Err(PortError::ConnectionLost),
        "the caller is released at the write bound"
    );
    assert_eq!(log.cut_writes(), 1);
    // the connection is thrown away when the task's own bound ends it (an event, awaited by polls)
    let mut polls = 0;
    while pool.stats().size > 0 {
        polls += 1;
        assert!(
            polls < POLLS,
            "the task of the cut write never gave its connection up: it has no bound of its own"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    endpoint.restore();
    tokio::time::sleep(Duration::from_millis(100)).await;
    log.append(&entry(cluster, owner, "S13eHealed"))
        .await
        .expect("after the heal the pool opens a connection and serves the write");
}
