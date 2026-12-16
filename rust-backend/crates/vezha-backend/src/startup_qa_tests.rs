//! Independent QA of VEZHA-33 wave B, slice T-START (`startup.rs`): what the dev's `startup_tests`
//! leave open. Every test is database tier (`#[ignore]`d, run with `--ignored` against the
//! disposable Postgres of TESTING.md), has a database of its own, asserts on nothing process-wide
//! and never races a fixed sleep: an order is FORCED (a held advisory lock, a held row, a cut
//! connection) and the test waits for the condition it needs (`pg_stat_activity`), or accepts every
//! legitimate outcome and says why.
//!
//! * eight starts of both kinds (private connection, pool) parked on the lock at once on an empty
//!   database and on a half-migrated one: all succeed, ONE of them creates each table (an event
//!   trigger logs every `CREATE TABLE` that really ran) and the others find it done;
//! * a schema script that fails in the middle leaves nothing, frees the lock at once, and the next
//!   start applies it (a planted failure: an event trigger that raises on one table);
//! * a start whose connection dies while it waits for the lock ends with an error instead of hanging
//!   and leaves nothing;
//! * `statement_timeout` is enforced per STATEMENT of the script (not on the whole message): one slow
//!   statement is cut and leaves nothing, many short ones whose sum is over the bound pass;
//! * the legacy sync with a row it cannot remap loses nothing; `ensure_legacy_user_row` under 12
//!   callers and under a conflict the `ON CONFLICT (id)` does not cover;
//! * the CA bootstrap: the LOSER of the race (its `INSERT .. ON CONFLICT DO NOTHING` meets another
//!   transaction's uncommitted row) takes the winner's authority.

use super::db_fault_harness::FaultyPostgres;
use super::pg_test_harness::{TestDb, wait_for_a_queued_statement};
use super::*;
use crate::pg_pool::{PoolConfig, TxOptions};
use crate::startup::{
    STARTUP_LOCK_SQL, StartupLimits, apply_business_schema, apply_business_schema_at_start,
    prepare_business_database, sync_legacy_users,
};
use std::time::{Duration, Instant};

fn limits(lock: Duration, statement: Duration) -> StartupLimits {
    StartupLimits {
        connect: Duration::from_secs(60),
        phase: Duration::from_secs(300),
        tx: TxOptions {
            lock_timeout: lock,
            statement_timeout: statement,
            idle_in_transaction_timeout: Duration::from_secs(120),
        },
    }
}

fn roomy() -> StartupLimits {
    limits(Duration::from_secs(120), Duration::from_secs(120))
}

struct Qa {
    // dropped (closed) before the database is removed
    admin: tokio_postgres::Client,
    db: TestDb,
}

async fn qa_world() -> Qa {
    let db = TestDb::create_empty().await.expect("a test database");
    let admin = connect_postgres(db.url(), "startup-qa-admin")
        .await
        .expect("an admin connection");
    Qa { admin, db }
}

impl Qa {
    async fn scalar(&self, sql: &str) -> String {
        self.admin
            .query_one(sql, &[])
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
            .get::<_, String>(0)
    }

    async fn public_tables(&self) -> String {
        self.scalar(
            // VEZHA-29 S-RAW-1: the facility's own bookkeeping table is created before the first migration runs and is kept when one fails
            // (S-RAW-9b: base TABLES: the three views of migration 10 are listed by `information_schema.tables` too)
            "SELECT count(*)::text FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' \n             AND table_name <> '__diesel_schema_migrations'",
        )
        .await
    }

    /// The schema as the catalogue shows it (columns, indexes, constraints), hashed.
    async fn fingerprint(&self) -> String {
        self.scalar(
            "SELECT md5(\
               (SELECT coalesce(string_agg(table_name || ':' || column_name || ':' || data_type \
                    || ':' || is_nullable || ':' || coalesce(column_default, ''), ',' \
                    ORDER BY table_name, column_name), '') \
                FROM information_schema.columns WHERE table_schema = 'public') || '|' || \
               (SELECT coalesce(string_agg(indexdef, ',' ORDER BY indexname), '') \
                FROM pg_indexes WHERE schemaname = 'public') || '|' || \
               (SELECT coalesce(string_agg(conname || ':' || contype::text, ',' ORDER BY conname), '') \
                FROM pg_constraint WHERE connamespace = 'public'::regnamespace))",
        )
        .await
    }

    /// Sessions of this database that wait for the start-up lock right now. VEZHA-29 S-RAW-1b (QF-1): a start of the facility does not sit
    /// inside a lock statement any more, it POLLS `pg_try_advisory_lock` (nothing open between two polls), so the waiting start is the session
    /// whose last statement is the poll and which does not hold the lock itself; an old start-up still waits inside `pg_advisory_xact_lock`.
    async fn parked_on_the_lock(&self) -> i64 {
        self.admin
            .query_one(
                "SELECT count(*) FROM pg_stat_activity a \
                 WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() \
                   AND ((a.wait_event_type = 'Lock' AND a.query LIKE 'SELECT pg_advisory_xact_lock%') \
                     OR (a.query LIKE 'SELECT pg_try_advisory_lock(%' \
                         AND NOT EXISTS (SELECT 1 FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'advisory' AND l.granted)))",
                &[],
            )
            .await
            .expect("pg_stat_activity")
            .get(0)
    }

    /// Waits (polling, bounded) until `n` sessions are parked on the lock: the order is forced, not
    /// slept for.
    async fn wait_until_parked(&self, n: i64) {
        let started = Instant::now();
        loop {
            let parked = self.parked_on_the_lock().await;
            if parked >= n {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(120),
                "only {parked} of {n} starts reached the lock in 120 s"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Advisory locks held in this database right now (the lock of the start-up phases is one).
    async fn advisory_locks(&self) -> i64 {
        self.admin
            .query_one(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
                   AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
                &[],
            )
            .await
            .expect("pg_locks")
            .get(0)
    }

    async fn wait_until_no_advisory_lock(&self, what: &str) {
        let started = Instant::now();
        while self.advisory_locks().await > 0 {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "{what}: an advisory lock is still held 60 s after the start ended"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

/// Plain tier: no process of the stack applies the business schema script outside the locked start.
/// The four paths (`migrate`, `seed`, the gRPC modes, the auxiliary modes) are only reachable
/// through a process, so nothing else would notice one of them going back to the unlocked apply of
/// the previous release.
#[test]
fn every_start_up_path_applies_the_business_schema_through_the_locked_start() {
    let main = crate::source_corpus::MAIN;
    assert_eq!(
        main.matches("apply_migration(&business_conn, BUSINESS_SCHEMA_SQL")
            .count(),
        0,
        "a start-up path applies the business schema without the lock again"
    );
    assert_eq!(
        main.matches("startup::apply_business_schema_at_start(&business_conn)")
            .count(),
        4,
        "migrate, seed, the gRPC modes and the auxiliary modes each take the locked start"
    );
    assert!(main.contains("startup::prepare_business_database(&mut conn"));
    assert!(
        !main.contains("startup::load_mirror("),
        "the start loads nothing into memory since VEZHA-33 F1"
    );
}

/// Plain tier: the server-side limits of the production start are the documented ones. The dev's
/// source pin (`startup::tests::the_production_limits_are_the_documented_ones`) looks for the
/// literals in `startup.rs`, and three of them sit in the test's own body, so it stays green when
/// `production()` changes them (QA mutants M14, M17). These three are not `cfg(test)` values, so
/// the values themselves can be read.
#[test]
fn the_server_side_start_up_limits_of_production_are_the_documented_ones() {
    let tx = StartupLimits::production().tx;
    assert_eq!(tx.lock_timeout, Duration::from_secs(120));
    assert_eq!(tx.statement_timeout, Duration::from_secs(300));
    assert_eq!(tx.idle_in_transaction_timeout, Duration::from_secs(60));
}

type Start = tokio::task::JoinHandle<anyhow::Result<()>>;

/// `private` starts on a connection of their own (the auxiliary modes, `migrate`) and `pooled`
/// starts on a pool (the business API), all with roomy limits.
fn spawn_starts(url: &str, private: usize, pooled: usize) -> Vec<Start> {
    let mut starts: Vec<Start> = Vec::new();
    for _ in 0..private {
        let url = url.to_string();
        starts.push(tokio::spawn(async move {
            // (E-INC-6: the step hands back its start-up read; these starts only need it to have succeeded)
            apply_business_schema(&url, "business", &roomy())
                .await
                .map(|_| ())
        }));
    }
    for _ in 0..pooled {
        let url = url.to_string();
        starts.push(tokio::spawn(async move {
            let pool = PgPool::with_config(&url, "startup-qa", PoolConfig::new(2)).await?;
            let mut conn = pool
                .get()
                .await
                .map_err(|_| anyhow!("no connection from the pool"))?;
            prepare_business_database(&mut conn, "business", &roomy()).await
        }));
    }
    starts
}

async fn all_succeed(starts: Vec<Start>) {
    for (n, start) in starts.into_iter().enumerate() {
        start
            .await
            .expect("the task")
            .unwrap_or_else(|e| panic!("start {n} failed: {e:#}"));
    }
}

/// An event trigger that records every `CREATE TABLE` that REALLY ran (a `CREATE TABLE IF NOT
/// EXISTS` of an existing table runs nothing and is not recorded). The record is written inside the
/// transaction of the start that ran it, so a start that rolls back leaves no entry.
const DDL_LOG_SQL: &str = "\
    CREATE SCHEMA qa; \
    CREATE TABLE qa.ddl_log (id bigserial PRIMARY KEY, identity text NOT NULL); \
    CREATE FUNCTION qa.log_ddl() RETURNS event_trigger LANGUAGE plpgsql AS $f$ \
    BEGIN \
      INSERT INTO qa.ddl_log (identity) \
        SELECT object_identity FROM pg_event_trigger_ddl_commands() WHERE command_tag = 'CREATE TABLE'; \
    END $f$; \
    CREATE EVENT TRIGGER qa_log ON ddl_command_end WHEN TAG IN ('CREATE TABLE') \
      EXECUTE FUNCTION qa.log_ddl()";

// ---------------------------------------------------------------------------
// concurrent starts
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn eight_starts_parked_on_the_lock_run_one_after_the_other_and_exactly_one_applies() {
    let world = qa_world().await;
    world.admin.batch_execute(DDL_LOG_SQL).await.unwrap();
    let mut holder = connect_postgres(world.db.url(), "startup-qa-holder")
        .await
        .unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute(STARTUP_LOCK_SQL).await.unwrap();

    // four on a private connection, four on a pool: all eight are at the lock before one goes on
    let starts = spawn_starts(world.db.url(), 4, 4);
    world.wait_until_parked(8).await;
    assert_eq!(
        world.public_tables().await,
        "0",
        "a start ran past the lock"
    );
    held.commit().await.unwrap();
    all_succeed(starts).await;

    let row = world
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM qa.ddl_log), \
                    (SELECT count(DISTINCT identity) FROM qa.ddl_log), \
                    (SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE')",
            &[],
        )
        .await
        .unwrap();
    let (created, distinct, tables): (i64, i64, i64) = (row.get(0), row.get(1), row.get(2));
    assert!(tables > 20, "the schema did not go on: {tables} tables");
    assert_eq!(
        created, distinct,
        "a table was created by more than one start"
    );
    assert_eq!(
        created, tables,
        "every table was created by exactly one start"
    );
    assert_eq!(
        world.advisory_locks().await,
        0,
        "a lock outlived the starts"
    );
}

/// What a database that an earlier release (or a half-finished start) left looks like: tables,
/// columns and indexes of the script are missing, so the starts have real work to do. VEZHA-29 S-RAW-1: a start of a database whose baseline is
/// RECORDED applies nothing and repairs nothing (the facility does not re-run the script at every start), so the half-migrated database is one
/// the baseline was never recorded for: what an earlier release leaves (it never had the bookkeeping table).
const DAMAGE_SQL: &str = "\
    DROP TABLE otps, telegram_link_tokens, server_license_assignments, global_geo_blocks; \
    DROP INDEX idx_licenses_one_trial_per_customer; \
    DROP INDEX idx_geo_blocks_customer_level_code; \
    DROP INDEX idx_process_favorites_cluster_pattern; \
    ALTER TABLE servers DROP COLUMN alias, DROP COLUMN arch; \n    DELETE FROM __diesel_schema_migrations WHERE version = '00000000000001'";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn eight_starts_on_a_half_migrated_database_converge_to_the_schema_of_a_clean_start() {
    let reference = qa_world().await;
    apply_business_schema_at_start(reference.db.url())
        .await
        .unwrap();
    let wanted = reference.fingerprint().await;

    let world = qa_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    world.admin.batch_execute(DAMAGE_SQL).await.unwrap();
    assert_ne!(
        world.fingerprint().await,
        wanted,
        "the damage changed nothing"
    );
    world.admin.batch_execute(DDL_LOG_SQL).await.unwrap();

    let mut holder = connect_postgres(world.db.url(), "startup-qa-holder")
        .await
        .unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute(STARTUP_LOCK_SQL).await.unwrap();
    let starts = spawn_starts(world.db.url(), 4, 4);
    world.wait_until_parked(8).await;
    held.commit().await.unwrap();
    all_succeed(starts).await;

    assert_eq!(
        world.fingerprint().await,
        wanted,
        "the racing starts did not end at the schema of a clean start"
    );
    // each of the four dropped tables was created by exactly one of the eight starts
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM qa.ddl_log").await,
        "4"
    );
    assert_eq!(
        world
            .scalar("SELECT count(DISTINCT identity)::text FROM qa.ddl_log")
            .await,
        "4"
    );
}

// ---------------------------------------------------------------------------
// a failure in the middle, a bound that covers the whole script, a connection that dies
// ---------------------------------------------------------------------------

/// A failure planted in the MIDDLE of the script: an event trigger that raises when the table
/// `telegram_link_tokens` (created near the end) is created.
const PLANT_SQL: &str = "\
    CREATE SCHEMA qa; \
    CREATE FUNCTION qa.planted() RETURNS event_trigger LANGUAGE plpgsql AS $f$ \
    DECLARE r record; \
    BEGIN \
      FOR r IN SELECT * FROM pg_event_trigger_ddl_commands() LOOP \
        IF r.object_identity = 'public.telegram_link_tokens' THEN \
          RAISE EXCEPTION 'planted failure on %', r.object_identity; \
        END IF; \
      END LOOP; \
    END $f$; \
    CREATE EVENT TRIGGER qa_planted ON ddl_command_end WHEN TAG IN ('CREATE TABLE') \
      EXECUTE FUNCTION qa.planted()";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_script_that_fails_in_the_middle_leaves_nothing_frees_the_lock_and_the_next_start_applies_it()
 {
    let reference = qa_world().await;
    apply_business_schema_at_start(reference.db.url())
        .await
        .unwrap();
    let wanted = reference.fingerprint().await;

    // on a private connection (the auxiliary modes, `migrate`)
    let world = qa_world().await;
    world.admin.batch_execute(PLANT_SQL).await.unwrap();
    let error = apply_business_schema(world.db.url(), "business", &roomy())
        .await
        .expect_err("the planted failure must stop the start");
    let text = format!("{error:#}");
    assert!(text.contains("planted failure"), "{text}");
    assert!(
        text.contains("failed to ensure business database schema"),
        "{text}"
    );
    assert_eq!(
        world.public_tables().await,
        "0",
        "the script left tables behind"
    );
    world
        .wait_until_no_advisory_lock("private connection")
        .await;
    world
        .admin
        .batch_execute("DROP EVENT TRIGGER qa_planted")
        .await
        .unwrap();
    apply_business_schema_at_start(world.db.url())
        .await
        .expect("the next start applies the script");
    assert_eq!(world.fingerprint().await, wanted);

    // the business API's schema step (VEZHA-29 S-RAW-1: `migrate_database`, before its pool opens): the failure ends the start the same way, the
    // migrator's connection is dropped with the failure and the lock goes with it
    let world = qa_world().await;
    world.admin.batch_execute(PLANT_SQL).await.unwrap();
    let error = crate::startup::migrate_database(
        world.db.url(),
        "business",
        vezha_adapter_postgres::MigrationSet::Business,
        &roomy(),
    )
    .await
    .expect_err("the planted failure must stop the start");
    assert!(format!("{error:#}").contains("planted failure"));
    assert_eq!(world.public_tables().await, "0");
    world.wait_until_no_advisory_lock("pool").await;
    world
        .admin
        .batch_execute("DROP EVENT TRIGGER qa_planted")
        .await
        .unwrap();
    crate::startup::migrate_database(
        world.db.url(),
        "business",
        vezha_adapter_postgres::MigrationSet::Business,
        &roomy(),
    )
    .await
    .expect("the next start applies the script");
    assert_eq!(world.fingerprint().await, wanted);
}

/// An event trigger that makes the creation of `public.telegram_link_tokens` take 3 s (one slow
/// statement in the middle of the script) and every other `CREATE TABLE` 100 ms.
const SLOW_SQL: &str = "\
    CREATE SCHEMA qa; \
    CREATE FUNCTION qa.slow() RETURNS event_trigger LANGUAGE plpgsql AS $f$ \
    DECLARE r record; \
    BEGIN \
      FOR r IN SELECT * FROM pg_event_trigger_ddl_commands() LOOP \
        IF r.object_identity = 'public.telegram_link_tokens' THEN PERFORM pg_sleep(3); \
        ELSE PERFORM pg_sleep(0.1); END IF; \
      END LOOP; \
    END $f$; \
    CREATE EVENT TRIGGER qa_slow ON ddl_command_end WHEN TAG IN ('CREATE TABLE') \
      EXECUTE FUNCTION qa.slow()";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_statement_timeout_cuts_one_slow_statement_of_the_script_and_leaves_nothing() {
    // `SET LOCAL statement_timeout` is enforced by the server PER STATEMENT, also for the statements
    // of one multi-statement script message (what Postgres 18 does): the 300 s of production is a
    // bound on each statement, and the whole script is bounded only by the client-side phase bound
    // of 600 s.
    let world = qa_world().await;
    world.admin.batch_execute(SLOW_SQL).await.unwrap();
    let error = apply_business_schema(
        world.db.url(),
        "business",
        &limits(Duration::from_secs(60), Duration::from_millis(1500)),
    )
    .await
    .expect_err("the 3 s statement is over the 1.5 s bound");
    let text = format!("{error:#}");
    assert!(text.contains("statement timeout"), "{text}");
    assert_eq!(
        world.public_tables().await,
        "0",
        "the script left tables behind"
    );
    world.wait_until_no_advisory_lock("statement timeout").await;

    // the same slowness spread over many statements (about 30 at 100 ms: far above 1.5 s in
    // total, 15 times below it each) is NOT cut: the bound is not on the script as a whole
    world
        .admin
        .batch_execute(
            "CREATE OR REPLACE FUNCTION qa.slow() RETURNS event_trigger LANGUAGE plpgsql AS $f$ \
             BEGIN PERFORM pg_sleep(0.1); END $f$",
        )
        .await
        .unwrap();
    apply_business_schema(
        world.db.url(),
        "business",
        &limits(Duration::from_secs(60), Duration::from_millis(1500)),
    )
    .await
    .expect("many short statements pass a bound that their sum exceeds");
    assert_ne!(world.public_tables().await, "0");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_start_whose_connection_dies_while_it_waits_for_the_lock_ends_and_leaves_nothing() {
    let world = qa_world().await;
    let endpoint = FaultyPostgres::forwarding(world.db.url()).await;
    let mut holder = connect_postgres(world.db.url(), "startup-qa-holder")
        .await
        .unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute(STARTUP_LOCK_SQL).await.unwrap();

    let url = endpoint.url().to_string();
    let start =
        tokio::spawn(async move { apply_business_schema(&url, "business", &roomy()).await });
    world.wait_until_parked(1).await;
    endpoint.cut();
    // the start ends because its connection went, long before the 120 s lock bound
    let ended = tokio::time::timeout(Duration::from_secs(30), start)
        .await
        .expect("a start on a dead connection must end, not hang")
        .expect("the task");
    assert!(
        ended.is_err(),
        "a start on a dead connection reported success"
    );
    held.commit().await.unwrap();
    // the orphaned session on the server side goes (it has nothing more to run) and nothing was applied
    world.wait_until_no_advisory_lock("a dead start").await;
    assert_eq!(world.public_tables().await, "0");
    apply_business_schema_at_start(world.db.url())
        .await
        .expect("a later start is not blocked by the dead one");
    assert_ne!(world.public_tables().await, "0");
}

// ---------------------------------------------------------------------------
// the legacy sync and the legacy mirror
// ---------------------------------------------------------------------------

/// The legacy tables of the old deployments, with the unique e-mail the old users table has.
const LEGACY_SQL: &str = "\
    CREATE TABLE customers (id uuid PRIMARY KEY, name text, license_level text, \
        license_expires_at timestamptz, platform_paused boolean, created_at timestamptz); \
    CREATE TABLE users (id uuid PRIMARY KEY, email text UNIQUE, password_hash text, name text, \
        is_platform_admin boolean, created_at timestamptz, updated_at timestamptz, \
        customer_id uuid REFERENCES customers(id))";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_legacy_user_the_sync_cannot_remap_costs_no_membership_and_no_other_user_anything() {
    let world = qa_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    world.admin.batch_execute(LEGACY_SQL).await.unwrap();
    let (owner, cluster) = (Uuid::from_u128(0x01), Uuid::from_u128(0xc1));
    let (good_app, good_legacy) = (Uuid::from_u128(0xa1), Uuid::from_u128(0xa2));
    let (bad_app, bad_legacy) = (Uuid::from_u128(0xb1), Uuid::from_u128(0xb2));
    // the bad one: the legacy row of the e-mail has NO customer, so the remap's UPDATE .. JOIN
    // customers finds nothing to update (`expected app_users row while remapping`)
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) VALUES \
               ('{owner}', 'owner@vezha.test', 'x', 'Owner', false, now(), 'Total'), \
               ('{good_app}', 'good@vezha.test', 'x', 'Good', false, now(), 'Total'), \
               ('{bad_app}', 'bad@vezha.test', 'x', 'Bad', false, now(), 'Total'); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
               VALUES ('{cluster}', '{owner}', 'c', 60); \
             INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
               ('{cluster}', '{good_app}', 'Admin'), ('{cluster}', '{bad_app}', 'Viewer'); \
             INSERT INTO customers (id, name, license_level, platform_paused, created_at) \
               VALUES ('{good_legacy}', 'Good', 'Total', false, now()); \
             INSERT INTO users (id, email, password_hash, name, is_platform_admin, created_at, \
                                updated_at, customer_id) VALUES \
               ('{good_legacy}', 'GOOD@vezha.test', 'h', 'Good', false, now(), now(), '{good_legacy}'), \
               ('{bad_legacy}', 'bad@VEZHA.test', 'h', 'Bad', false, now(), now(), NULL)"
        ))
        .await
        .unwrap();
    let state = || async {
        world
            .scalar(
                "SELECT (SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM app_users) \
                   || '|' || (SELECT coalesce(string_agg(user_id::text || role, ',' ORDER BY user_id), '') \
                              FROM cluster_members)",
            )
            .await
    };
    let before = state().await;
    let pool = PgPool::with_config(world.db.url(), "startup-qa", PoolConfig::new(2))
        .await
        .unwrap();
    let mut conn = pool.get().await.unwrap();
    let result = sync_legacy_users(&mut conn, "business", &roomy()).await;
    let after = state().await;
    // Either answer is legitimate (today the start fails with the error above and the next one
    // fails the same way; a later change may skip the row). What is not: losing a membership.
    // A failed sync is ONE transaction: the other pair was not remapped either.
    if result.is_err() {
        assert_eq!(after, before, "a failed sync changed something");
    }
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM cluster_members")
            .await,
        "2",
        "a membership was lost (sync result: {result:?})"
    );
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::text FROM cluster_members WHERE user_id = '{bad_app}'"
            ))
            .await,
        "1",
        "the membership of the row the sync could not remap is gone"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_colliding_user_who_owns_a_cluster_is_not_remapped_and_loses_nothing() {
    // `app_users.id` is referenced by `clusters.owner_id`, `licenses.customer_id`, ... with no
    // ON UPDATE CASCADE: the remap moves the memberships and the tokens by hand and nothing else,
    // so the UPDATE of the id meets the foreign key of a user who owns anything. Today that ends the
    // start (and every later one) with the foreign key's error; what must hold either way is that
    // the sync costs nobody a membership or a token (the autocommit loop deleted them first).
    let world = qa_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    world.admin.batch_execute(LEGACY_SQL).await.unwrap();
    let (owner, member) = (Uuid::from_u128(0x51), Uuid::from_u128(0x52));
    let (cluster, other_cluster) = (Uuid::from_u128(0xc5), Uuid::from_u128(0xc6));
    let owner_legacy = Uuid::from_u128(0x53);
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) VALUES \
               ('{owner}', 'own@vezha.test', 'x', 'Own', false, now(), 'Total'), \
               ('{member}', 'member@vezha.test', 'x', 'Member', false, now(), 'Total'); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES \
               ('{cluster}', '{owner}', 'owned', 60), ('{other_cluster}', '{member}', 'other', 60); \
             INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
               ('{other_cluster}', '{owner}', 'Admin'); \
             INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES \
               ('tok-own', '{owner}', now() + interval '1 hour'); \
             INSERT INTO customers (id, name, license_level, platform_paused, created_at) \
               VALUES ('{owner_legacy}', 'Own', 'Total', false, now()); \
             INSERT INTO users (id, email, password_hash, name, is_platform_admin, created_at, \
                                updated_at, customer_id) \
               VALUES ('{owner_legacy}', 'OWN@vezha.test', 'h', 'Own', false, now(), now(), '{owner_legacy}')"
        ))
        .await
        .unwrap();
    let state = || async {
        world
            .scalar(
                "SELECT (SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM app_users) \
                   || '|' || (SELECT coalesce(string_agg(user_id::text || role, ',' ORDER BY user_id), '') \
                              FROM cluster_members) \
                   || '|' || (SELECT coalesce(string_agg(token, ','), '') FROM refresh_tokens) \
                   || '|' || (SELECT count(*) FROM clusters)",
            )
            .await
    };
    let before = state().await;
    let pool = PgPool::with_config(world.db.url(), "startup-qa", PoolConfig::new(2))
        .await
        .unwrap();
    let mut conn = pool.get().await.unwrap();
    let result = sync_legacy_users(&mut conn, "business", &roomy()).await;
    if let Err(error) = &result {
        assert_eq!(state().await, before, "a failed sync changed something");
        // the operator's handle (TL review F6): the error names the row, ids only
        let text = format!("{error:#}");
        assert!(
            text.contains(&format!(
                "failed to remap app user {owner} to legacy user {owner_legacy}"
            )),
            "the failure does not name the two user ids: {text}"
        );
    }
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM cluster_members")
            .await,
        "1",
        "the membership was lost (sync result: {result:?})"
    );
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM clusters").await,
        "2",
        "a cluster went with the remap"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twelve_callers_of_the_legacy_mirror_for_one_user_all_succeed_with_one_row_each() {
    let world = qa_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    world.admin.batch_execute(LEGACY_SQL).await.unwrap();
    let user = Uuid::from_u128(0x31);
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) \
             VALUES ('{user}', 'mirror@vezha.test', 'x', 'Mirror', false, now(), 'Total')"
        ))
        .await
        .unwrap();
    let url = world.db.url().to_string();
    let calls: Vec<_> = (0..12)
        .map(|_| {
            let url = url.clone();
            tokio::spawn(async move {
                let client = connect_postgres(&url, "startup-qa-mirror").await.unwrap();
                crate::ensure_legacy_user_row(
                    &client,
                    crate::startup_tests::accounts_over(&url).as_ref(),
                    user,
                )
                .await
                .map_err(|e| format!("{e:?}"))
            })
        })
        .collect();
    for (n, call) in calls.into_iter().enumerate() {
        call.await
            .expect("the task")
            .unwrap_or_else(|e| panic!("call {n} failed: {e}"));
    }
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT (SELECT count(*) FROM customers WHERE id = '{user}')::text || '/' || \
                        (SELECT count(*) FROM users WHERE id = '{user}')::text"
            ))
            .await,
        "1/1"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_mirror_follows_the_admin_flag_the_e_mail_and_the_licence_of_the_account() {
    // the conflict branch of both halves of the single statement: every field the account can change
    // (the dev's test changes the name and the licence level only)
    let world = qa_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    world.admin.batch_execute(LEGACY_SQL).await.unwrap();
    let user = Uuid::from_u128(0x61);
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) \
             VALUES ('{user}', 'first@vezha.test', 'x', 'First', false, now(), 'Total')"
        ))
        .await
        .unwrap();
    let client = connect_postgres(world.db.url(), "startup-qa-mirror")
        .await
        .unwrap();
    crate::ensure_legacy_user_row(
        &client,
        crate::startup_tests::accounts_over(world.db.url()).as_ref(),
        user,
    )
    .await
    .map_err(|e| format!("{e:?}"))
    .expect("the first mirror");
    let mirrored = || async {
        world
            .scalar(&format!(
                "SELECT (SELECT email || ':' || name || ':' || is_platform_admin::text FROM users WHERE id = '{user}') \
                   || '|' || (SELECT license_level || ':' || platform_paused::text || ':' || \
                              coalesce(to_char(license_expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'), '-') FROM customers WHERE id = '{user}')"
            ))
            .await
    };
    assert_eq!(
        mirrored().await,
        "first@vezha.test:First:false|Total:false:-"
    );
    world
        .admin
        .batch_execute(&format!(
            "UPDATE app_users SET email = 'second@vezha.test', name = 'Second', is_admin = true, \
                    license_level = 'Level360', platform_paused = true, \
                    license_expires_at = '2031-05-17 00:00:00+00' WHERE id = '{user}'"
        ))
        .await
        .unwrap();
    crate::ensure_legacy_user_row(
        &client,
        crate::startup_tests::accounts_over(world.db.url()).as_ref(),
        user,
    )
    .await
    .map_err(|e| format!("{e:?}"))
    .expect("the second mirror");
    assert_eq!(
        mirrored().await,
        "second@vezha.test:Second:true|Level360:true:2031-05-17"
    );
    // and back: the flag follows in both directions
    world
        .admin
        .batch_execute(&format!(
            "UPDATE app_users SET is_admin = false WHERE id = '{user}'"
        ))
        .await
        .unwrap();
    crate::ensure_legacy_user_row(
        &client,
        crate::startup_tests::accounts_over(world.db.url()).as_ref(),
        user,
    )
    .await
    .map_err(|e| format!("{e:?}"))
    .expect("the third mirror");
    assert_eq!(
        mirrored().await,
        "second@vezha.test:Second:false|Level360:true:2031-05-17"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_conflict_the_on_conflict_of_the_user_does_not_cover_leaves_no_customer_row() {
    let world = qa_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    world.admin.batch_execute(LEGACY_SQL).await.unwrap();
    let (user, other) = (Uuid::from_u128(0x41), Uuid::from_u128(0x42));
    // the legacy table already holds the e-mail of `user` under ANOTHER id: the unique e-mail, not
    // the id, is what the user's insert meets (23505 on `users_email_key`)
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) \
               VALUES ('{user}', 'dup@vezha.test', 'x', 'Dup', false, now(), 'Total'); \
             INSERT INTO customers (id, name, license_level, platform_paused, created_at) \
               VALUES ('{other}', 'Other', 'Total', false, now()); \
             INSERT INTO users (id, email, password_hash, name, is_platform_admin, created_at, \
                                updated_at, customer_id) \
               VALUES ('{other}', 'dup@vezha.test', 'h', 'Other', false, now(), now(), '{other}')"
        ))
        .await
        .unwrap();
    let client = connect_postgres(world.db.url(), "startup-qa-mirror")
        .await
        .unwrap();
    let result = crate::ensure_legacy_user_row(
        &client,
        crate::startup_tests::accounts_over(world.db.url()).as_ref(),
        user,
    )
    .await;
    assert!(result.is_err(), "the e-mail conflict must be an error");
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::text FROM customers WHERE id = '{user}'"
            ))
            .await,
        "0",
        "the customer half stayed behind the failed user half"
    );
}

// ---------------------------------------------------------------------------
// the CA bootstrap: the loser of the race
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_loser_of_the_ca_race_takes_the_authority_of_the_winner() {
    // a real authority, made on another database
    let source = qa_world().await;
    apply_business_schema_at_start(source.db.url())
        .await
        .unwrap();
    // (VEZHA-29 S-RAW-7: the CA is the agent runtime's)
    let source_runtime = crate::bootstrap::config::open_agent_runtime(source.db.url(), 2)
        .expect("the agent runtime");
    crate::ca::ensure_ca_credentials(&*source_runtime)
        .await
        .expect("a CA");
    let row = source
        .admin
        .query_one(
            "SELECT cert_pem, key_pem FROM ca_credentials WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    let (cert, key): (String, String) = (row.get(0), row.get(1));

    let world = qa_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    // the winner: its row is written but not committed; the loser's SELECT sees nothing, it makes an
    // authority of its own and its INSERT .. ON CONFLICT DO NOTHING waits for the winner's commit
    let mut winner = connect_postgres(world.db.url(), "startup-qa-winner")
        .await
        .unwrap();
    let tx = winner.transaction().await.unwrap();
    tx.execute(
        "INSERT INTO ca_credentials (id, cert_pem, key_pem) VALUES (1, $1, $2)",
        &[&cert, &key],
    )
    .await
    .unwrap();
    let loser_runtime =
        crate::bootstrap::config::open_agent_runtime(world.db.url(), 2).expect("the agent runtime");
    let loser = tokio::spawn(async move {
        crate::ca::ensure_ca_credentials(&*loser_runtime)
            .await
            .map(|material| material.cert_pem)
    });
    // (the adapter's statement names the table quoted, as diesel writes it)
    let waited = wait_for_a_queued_statement(&world.admin, "INSERT INTO \"ca_credentials\"").await;
    // commit first: a failed wait must not leave the loser hanging on the lock
    tx.commit().await.unwrap();
    waited.expect("the loser reached its INSERT and waits for the winner");
    let got = loser
        .await
        .expect("the task")
        .expect("the loser must not fail: it reads the winner's row");
    assert_eq!(got, cert, "the loser kept an authority of its own");
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM ca_credentials")
            .await,
        "1"
    );
    assert_eq!(
        world.scalar("SELECT cert_pem FROM ca_credentials").await,
        cert
    );
}

/// VEZHA-208 E-INC-2 (F-2): the start-up logs ONE warning per start, naming the owner-run script, when the one-open
/// index is absent after the schema script (the warning raised inside the SQL is a database notice nobody reads), and
/// none when the index is there. With more than 2 000 OPEN incidents the schema script refuses to build the index
/// itself, so the service starts without it and says so.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_start_up_says_once_that_the_one_open_index_is_absent_and_names_the_script_that_builds_it()
 {
    let world = qa_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    // with the index in place the check says nothing
    let (log, guard) = crate::auth_db_outage_tests::capture_warnings();
    assert!(!report_missing_trial_index(&world.admin).await);
    assert!(
        !log.text().contains("idx_incidents_one_open_per_alert"),
        "{}",
        log.text()
    );
    drop(guard);
    // 10 001 open incidents and no index: a start refuses to build it and warns, once, with the script's name
    world
        .admin
        .batch_execute(
            "DROP INDEX idx_incidents_one_open_per_alert; \
             INSERT INTO app_users (id, email, password, name) \
                 VALUES ('00000000-0000-0000-0000-0000000000a1', 'a@einc.test', 'x', 'a'); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                 VALUES ('00000000-0000-0000-0000-0000000000c1', '00000000-0000-0000-0000-0000000000a1', 'c', 120); \
             INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
                                    metadata_json) \
             SELECT gen_random_uuid(), '00000000-0000-0000-0000-0000000000c1', gen_random_uuid(), 't', 'MetricAlert', \
                    'Warning', false, NOW(), '{\"rule_id\":\"11111111-1111-4111-8111-111111111111\"}' \
             FROM generate_series(1, 10001)",
        )
        .await
        .unwrap();
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    let text = log.text();
    assert_eq!(
        text.matches("idx_incidents_one_open_per_alert is ABSENT")
            .count(),
        1,
        "one line per start: {text}"
    );
    assert!(
        text.contains(crate::bootstrap::utility::ONE_OPEN_RUNBOOK_PATH),
        "{text}"
    );
    assert!(text.contains("(10001 open incidents"), "{text}");
    assert_eq!(
        world
            .scalar(
                "SELECT count(*)::text FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'"
            )
            .await,
        "0",
        "the refusal built nothing"
    );
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM incidents WHERE ended_at IS NULL")
            .await,
        "10001"
    );
}
