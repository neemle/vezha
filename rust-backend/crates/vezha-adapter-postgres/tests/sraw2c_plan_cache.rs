//! VEZHA-29 S-RAW-2c, database tier: `plan_cache_mode = force_custom_plan` on the pools' connections (F-1 of the S-RAW-9 QA).
//!
//! diesel-async keeps every prepared statement of a connection, and PostgreSQL may plan a prepared statement GENERICALLY from its sixth
//! execution (`plan_cache_mode = auto`). A generic plan cannot see how long the array of a `server_id = ANY($1)` is and filters the table
//! row by row (75 ms with a custom plan and 10,000 ms with the generic one on 60,000 servers, measured by the S-RAW-9 QA and again in
//! `## VEZHA-29 S-RAW-2c`). The pools of the repositories send the mode in the startup `options` ([`PlanCacheMode`]).
//!
//! The assertions are about PLANS and never about a clock: `pg_prepared_statements.generic_plans` / `custom_plans` of the session (PostgreSQL
//! 14 and later) count how every execution of the statement was planned, on a deterministic data set.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::prelude::*;
use diesel::sql_types::BigInt;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::schema::{licenses, server_license_assignments, servers};
use vezha_adapter_postgres::{PgPool, PlanCacheMode};

/// The S-RAW-9 QA's data (`qa_platform_admin_read.rs`, `MANY_SERVERS`): fifteen thousand servers in a hundred clusters of one owner, two
/// thirds of them with an assignment of one of two thousand licences. Small enough for the tier; the generic plan is adopted at this size
/// already (the QA counted 4 generic and 5 custom executions of the read after eight calls).
const MANY_SERVERS: &str = "
INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy)
  VALUES ('a0000000-0000-4000-8000-000000000001', 'big@sraw2c.test', 'x', 'Big', false, now(), 'Free', false, 'Deny');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at)
  SELECT md5('c' || g)::uuid, 'a0000000-0000-4000-8000-000000000001', 'c-' || g, 60, now() FROM generate_series(1, 100) g;
INSERT INTO servers (id, cluster_id, name, created_at, ip_stick_mode, ingest_mode)
  SELECT md5('s' || g)::uuid, md5('c' || (1 + g % 100))::uuid, 's-' || g, now(), true, 'Active' FROM generate_series(1, 15000) g;
INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at)
  SELECT md5('l' || g)::uuid, 'a0000000-0000-4000-8000-000000000001', 'Total', CURRENT_DATE - 5, 1, CURRENT_DATE + 5, 'a0000000-0000-4000-8000-000000000001', now()
  FROM generate_series(1, 2000) g;
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, created_at)
  SELECT md5('a' || g)::uuid, md5('s' || g)::uuid, md5('l' || (1 + g % 2000))::uuid, CURRENT_DATE - 1, now() FROM generate_series(1, 15000) g WHERE g % 3 <> 0;
ANALYZE;
";

/// The assignments read of the S-RAW-9 servers list (typed): the licences of the listed servers, the ids as ONE array parameter.
async fn assignments_of(conn: &mut AsyncPgConnection, ids: &[Uuid]) -> usize {
    server_license_assignments::table
        .inner_join(licenses::table.on(licenses::id.eq(server_license_assignments::license_id)))
        .filter(server_license_assignments::server_id.eq_any(ids))
        .order((
            server_license_assignments::server_id.asc(),
            server_license_assignments::activates_at.desc(),
            server_license_assignments::created_at.desc(),
            server_license_assignments::id.asc(),
        ))
        .select((
            server_license_assignments::server_id,
            server_license_assignments::license_id,
            licenses::level,
            licenses::is_active,
        ))
        .load::<(Uuid, Uuid, String, bool)>(conn)
        .await
        .expect("the assignments")
        .len()
}

#[derive(QueryableByName)]
struct Plans {
    #[diesel(sql_type = BigInt)]
    generic: i64,
    #[diesel(sql_type = BigInt)]
    custom: i64,
}

/// How the executions of the assignments read were planned on THIS session (`pg_prepared_statements`, PostgreSQL 14+). The statement
/// that reads the view is itself a named prepared statement of the session while it runs (a statement with no parameter is always planned
/// generically), so it is left out by its text.
async fn plans_of_the_read(conn: &mut AsyncPgConnection) -> (i64, i64) {
    let plans = diesel::sql_query(
        "SELECT COALESCE(sum(generic_plans), 0)::bigint AS generic, COALESCE(sum(custom_plans), 0)::bigint AS custom \
         FROM pg_prepared_statements WHERE statement LIKE '%server_license_assignments%' AND statement NOT LIKE '%pg_prepared_statements%'",
    )
    .get_result::<Plans>(conn)
    .await
    .expect("the prepared statements of the session");
    (plans.generic, plans.custom)
}

async fn lab() -> (FavoritesDb, Vec<Uuid>) {
    let db = FavoritesDb::create().await;
    let mut admin = db.connection().await;
    admin.batch_execute(MANY_SERVERS).await.expect("the data");
    let ids: Vec<Uuid> = servers::table
        .select(servers::id)
        .load(&mut admin)
        .await
        .expect("the server ids");
    assert_eq!(ids.len(), 15_000);
    (db, ids)
}

/// The calls the test makes on ONE connection: past the fifth, where the server may switch to a generic plan, and then some.
const CALLS: i64 = 20;

/// The read, `CALLS` times on one connection of a pool: how the server planned each execution.
async fn plans_after_the_calls(pool: &PgPool, ids: &[Uuid]) -> (i64, i64) {
    let mut conn = pool.get().await.expect("a connection");
    for call in 1..=CALLS {
        let rows = assignments_of(&mut conn, ids).await;
        assert_eq!(rows, 10_000, "call {call}");
    }
    plans_of_the_read(&mut conn).await
}

/// **F-1 of the S-RAW-9 QA, fixed**: with the mode the read of calls 6 to 20 is planned with its values like calls 1 to 5, so no execution
/// of it is planned generically. Killed by the plants that remove the setting from the pool, that mistype its name (the server refuses the
/// startup: the connection fails) or set it to `force_generic_plan` (every execution generic).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_assignments_read_is_never_planned_generically_on_a_pool_with_force_custom_plan() {
    let _ = NEEDS_DATABASE;
    let (db, ids) = lab().await;
    let pool = PgPool::build(
        &db.config(1)
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan),
    )
    .expect("a pool");
    assert_eq!(
        pool.setting("plan_cache_mode").await.expect("the setting"),
        "force_custom_plan"
    );
    let (generic, custom) = plans_after_the_calls(&pool, &ids).await;
    assert_eq!(
        (generic, custom),
        (0, CALLS),
        "every one of the {CALLS} executions was planned with its values"
    );
}

/// The premise, so that the test above can fail: on a pool that sends nothing (`auto`, the server's default) the same twenty calls are
/// planned generically from the sixth on (the S-RAW-9 QA counted 4 generic and 5 custom after eight).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pool_that_sends_no_mode_plans_the_same_read_generically_from_the_sixth_call() {
    let _ = NEEDS_DATABASE;
    let (db, ids) = lab().await;
    let pool = PgPool::build(&db.config(1)).expect("a pool");
    assert_eq!(
        pool.setting("plan_cache_mode").await.expect("the setting"),
        "auto"
    );
    let (generic, custom) = plans_after_the_calls(&pool, &ids).await;
    assert_eq!(
        custom, 5,
        "the first five executions are planned with their values"
    );
    assert_eq!(
        generic,
        CALLS - 5,
        "and then the server adopts the generic plan"
    );
}

/// The setting is in force on EVERY connection of a pool, not on the first: a pool of four, four connections held at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_connection_of_a_pool_carries_the_mode_and_a_replaced_one_too() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut config = db
        .config(4)
        .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan);
    // a short life: the connection that replaces an old one is dialled with the same string
    config.max_lifetime = std::time::Duration::from_millis(50);
    let pool = PgPool::build(&config).expect("a pool");
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(pool.get().await.expect("a connection"));
    }
    for conn in &mut held {
        let mode = diesel::select(vezha_adapter_postgres::functions::current_setting(
            "plan_cache_mode",
        ))
        .get_result::<String>(&mut **conn)
        .await
        .expect("the setting");
        assert_eq!(mode, "force_custom_plan");
    }
    drop(held);
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    // every connection is past its life: the next checkouts are NEW connections
    assert_eq!(
        pool.setting("plan_cache_mode").await.expect("the setting"),
        "force_custom_plan"
    );
}

/// The other two values are what the server is told, as named (the planted mutants of the mode are read back, not guessed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_server_reads_back_the_value_the_pool_sent() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    for (mode, expected) in [
        (PlanCacheMode::Auto, "auto"),
        (PlanCacheMode::ForceCustomPlan, "force_custom_plan"),
        (PlanCacheMode::ForceGenericPlan, "force_generic_plan"),
    ] {
        let pool = PgPool::build(&db.config(1).with_plan_cache_mode(mode)).expect("a pool");
        assert_eq!(
            pool.setting("plan_cache_mode").await.expect("the setting"),
            expected
        );
        pool.close();
    }
}

diesel::define_sql_function! { fn pg_terminate_backend(pid: diesel::sql_types::Integer) -> diesel::sql_types::Bool; }

/// VEZHA-29 S-RAW-2c, the per-checkout health check. The statements the pool's connections were asked to run are counted
/// (`PoolActivity`): a checkout of a connection handed out a moment ago sends NO verifying `SELECT 1` when the pool has a window, and one
/// per checkout when it has none (the bare default, the pool as it always was). Counts, no clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hot_connection_is_not_verified_by_a_statement_when_the_pool_has_a_window() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let statements_of_five_checkouts = |window: std::time::Duration| {
        let config = db.config(1).with_verify_idle_after(window);
        async move {
            let pool = PgPool::build(&config).expect("a pool");
            drop(pool.get().await.expect("the first connection"));
            let before = pool.activity().counts();
            for _ in 0..5 {
                drop(pool.get().await.expect("a checkout"));
            }
            let sent = pool.activity().counts().since(before).statements;
            pool.close();
            sent
        }
    };
    assert_eq!(
        statements_of_five_checkouts(std::time::Duration::from_secs(3600)).await,
        0,
        "inside the window a checkout sends nothing"
    );
    assert_eq!(
        statements_of_five_checkouts(std::time::Duration::ZERO).await,
        5,
        "with no window every checkout is verified by a statement (the `SELECT 1` of the recycle)"
    );
}

/// ... and a connection that has been quiet for longer than the window IS verified by a statement. The window is a millisecond and the
/// wait thirty: the order is certain, no duration is measured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_quiet_for_longer_than_the_window_is_verified_by_a_statement() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let pool = PgPool::build(
        &db.config(1)
            .with_verify_idle_after(std::time::Duration::from_millis(1)),
    )
    .expect("a pool");
    drop(pool.get().await.expect("the first connection"));
    std::thread::sleep(std::time::Duration::from_millis(30));
    let before = pool.activity().counts();
    drop(pool.get().await.expect("a checkout after the quiet"));
    assert_eq!(
        pool.activity().counts().since(before).statements,
        1,
        "the verifying `SELECT 1`"
    );
    pool.close();
}

/// The window is NOT a licence to hand out a dead connection silently: a backend killed under a pool with a window is met either by the
/// local check (the driver has seen the socket close: the connection is replaced and the answer is right) or by the statement failing as a
/// connection failure, never by a wrong answer, and the pool serves again from the next checkout. Killed by a plant that makes the
/// fast recycle hand out a connection whose task has ended and swallow the failure (an `Ok` with a wrong value).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_backend_killed_under_a_pool_with_a_window_is_an_error_or_a_replacement_never_a_wrong_answer()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let config = db
        .config(1)
        .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
        .with_verify_idle_after(std::time::Duration::from_secs(3600));
    let pool = PgPool::build(&config).expect("a pool");
    for round in 0..5 {
        let victim = {
            let mut conn = pool.get().await.expect("a connection");
            common::pid(&mut conn).await
        };
        let mut admin = db.connection().await;
        let killed = diesel::select(pg_terminate_backend(victim))
            .get_result::<bool>(&mut admin)
            .await
            .expect("the kill");
        assert!(killed, "round {round}: the backend was there");
        let mut failures = 0;
        let mut answered = false;
        for _ in 0..20 {
            match pool.setting("plan_cache_mode").await {
                Ok(value) => {
                    assert_eq!(value, "force_custom_plan", "never a wrong answer");
                    answered = true;
                    break;
                }
                // a connection failure: the retryable refusal of the port, whatever its text
                Err(_) => failures += 1,
            }
        }
        assert!(answered, "round {round}: the pool serves again");
        assert!(failures <= 2, "round {round}: {failures} failed checkouts");
    }
}
