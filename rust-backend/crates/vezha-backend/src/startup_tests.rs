//! The start-up path of the business database (VEZHA-33 T-START, `startup.rs` and what it runs):
//! a database that is not there or silent ends the start with a clear error, concurrent starts race
//! the schema script and the legacy-user sync behind one advisory lock, a failed sync leaves nothing
//! of itself, a second start changes nothing, and the in-memory mirror loads only what a reader is
//! left for. The tests that need Postgres are database tier (`#[ignore]`d, run with `--ignored`
//! against the disposable Postgres of TESTING.md); each has a database of its own and none asserts
//! on a process-wide counter.

use super::pg_test_harness::TestDb;
use super::tx_fault_harness::assert_atomic_under_planted_failure;
use super::*;
use crate::pg_pool::{PoolConfig, TxOptions};
use crate::startup::{
    STARTUP_LOCK_SQL, StartupLimits, apply_business_schema, apply_business_schema_at_start,
    prepare_business_database, sync_legacy_users,
};
use std::time::{Duration, Instant};

/// Limits for a test: the connect and the phase never fire by themselves on a loaded runner, the
/// lock timeout is the one the test is about.
/// The accounts port over the test database (VEZHA-29 S-RAW-11: `ensure_legacy_user_row` reads the account through it, the way a route
/// does): the adapter's repository on two lazy pools of its own.
pub(crate) fn accounts_over(url: &str) -> Arc<dyn vezha_application::Accounts> {
    let pool = || {
        vezha_adapter_postgres::PgPool::build(
            &vezha_adapter_postgres::PgConfig::new(url, 2).expect("a usable connection string"),
        )
        .expect("a lazy pool")
    };
    Arc::new(vezha_adapter_postgres::PgAccounts::new(pool(), pool()))
}

/// The licences port over the test database (VEZHA-29 S-RAW-11): the adapter's repository on a lazy pool of its own.
pub(crate) fn licences_over(url: &str) -> Arc<dyn vezha_application::Licences> {
    Arc::new(vezha_adapter_postgres::PgLicences::new(
        vezha_adapter_postgres::PgPool::build(
            &vezha_adapter_postgres::PgConfig::new(url, 2).expect("a usable connection string"),
        )
        .expect("a lazy pool"),
    ))
}

fn limits(lock_timeout: Duration) -> StartupLimits {
    StartupLimits {
        connect: Duration::from_secs(30),
        phase: Duration::from_secs(120),
        tx: TxOptions {
            lock_timeout,
            statement_timeout: Duration::from_secs(60),
            idle_in_transaction_timeout: Duration::from_secs(60),
        },
    }
}

/// Short bounds, for the tests against a database that is not there.
fn short(connect: Duration, phase: Duration) -> StartupLimits {
    StartupLimits {
        connect,
        phase,
        tx: TxOptions {
            lock_timeout: Duration::from_secs(5),
            statement_timeout: Duration::from_secs(5),
            idle_in_transaction_timeout: Duration::from_secs(5),
        },
    }
}

// ---------------------------------------------------------------------------
// plain tier: a database that is not there, or silent
// ---------------------------------------------------------------------------

/// A local address nothing listens on (the port of a listener that was closed).
async fn refused_url() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("postgres://postgres@127.0.0.1:{port}/nothing")
}

#[tokio::test]
async fn a_database_that_refuses_the_connection_ends_the_schema_step_with_a_clear_error() {
    let url = refused_url().await;
    let started = Instant::now();
    let error = apply_business_schema(
        &url,
        "business",
        &short(Duration::from_secs(5), Duration::from_secs(5)),
    )
    .await
    .expect_err("nothing is listening");
    let text = format!("{error:#}");
    assert!(
        text.contains("the business database is unreachable at start-up")
            && text.contains("the service does not start without it"),
        "the error names the database and the consequence: {text}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a refusal is at once"
    );
}

#[tokio::test]
async fn a_database_that_accepts_the_connection_and_never_speaks_ends_the_step_at_the_connect_bound()
 {
    // the kernel completes the TCP handshake of a listener that never accepts: the client waits
    // for the Postgres handshake for ever (a blackhole as far as the protocol goes)
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("postgres://postgres@127.0.0.1:{port}/silent");
    let started = Instant::now();
    let error = apply_business_schema(
        &url,
        "business",
        &short(Duration::from_millis(400), Duration::from_secs(30)),
    )
    .await
    .expect_err("the handshake never comes");
    let text = format!("{error:#}");
    assert!(
        text.contains("the business database is unreachable at start-up"),
        "{text}"
    );
    assert!(text.contains("timed out"), "the cause is the bound: {text}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
    drop(listener);
}

#[tokio::test]
async fn a_database_that_answers_the_handshake_and_then_nothing_ends_the_step_at_the_phase_bound() {
    let silent = db_fault_harness::FaultyPostgres::never_answering_a_query().await;
    let started = Instant::now();
    let error = apply_business_schema(
        silent.url(),
        "business",
        &short(Duration::from_secs(10), Duration::from_millis(500)),
    )
    .await
    .expect_err("no statement is ever answered");
    let text = format!("{error:#}");
    assert!(
        text.contains("did not finish the schema script") && text.contains("at start-up"),
        "{text}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn the_business_api_does_not_start_against_a_database_that_is_not_there() {
    let url = refused_url().await;
    let lookup = |key: &str| -> Option<String> {
        match key {
            "OIDC_ISSUER_URL" => Some("http://idp.test/realms/vz/".to_string()),
            "OIDC_CLIENT_ID" => Some("vezha".to_string()),
            "KEYCLOAK_ADMIN" => Some("admin".to_string()),
            _ => None,
        }
    };
    let mut config = AppConfig::from_lookup(&lookup).unwrap();
    config.business_db_url = Some(url);
    let started = Instant::now();
    let result =
        build_app_state_from(config, PathBuf::from("."), grpc_modes::AgentHub::new()).await;
    let Err(error) = result else {
        panic!("a configured business database that cannot be reached must stop the start");
    };
    let text = format!("{error:#}");
    assert!(
        text.contains("the business database is unreachable at start-up"),
        "{text}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
}

/// The workers of an auxiliary mode end the start when their database is gone; they used to log the
/// error and leave a process that answered `ready` and did nothing. The behaviour needs the
/// environment of a whole mode, so this is a source pin of the shape (the error of the database
/// itself is the test above).
#[test]
fn the_auxiliary_workers_end_the_start_when_their_database_is_gone() {
    let source = crate::source_corpus::MAIN;
    let from = source
        .find("async fn spawn_aux_workers")
        .expect("the function");
    let to = from
        + source[from..]
            .find("async fn aux_mode_readyz")
            .expect("the next function");
    let body = &source[from..to];
    assert!(
        body.contains("-> Result<()>"),
        "the workers' start can fail"
    );
    assert_eq!(
        body.matches("startup::unreachable_at_start(").count(),
        3,
        "business and metrics of the evaluator, business of the dispatcher"
    );
    for swallowed in [
        "failed to connect business DB\");\n                    return;",
        "failed to connect metrics DB\");\n                    return;",
    ] {
        assert!(
            !body.contains(swallowed),
            "a database failure is logged and swallowed again"
        );
    }
    assert!(
        // (E-INC-6, N-1: it is given the start-up read of the indexes the schema step made)
        source.contains("spawn_aux_workers(mode, start_up_read).await?;"),
        "the caller propagates the failure"
    );
}

/// The start reads NOTHING into memory (VEZHA-33 F1 deleted the last load, the users': every
/// request that needs a user reads the row). A source pin: the load and its caller are gone, and
/// no function of `main.rs` or `startup.rs` loads rows from a query at start (there is no `Store`).
#[test]
fn the_start_up_loads_nothing_into_memory() {
    let main = crate::source_corpus::MAIN;
    let startup = include_str!("startup.rs");
    for (file, source) in [("main.rs", main), ("startup.rs", startup)] {
        for gone in ["hydrate_store_from_business_db", "load_mirror"] {
            // the words may only appear in comments that say the load is gone (a `.rs` line
            // starting with `//`), never in code
            let in_code = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .any(|line| line.contains(gone));
            assert!(!in_code, "{file} has code about `{gone}` again");
        }
    }
    assert!(
        main.contains("startup::prepare_business_database(&mut conn"),
        "the start still prepares the database"
    );
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

struct World {
    // declared first so that it is dropped (closed) before the database is removed
    admin: tokio_postgres::Client,
    db: TestDb,
}

/// An EMPTY database (no schema yet) and a connection to it.
async fn empty_world() -> World {
    let db = TestDb::create_empty().await.expect("a test database");
    let admin = connect_postgres(db.url(), "startup-test-admin")
        .await
        .expect("an admin connection");
    World { admin, db }
}

impl World {
    async fn pool(&self, size: usize) -> PgPool {
        PgPool::with_config(self.db.url(), "startup-test", PoolConfig::new(size))
            .await
            .expect("a pool on the test database")
    }

    async fn scalar(&self, sql: &str) -> String {
        let row = self.admin.query_one(sql, &[]).await.expect(sql);
        row.get::<_, String>(0)
    }

    /// The schema as the catalogue shows it: columns, indexes, constraints, hashed (a second start
    /// must leave it as it found it).
    async fn schema_fingerprint(&self) -> String {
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
}

/// The legacy tables the old deployments have (the schema does not create them).
const LEGACY_TABLES_SQL: &str = "\
    CREATE TABLE customers (id uuid PRIMARY KEY, name text, license_level text, \
        license_expires_at timestamptz, platform_paused boolean, created_at timestamptz); \
    CREATE TABLE users (id uuid PRIMARY KEY, email text, password_hash text, name text, \
        is_platform_admin boolean, created_at timestamptz, updated_at timestamptz, \
        customer_id uuid)";

const ANN_APP: Uuid = Uuid::from_u128(0xa1);
const BOB_APP: Uuid = Uuid::from_u128(0xb1);
const OWNER: Uuid = Uuid::from_u128(0x01);
const CLUSTER: Uuid = Uuid::from_u128(0xc1);
const ANN_LEGACY: Uuid = Uuid::from_u128(0xa2);
const BOB_LEGACY: Uuid = Uuid::from_u128(0xb2);
const NEW_LEGACY: Uuid = Uuid::from_u128(0xd2);

/// An empty database with the schema, the legacy tables, and two users whose e-mail the legacy
/// tables know under ANOTHER id (they are remapped, with their memberships and tokens) and one
/// legacy user `app_users` does not know (imported).
async fn legacy_world() -> World {
    let world = empty_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .expect("the schema");
    world
        .admin
        .batch_execute(LEGACY_TABLES_SQL)
        .await
        .expect("the legacy tables");
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) VALUES \
               ('{ANN_APP}', 'ann@vezha.test', 'x', 'Ann', false, now(), 'Total'), \
               ('{BOB_APP}', 'bob@vezha.test', 'x', 'Bob', false, now(), 'Total'), \
               ('{OWNER}', 'owner@vezha.test', 'x', 'Owner', false, now(), 'Total'); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
               VALUES ('{CLUSTER}', '{OWNER}', 'c', 60); \
             INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
               ('{CLUSTER}', '{ANN_APP}', 'Admin'), ('{CLUSTER}', '{BOB_APP}', 'Viewer'); \
             INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES \
               ('tok-ann', '{ANN_APP}', now() + interval '1 hour'), \
               ('tok-bob', '{BOB_APP}', now() + interval '1 hour'); \
             INSERT INTO customers (id, name, license_level, platform_paused, created_at) VALUES \
               ('{ANN_LEGACY}', 'Ann', 'Level360', false, now()), \
               ('{BOB_LEGACY}', 'Bob', 'Total', false, now()), \
               ('{NEW_LEGACY}', 'New', 'Total', false, now()); \
             INSERT INTO users (id, email, password_hash, name, is_platform_admin, created_at, \
                                updated_at, customer_id) VALUES \
               ('{ANN_LEGACY}', 'Ann@Vezha.Test', 'h', 'Ann Legacy', true, now(), now(), '{ANN_LEGACY}'), \
               ('{BOB_LEGACY}', 'BOB@vezha.test', 'h', 'Bob Legacy', false, now(), now(), '{BOB_LEGACY}'), \
               ('{NEW_LEGACY}', 'new@vezha.test', 'h', 'New', false, now(), now(), '{NEW_LEGACY}')"
        ))
        .await
        .expect("the rows");
    world
}

/// The users, the memberships and the refresh tokens as one string.
async fn legacy_state(admin: &tokio_postgres::Client) -> String {
    let row = admin
        .query_one(
            "SELECT (SELECT coalesce(string_agg(id::text || ':' || email, ',' ORDER BY id), '') \
                       FROM app_users) || '|' || \
                    (SELECT coalesce(string_agg(cluster_id::text || ':' || user_id::text || ':' || role, \
                                                ',' ORDER BY user_id), '') FROM cluster_members) || '|' || \
                    (SELECT coalesce(string_agg(token, ',' ORDER BY token), '') FROM refresh_tokens)",
            &[],
        )
        .await
        .expect("the state");
    row.get::<_, String>(0)
}

fn expected_after_the_sync() -> String {
    format!(
        "{OWNER}:owner@vezha.test,{ANN_LEGACY}:ann@vezha.test,{BOB_LEGACY}:bob@vezha.test,{NEW_LEGACY}:new@vezha.test|\
         {CLUSTER}:{ANN_LEGACY}:Admin,{CLUSTER}:{BOB_LEGACY}:Viewer|"
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_schema_goes_onto_an_empty_database_and_every_further_start_changes_nothing() {
    let world = empty_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .expect("the first start");
    let first = world.schema_fingerprint().await;
    assert_ne!(
        first,
        world.scalar("SELECT md5('')").await,
        "the schema is there"
    );

    // the second start of every kind: the private-connection path again, and the pool path twice
    apply_business_schema_at_start(world.db.url())
        .await
        .expect("the second start");
    let pool = world.pool(2).await;
    let limits = limits(Duration::from_secs(30));
    for round in 1..=2 {
        let mut conn = pool.get().await.unwrap();
        prepare_business_database(&mut conn, "business", &limits)
            .await
            .unwrap_or_else(|e| panic!("start {round} on the pool: {e:#}"));
    }
    assert_eq!(
        world.schema_fingerprint().await,
        first,
        "a repeated start changed the schema"
    );
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM app_users").await,
        "0",
        "and added rows"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn eight_starts_racing_the_schema_script_on_an_empty_database_all_succeed() {
    let world = empty_world().await;
    let url = world.db.url().to_string();
    let starts: Vec<_> = (0..8)
        .map(|_| {
            let url = url.clone();
            tokio::spawn(async move {
                apply_business_schema(&url, "business", &limits(Duration::from_secs(60))).await
            })
        })
        .collect();
    for (n, start) in starts.into_iter().enumerate() {
        start
            .await
            .expect("the task")
            .unwrap_or_else(|e| panic!("start {n} failed: {e:#}"));
    }
    let after_the_race = world.schema_fingerprint().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .expect("one more start");
    assert_eq!(
        world.schema_fingerprint().await,
        after_the_race,
        "the racing starts left a schema a further start still changes"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_start_waits_for_the_start_that_holds_the_lock_and_then_runs() {
    let world = empty_world().await;
    let mut holder = connect_postgres(world.db.url(), "startup-test-holder")
        .await
        .unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute(STARTUP_LOCK_SQL).await.unwrap();

    let url = world.db.url().to_string();
    let waiting = tokio::spawn(async move {
        apply_business_schema(&url, "business", &limits(Duration::from_secs(60))).await
    });
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        !waiting.is_finished(),
        "the start did not wait for the lock"
    );
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM information_schema.tables WHERE table_name = 'app_users'")
            .await,
        "0",
        "the schema script ran before the lock was given"
    );

    held.commit().await.unwrap();
    waiting
        .await
        .expect("the task")
        .expect("the start succeeds once the lock is free");
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM information_schema.tables WHERE table_name = 'app_users'")
            .await,
        "1"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_start_behind_a_lock_that_never_goes_gives_up_at_the_lock_timeout_and_the_next_one_runs()
{
    let world = empty_world().await;
    let mut holder = connect_postgres(world.db.url(), "startup-test-holder")
        .await
        .unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute(STARTUP_LOCK_SQL).await.unwrap();

    let started = Instant::now();
    let error = apply_business_schema(
        world.db.url(),
        "business",
        &limits(Duration::from_millis(300)),
    )
    .await
    .expect_err("the lock is held");
    let text = format!("{error:#}");
    assert!(
        text.contains("start-up lock") && text.contains("lock timeout"),
        "the error says what it waited for: {text}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM information_schema.tables WHERE table_name = 'app_users'")
            .await,
        "0",
        "a start that gave up changed nothing"
    );

    held.rollback().await.unwrap();
    apply_business_schema(world.db.url(), "business", &limits(Duration::from_secs(30)))
        .await
        .expect("the next start runs");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_table_lock_another_session_holds_stops_the_schema_script_at_the_lock_timeout() {
    let world = empty_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    let before = world.schema_fingerprint().await;
    // VEZHA-29 S-RAW-1: a start of a database that is up to date applies nothing and touches no table, so there is no statement to wait for the
    // table. The database is made one a start still has a migration for (the baseline's record forgotten: what the down of a block does), and
    // the migration's statements need the table.
    world
        .admin
        .batch_execute("DELETE FROM __diesel_schema_migrations WHERE version = '00000000000001'")
        .await
        .unwrap();
    let mut holder = connect_postgres(world.db.url(), "startup-test-holder")
        .await
        .unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute("LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();

    let started = Instant::now();
    let error = apply_business_schema(
        world.db.url(),
        "business",
        &limits(Duration::from_millis(300)),
    )
    .await
    .expect_err("a statement of the script needs the table");
    let text = format!("{error:#}");
    assert!(
        text.contains("failed to ensure business database schema") && text.contains("lock timeout"),
        "{text}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "took {:?}",
        started.elapsed()
    );

    held.rollback().await.unwrap();
    apply_business_schema_at_start(world.db.url())
        .await
        .expect("the start after the lock went");
    assert_eq!(world.schema_fingerprint().await, before);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_sync_remaps_the_colliding_users_with_their_memberships_and_imports_the_rest() {
    let world = legacy_world().await;
    let pool = world.pool(2).await;
    let limits = limits(Duration::from_secs(30));
    let mut conn = pool.get().await.unwrap();
    sync_legacy_users(&mut conn, "business", &limits)
        .await
        .unwrap_or_else(|e| panic!("{e:#}"));
    assert_eq!(legacy_state(&world.admin).await, expected_after_the_sync());
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT license_level || ':' || is_admin::text FROM app_users WHERE id = '{ANN_LEGACY}'"
            ))
            .await,
        "Level360:true",
        "the remapped row took the legacy data"
    );

    // the second run finds nothing to do
    sync_legacy_users(&mut conn, "business", &limits)
        .await
        .unwrap();
    assert_eq!(legacy_state(&world.admin).await, expected_after_the_sync());
}

/// VEZHA-25 (TL-A3-09): a colliding legacy user who minted an MCP token (`mcp_tokens.created_by` references
/// `app_users(id)` with no `ON UPDATE CASCADE`) must not block the remap with a foreign-key error: his tokens
/// (and their grants) go with the old id, another user's token stays.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_sync_remaps_a_user_who_minted_an_mcp_token() {
    let world = legacy_world().await;
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at) VALUES \
               ('{}', '{CLUSTER}', '{ANN_APP}', 'ann', 'vzm_aaaaaaaa', decode('aa', 'hex'), now() + interval '1 day'), \
               ('{}', '{CLUSTER}', '{OWNER}', 'owner', 'vzm_bbbbbbbb', decode('bb', 'hex'), now() + interval '1 day')",
            Uuid::from_u128(0x71),
            Uuid::from_u128(0x72),
        ))
        .await
        .expect("the tokens");
    let pool = world.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    sync_legacy_users(&mut conn, "business", &limits(Duration::from_secs(30)))
        .await
        .unwrap_or_else(|e| panic!("a user with an MCP token blocked the remap: {e:#}"));
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::text FROM app_users WHERE id = '{ANN_LEGACY}'"
            ))
            .await,
        "1",
        "the user was remapped"
    );
    assert_eq!(
        world
            .scalar("SELECT string_agg(name, ',' ORDER BY name) FROM mcp_tokens")
            .await,
        "owner",
        "the remapped user's token went, the other user's stayed"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failure_after_the_memberships_were_deleted_leaves_them_where_they_were() {
    // the trigger fails the re-insert of a membership: before this slice the DELETE of the member
    // rows had already been committed by then, and the memberships were gone for good
    let world = legacy_world().await;
    let pool = world.pool(2).await;
    let limits = limits(Duration::from_secs(30));
    let (before, after) = assert_atomic_under_planted_failure(
        &world.admin,
        "cluster_members",
        "INSERT",
        "the legacy sync (memberships re-inserted)",
        || async { legacy_state(&world.admin).await },
        || async {
            let mut conn = pool.get().await.unwrap();
            sync_legacy_users(&mut conn, "business", &limits)
                .await
                .is_ok()
        },
    )
    .await;
    assert!(
        before.contains(&format!("{CLUSTER}:{ANN_APP}:Admin")),
        "{before}"
    );
    assert_eq!(after, expected_after_the_sync());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failure_of_the_row_update_leaves_the_tokens_and_the_memberships_where_they_were() {
    let world = legacy_world().await;
    let pool = world.pool(2).await;
    let limits = limits(Duration::from_secs(30));
    let (before, _) = assert_atomic_under_planted_failure(
        &world.admin,
        "app_users",
        "UPDATE",
        "the legacy sync (the id of the row moved)",
        || async { legacy_state(&world.admin).await },
        || async {
            let mut conn = pool.get().await.unwrap();
            sync_legacy_users(&mut conn, "business", &limits)
                .await
                .is_ok()
        },
    )
    .await;
    assert!(
        before.ends_with("tok-ann,tok-bob"),
        "the refresh tokens were there: {before}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failure_of_the_import_takes_the_remaps_before_it_back_too() {
    // the whole sync is one transaction: the two remaps that went well are not left behind by an
    // import that failed
    let world = legacy_world().await;
    let pool = world.pool(2).await;
    let limits = limits(Duration::from_secs(30));
    let (before, after) = assert_atomic_under_planted_failure(
        &world.admin,
        "app_users",
        "INSERT",
        "the legacy sync (the import of a missing user)",
        || async { legacy_state(&world.admin).await },
        || async {
            let mut conn = pool.get().await.unwrap();
            sync_legacy_users(&mut conn, "business", &limits)
                .await
                .is_ok()
        },
    )
    .await;
    assert!(before.contains(&ANN_APP.to_string()) && !before.contains(&ANN_LEGACY.to_string()));
    assert_eq!(after, expected_after_the_sync());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn six_syncs_at_once_end_with_one_set_of_rows_and_no_failure() {
    let world = legacy_world().await;
    let pool = world.pool(6).await;
    let limits = limits(Duration::from_secs(60));
    let syncs: Vec<_> = (0..6)
        .map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move {
                let mut conn = pool.get().await.unwrap();
                sync_legacy_users(&mut conn, "business", &limits).await
            })
        })
        .collect();
    for (n, sync) in syncs.into_iter().enumerate() {
        sync.await
            .expect("the task")
            .unwrap_or_else(|e| panic!("sync {n} failed: {e:#}"));
    }
    assert_eq!(legacy_state(&world.admin).await, expected_after_the_sync());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_sync_waits_for_the_start_that_holds_the_lock_and_gives_up_at_the_lock_timeout() {
    let world = legacy_world().await;
    let pool = world.pool(2).await;
    let mut holder = connect_postgres(world.db.url(), "startup-test-holder")
        .await
        .unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute(STARTUP_LOCK_SQL).await.unwrap();
    let before = legacy_state(&world.admin).await;

    let mut conn = pool.get().await.unwrap();
    let error = sync_legacy_users(&mut conn, "business", &limits(Duration::from_millis(300)))
        .await
        .expect_err("the lock is held");
    assert!(format!("{error:#}").contains("lock timeout"), "{error:#}");
    drop(conn);
    assert_eq!(legacy_state(&world.admin).await, before, "nothing happened");
    held.rollback().await.unwrap();

    // the connection that gave up in the middle of its transaction was closed, not reused: the
    // pool is whole and the retry runs
    let mut conn = pool.get().await.unwrap();
    sync_legacy_users(&mut conn, "business", &limits(Duration::from_secs(30)))
        .await
        .unwrap();
    assert_eq!(legacy_state(&world.admin).await, expected_after_the_sync());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_sync_on_a_database_without_the_legacy_tables_does_nothing_and_succeeds() {
    let world = empty_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    let pool = world.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    sync_legacy_users(&mut conn, "business", &limits(Duration::from_secs(30)))
        .await
        .unwrap();
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM app_users").await,
        "0"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_start_on_a_database_with_rows_loads_nothing_into_memory() {
    // twin of the deleted `the_load_takes_the_users_and_nothing_else`: that one asserted the three
    // users were loaded and the rest not; now NOTHING is loaded, and the users are read by the
    // request that needs them (`auth_f1_tests`)
    let world = legacy_world().await;
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO servers (id, cluster_id, name) \
               VALUES ('{}', '{CLUSTER}', 'srv'); \
             INSERT INTO global_geo_blocks (id, level, code, block_type) \
               VALUES ('{}', 'country', 'XX', 'Deny')",
            Uuid::from_u128(0x5e),
            Uuid::from_u128(0x6e),
        ))
        .await
        .unwrap();
    let lookup = |key: &str| -> Option<String> {
        match key {
            "OIDC_ISSUER_URL" => Some("http://idp.test/realms/vz/".to_string()),
            "OIDC_CLIENT_ID" => Some("vezha".to_string()),
            "KEYCLOAK_ADMIN" => Some("admin".to_string()),
            _ => None,
        }
    };
    let mut config = AppConfig::from_lookup(&lookup).unwrap();
    config.business_db_url = Some(world.db.url().to_string());
    let state = build_app_state_from(config, PathBuf::from("."), grpc_modes::AgentHub::new())
        .await
        .unwrap_or_else(|e| panic!("{e:#}"));
    // nothing was loaded (there is no store to load into): the first request that needs the
    // server of the old data asks the database and finds its cluster (VEZHA-33 F2)
    assert_eq!(
        lookup_server_cluster(&state, Uuid::from_u128(0x5e), None)
            .await
            .expect("the gate reads the server from the database"),
        CLUSTER
    );
    let users: i64 = world
        .scalar("SELECT count(*)::text FROM app_users")
        .await
        .parse()
        .unwrap();
    assert!(
        users >= 3,
        "the users are in the database, where every request reads them: {users}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn four_business_apis_starting_at_once_on_an_empty_database_all_come_up_with_the_same_state()
{
    let world = empty_world().await;
    let url = world.db.url().to_string();
    let lookup = |key: &str| -> Option<String> {
        match key {
            "OIDC_ISSUER_URL" => Some("http://idp.test/realms/vz/".to_string()),
            "OIDC_CLIENT_ID" => Some("vezha".to_string()),
            "KEYCLOAK_ADMIN" => Some("admin".to_string()),
            _ => None,
        }
    };
    let starts = futures_util::future::join_all((0..4).map(|_| {
        let mut config = AppConfig::from_lookup(&lookup).unwrap();
        config.business_db_url = Some(url.clone());
        async move {
            build_app_state_from(config, PathBuf::from("."), grpc_modes::AgentHub::new())
                .await
                .map(|_state| true)
        }
    }))
    .await;
    for (n, start) in starts.into_iter().enumerate() {
        assert!(
            start.unwrap_or_else(|e| panic!("start {n} failed: {e:#}")),
            "start {n} has its business pool"
        );
    }
    let once = world.schema_fingerprint().await;
    // and a fifth, later one finds it as it is
    let pool = world.pool(1).await;
    let mut conn = pool.get().await.unwrap();
    prepare_business_database(&mut conn, "business", &limits(Duration::from_secs(30)))
        .await
        .unwrap();
    assert_eq!(world.schema_fingerprint().await, once);
}

// ---------------------------------------------------------------------------
// the other start-up item: the customer and the user of the legacy mirror are one statement
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_mirror_writes_the_customer_and_the_user_together_or_not_at_all() {
    let world = empty_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    world.admin.batch_execute(LEGACY_TABLES_SQL).await.unwrap();
    let user = Uuid::from_u128(0x77);
    world
        .admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) \
             VALUES ('{user}', 'mirror@vezha.test', 'x', 'Mirror', true, now(), 'Level360')"
        ))
        .await
        .unwrap();
    let pool = world.pool(2).await;
    let accounts = accounts_over(world.db.url());
    let rows = || async {
        world
            .scalar(&format!(
                "SELECT (SELECT count(*) FROM customers WHERE id = '{user}')::text || '/' || \
                        (SELECT count(*) FROM users WHERE id = '{user}')::text"
            ))
            .await
    };
    // the user's insert is the second half: a failure of it must not leave the customer behind
    let (before, after) = assert_atomic_under_planted_failure(
        &world.admin,
        "users",
        "INSERT",
        "the legacy mirror (customer, then user)",
        rows,
        || async {
            let conn = pool.get().await.unwrap();
            crate::ensure_legacy_user_row(&conn, accounts.as_ref(), user)
                .await
                .is_ok()
        },
    )
    .await;
    assert_eq!((before.as_str(), after.as_str()), ("0/0", "1/1"));

    // and the mirror follows a change of the account (the conflict branch of both halves)
    world
        .admin
        .batch_execute(&format!(
            "UPDATE app_users SET name = 'Renamed', license_level = 'Total' WHERE id = '{user}'"
        ))
        .await
        .unwrap();
    let conn = pool.get().await.unwrap();
    assert!(
        crate::ensure_legacy_user_row(&conn, accounts.as_ref(), user)
            .await
            .is_ok()
    );
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT (SELECT name || ':' || license_level FROM customers WHERE id = '{user}') || '/' || \
                        (SELECT name || ':' || is_platform_admin::text || ':' || customer_id::text \
                           FROM users WHERE id = '{user}')"
            ))
            .await,
        format!("Renamed:Total/Renamed:true:{user}")
    );
}

// ---------------------------------------------------------------------------
// the CA of the identity bootstrap: the first calls racing on an empty table
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn eight_first_calls_for_the_ca_on_an_empty_table_end_with_one_ca_everybody_has() {
    let world = empty_world().await;
    apply_business_schema_at_start(world.db.url())
        .await
        .unwrap();
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM ca_credentials")
            .await,
        "0"
    );
    let url = world.db.url().to_string();
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let url = url.clone();
            tokio::spawn(async move {
                let runtime = crate::bootstrap::config::open_agent_runtime(&url, 2)
                    .expect("the agent runtime");
                crate::ca::ensure_ca_credentials(&*runtime)
                    .await
                    .map(|material| material.cert_pem)
            })
        })
        .collect();
    let mut certificates = Vec::new();
    for (n, call) in calls.into_iter().enumerate() {
        certificates.push(
            call.await
                .expect("the task")
                .unwrap_or_else(|e| panic!("call {n}: {e:#}")),
        );
    }
    certificates.sort();
    certificates.dedup();
    assert_eq!(
        certificates.len(),
        1,
        "the callers got different authorities"
    );
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM ca_credentials")
            .await,
        "1"
    );
    assert_eq!(
        world.scalar("SELECT cert_pem FROM ca_credentials").await,
        certificates[0],
        "the stored authority is the one the callers have"
    );
}
