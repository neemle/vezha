//! VEZHA-29 S-RAW-11b (F-1 of the S-RAW-11 QA): where the legacy identity read runs. Database tier (`#[ignore]`d: it needs
//! `VEZHA_TEST_DATABASE_URL`).
//!
//! The legacy read of the first sign-in of an e-mail no account holds (`legacy_by_email`: a join of the legacy `.NET` `users` and
//! `customers` over `lower(users.email)`, which the legacy schema does not index, so a sequential scan) was on the ACCOUNT pool, the pool
//! the lookup and the standing read of EVERY request share: four first sign-ins in flight took the lookup's p95 from 6.8 to 181 ms in the QA's
//! lab. It is on the FAVOURITES pool now, with a server-side bound of its own. The pools count the statements their connections run
//! (`PgPool::activity`), so where a call ran is a number, not a timing:
//!
//! * the legacy read puts statements on the favourites pool and NONE on the account pool, with the legacy tables present and absent;
//! * the lookups still run on the account pool and none on the favourites pool;
//! * the read is cut by the SERVER at its bound (the legacy table is a view that sleeps), answers an ERROR (never `None`: a read that
//!   could not be done is not "no such user") and leaves a connection that serves the next call;
//! * the answers are the old code's: a legacy user found (the case of the e-mail ignored), an unknown e-mail `None`, the tables absent
//!   `None`, two users of one e-mail an error.
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel_async::SimpleAsyncConnection;
use vezha_adapter_postgres::PgAccounts;
use vezha_application::accounts::Accounts;

const LEGACY_TABLES: &str = "\
    CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
    CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
    INSERT INTO customers VALUES ('00000000-0000-4000-8000-000000000001', 'Level360', NULL, false); \
    INSERT INTO users VALUES ('00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-8000-000000000001', 'Legacy.User@Sraw11b.Test', 'h', 'Legacy User', true, now())";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_read_runs_on_the_favourites_pool_and_never_on_the_account_pool() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (account, favourites) = (db.pool(4), db.pool(2));
    let store = PgAccounts::new(account.clone(), favourites.clone());
    let mut conn = db.connection().await;
    conn.batch_execute(LEGACY_TABLES)
        .await
        .expect("the legacy tables");

    // present: found, on the favourites pool alone
    let (a0, f0) = (account.activity().counts(), favourites.activity().counts());
    let found = store
        .legacy_by_email("legacy.user@sraw11b.test")
        .await
        .expect("the legacy read")
        .expect("the legacy user");
    assert_eq!(found.name, "Legacy User");
    assert!(found.is_admin);
    assert_eq!(found.license_level, "Level360");
    assert_eq!(
        account.activity().counts().since(a0).statements,
        0,
        "the legacy read put a statement on the account pool"
    );
    assert!(
        favourites.activity().counts().since(f0).statements >= 1,
        "the legacy read ran on the favourites pool"
    );

    // an unknown e-mail: `None`, on the favourites pool alone
    let (a0, f0) = (account.activity().counts(), favourites.activity().counts());
    assert!(
        store
            .legacy_by_email("nobody@sraw11b.test")
            .await
            .expect("the legacy read")
            .is_none()
    );
    assert_eq!(account.activity().counts().since(a0).statements, 0);
    assert!(favourites.activity().counts().since(f0).statements >= 1);

    // the tables absent (a deployment that never had them): `None`, the same placement
    conn.batch_execute("DROP TABLE users; DROP TABLE customers")
        .await
        .expect("drop");
    let (a0, f0) = (account.activity().counts(), favourites.activity().counts());
    assert!(
        store
            .legacy_by_email("legacy.user@sraw11b.test")
            .await
            .expect("an undefined table is the old code's `None`")
            .is_none()
    );
    assert_eq!(account.activity().counts().since(a0).statements, 0);
    assert!(favourites.activity().counts().since(f0).statements >= 1);
    // and the connection that met the undefined table serves the next call (the transaction was rolled back, not left aborted)
    assert!(
        store
            .legacy_by_email("again@sraw11b.test")
            .await
            .expect("served")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_lookups_still_run_on_the_account_pool_alone() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (account, favourites) = (db.pool(4), db.pool(2));
    let store = PgAccounts::new(account.clone(), favourites.clone());
    let (a0, f0) = (account.activity().counts(), favourites.activity().counts());
    assert!(
        store
            .by_email("nobody@sraw11b.test")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .by_id(uuid::Uuid::new_v4())
            .await
            .expect("by id")
            .is_none()
    );
    assert!(account.activity().counts().since(a0).statements >= 2);
    assert_eq!(
        favourites.activity().counts().since(f0).statements,
        0,
        "a lookup put a statement on the favourites pool"
    );
}

/// The server cuts the legacy read at its own bound. The legacy `users` table is a VIEW that sleeps two seconds per row, the bound is 200 ms:
/// the read ends with the server's cancellation (SQLSTATE 57014), an error and not `None`, long before the sleep ends; the connection is
/// given back clean and serves the next call. (The bound is the adapter's [`PgAccounts::with_legacy_read_bound`]; the production figure is
/// five seconds.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_read_is_cut_by_the_server_at_its_own_bound_and_is_an_error_never_no_such_user()
{
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (account, favourites) = (db.pool(4), db.pool(1));
    let store = PgAccounts::new(account, favourites.clone())
        .with_legacy_read_bound(Duration::from_millis(200));
    let mut conn = db.connection().await;
    conn.batch_execute(
        "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
         INSERT INTO customers VALUES ('00000000-0000-4000-8000-000000000001', 'Total', NULL, false); \
         CREATE VIEW users AS SELECT '00000000-0000-4000-8000-0000000000a1'::uuid AS id, '00000000-0000-4000-8000-000000000001'::uuid AS customer_id, \
            'slow@sraw11b.test'::text AS email, 'h'::text AS password_hash, 'Slow'::text AS name, false AS is_platform_admin, now() AS created_at, \
            pg_sleep(2)::text AS slept",
    )
    .await
    .expect("the slow legacy view");
    // (`User` has no `Debug`: its password must never reach a log or a panic message)
    let Err(error) = store.legacy_by_email("slow@sraw11b.test").await else {
        panic!("a legacy read that outlasts its bound is an error, never `no such user`");
    };
    let text = error.to_string();
    assert!(
        text.contains("statement timeout") || text.contains("canceling statement"),
        "the server's own cancellation: {text}"
    );
    // the one connection of the pool is clean: with the view fast again, the same call is served by it
    conn.batch_execute("DROP VIEW users; CREATE VIEW users AS SELECT '00000000-0000-4000-8000-0000000000a1'::uuid AS id, '00000000-0000-4000-8000-000000000001'::uuid AS customer_id, 'slow@sraw11b.test'::text AS email, 'h'::text AS password_hash, 'Slow'::text AS name, false AS is_platform_admin, now() AS created_at")
        .await
        .expect("the view, fast");
    let found = store
        .legacy_by_email("slow@sraw11b.test")
        .await
        .expect("served by the same connection")
        .expect("found");
    assert_eq!(found.name, "Slow");
    assert_eq!(favourites.stats().size, 1, "no connection was lost");
}

/// Two legacy users of one e-mail (in two cases) are an error, as `query_opt` made them; the first sign-in is refused, nothing is chosen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_legacy_users_of_one_e_mail_are_an_error() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let store = PgAccounts::new(db.pool(4), db.pool(2));
    let mut conn = db.connection().await;
    conn.batch_execute(LEGACY_TABLES).await.expect("tables");
    conn.batch_execute(
        "INSERT INTO users VALUES ('00000000-0000-4000-8000-0000000000a2', '00000000-0000-4000-8000-000000000001', 'LEGACY.user@sraw11b.test', 'h', 'Twin', false, now())",
    )
    .await
    .expect("a twin");
    assert!(
        store
            .legacy_by_email("legacy.user@sraw11b.test")
            .await
            .is_err()
    );
}
