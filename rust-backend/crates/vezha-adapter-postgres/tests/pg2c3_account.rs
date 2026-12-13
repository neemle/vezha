//! VEZHA-35 PG2c-3, the account read of the Postgres adapter off a real server (database tier).
//!
//! * `the_account_read_equals_the_statement_it_replaced_on_every_combination_of_marks`: the old statement of `owner_standing::read_user` is
//!   copied VERBATIM and run through raw SQL on the same rows as the adapter's DSL, for every combination of the three marks and the
//!   stored admin flag (16 accounts) and for ids that name no account: the adapter's standing is the one the old statement and the domain's
//!   classification give.
//! * `an_account_read_behind_a_table_lock_ends_at_the_lock_timeout_as_lock_not_available`: the directory pool's `lock_timeout` ends a read
//!   of `app_users` behind a lock in about the bound, as the port's `LockNotAvailable` (the caller refuses the request with the family's
//!   503), never as an account that is live.
//! * `a_timestamp_the_domain_cannot_hold_is_a_failure_of_the_read_never_a_standing`: a mark the domain's `Timestamp` cannot hold
//!   (`infinity`) is an `Internal` failure, not a guessed standing (the old statement panicked on it).
//! * `a_cancelled_account_read_never_leaves_its_answer_to_the_next_call`: the pool has ONE connection and a crowd of reads is dropped half
//!   way; every read run to its end answers for ITS OWN account.

mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::sql_types::{Bool, Nullable, Timestamptz, Uuid as SqlUuid};
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::testing::{AccessFixture, ClusterFixture};
use vezha_application::{ClusterAccess, RepoError};
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::datetime;

#[derive(diesel::QueryableByName)]
struct OldRow {
    #[diesel(sql_type = Nullable<SqlUuid>)]
    owner_row_id: Option<Uuid>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    owner_blocked_at: Option<time::OffsetDateTime>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    owner_deleted_at: Option<time::OffsetDateTime>,
    #[diesel(sql_type = Nullable<Bool>)]
    owner_platform_paused: Option<bool>,
    #[diesel(sql_type = Nullable<Bool>)]
    owner_is_admin: Option<bool>,
}

/// `owner_standing::read_user` of the old code, verbatim (the statement and `standing_of`).
async fn old_standing(conn: &mut diesel_async::AsyncPgConnection, user: Uuid) -> OwnerStanding {
    let rows: Vec<OldRow> = diesel::sql_query(
        "SELECT u.id AS owner_row_id, u.blocked_at AS owner_blocked_at, \
         u.deleted_at AS owner_deleted_at, u.platform_paused AS owner_platform_paused, \
         u.is_admin AS owner_is_admin FROM app_users u WHERE u.id = $1",
    )
    .bind::<SqlUuid, _>(user)
    .load(conn)
    .await
    .expect("the old statement");
    let ts = |at: Option<time::OffsetDateTime>| {
        at.map(|at| datetime::from_unix(at.unix_timestamp(), at.nanosecond()).expect("a timestamp"))
    };
    match rows.first() {
        Some(row) => OwnerStanding {
            state: OwnerState::classify(
                row.owner_row_id.is_some(),
                ts(row.owner_deleted_at),
                ts(row.owner_blocked_at),
                row.owner_platform_paused.unwrap_or(false),
            ),
            is_admin: row.owner_is_admin.unwrap_or(false),
        },
        None => OwnerStanding {
            state: OwnerState::Missing,
            is_admin: false,
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_account_read_equals_the_statement_it_replaced_on_every_combination_of_marks() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(4);
    let mut conn = db.connection().await;
    let mut seen = std::collections::BTreeSet::new();
    for bits in 0..16u8 {
        let user = ClusterFixture::user(&fixture).await;
        let (deleted, blocked, paused, admin) =
            (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
        AccessFixture::set_marks(&fixture, user, deleted, blocked, paused).await;
        AccessFixture::set_stored_admin(&fixture, user, admin).await;
        let old = old_standing(&mut conn, user).await;
        let now = access.account_standing(user).await.expect("a read");
        assert_eq!(
            now,
            Some(old),
            "deleted {deleted} blocked {blocked} paused {paused} admin {admin}"
        );
        seen.insert(format!("{:?}/{}", old.state, old.is_admin));
    }
    // every state the rule has for an account that exists, with and without the admin flag, was met
    assert_eq!(seen.len(), 8, "{seen:?}");
    for none in [Uuid::new_v4(), Uuid::nil()] {
        let old = old_standing(&mut conn, none).await;
        assert_eq!(old.state, OwnerState::Missing);
        assert_eq!(
            access.account_standing(none).await,
            Ok(None),
            "no account is None"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_account_read_behind_a_table_lock_ends_at_the_lock_timeout_as_lock_not_available() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let user = ClusterFixture::user(&fixture).await;
    let bounded = vezha_adapter_postgres::PgClusterAccess::new(
        vezha_adapter_postgres::PgPool::build(
            &db.config(2)
                .with_statement_timeout(Duration::from_secs(20))
                .with_lock_timeout(Duration::from_millis(500)),
        )
        .unwrap(),
    );
    // warm: the connections exist before the lock
    assert!(bounded.account_standing(user).await.unwrap().is_some());
    let mut locker = db.connection().await;
    locker
        .batch_execute("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let asked = std::time::Instant::now();
    let answer = bounded.account_standing(user).await;
    let took = asked.elapsed();
    assert_eq!(
        answer,
        Err(RepoError::LockNotAvailable),
        "the lock class (the caller refuses the request), after {took:?}"
    );
    assert!(
        took >= Duration::from_millis(400) && took < Duration::from_secs(5),
        "the lock bound is 0.5 s: {took:?}"
    );
    locker.batch_execute("ROLLBACK").await.unwrap();
    assert!(bounded.account_standing(user).await.unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_timestamp_the_domain_cannot_hold_is_a_failure_of_the_read_never_a_standing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(2);
    let user = ClusterFixture::user(&fixture).await;
    let mut conn = db.connection().await;
    for mark in ["deleted_at", "blocked_at"] {
        conn.batch_execute(&format!(
            "UPDATE app_users SET {mark} = 'infinity' WHERE id = '{user}'"
        ))
        .await
        .unwrap();
        let answer = access.account_standing(user).await;
        assert!(
            matches!(&answer, Err(RepoError::Internal(_))),
            "{mark} = infinity is an Internal failure of the read, never a standing: {answer:?}"
        );
        conn.batch_execute(&format!(
            "UPDATE app_users SET {mark} = NULL WHERE id = '{user}'"
        ))
        .await
        .unwrap();
        assert_eq!(
            access
                .account_standing(user)
                .await
                .map(|a| a.map(|a| a.state)),
            Ok(Some(OwnerState::Active))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cancelled_account_read_never_leaves_its_answer_to_the_next_call() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    // eight accounts, each with a distinct standing
    let mut world = Vec::new();
    for bits in 0..8u8 {
        let user = ClusterFixture::user(&fixture).await;
        AccessFixture::set_marks(&fixture, user, bits & 1 != 0, bits & 2 != 0, bits & 4 != 0).await;
        AccessFixture::set_stored_admin(&fixture, user, bits % 3 == 0).await;
        world.push(user);
    }
    let mut expected = Vec::new();
    {
        let reference = db.access(2);
        for &user in &world {
            expected.push(reference.account_standing(user).await.unwrap());
        }
    }
    // ONE connection: every dropped call leaves it to the next
    let access = db.access(1);
    let mut state = 0xC0FF_EE00_1234_5678u64;
    let mut next = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let (mut cancelled, mut completed) = (0usize, 0usize);
    for round in 0..400usize {
        let victim = world[(next() % world.len() as u64) as usize];
        let cut = Duration::from_micros(next() % 4000);
        match tokio::time::timeout(cut, access.account_standing(victim)).await {
            Ok(_) => completed += 1,
            Err(_) => cancelled += 1,
        }
        let asked = (next() % world.len() as u64) as usize;
        assert_eq!(
            access.account_standing(world[asked]).await.unwrap(),
            expected[asked],
            "round {round}: the read that follows a cancelled one answers for its own account"
        );
    }
    eprintln!("pg2c3 account cancel storm: {cancelled} cancelled, {completed} completed");
    assert!(
        cancelled > 0,
        "the storm cancelled calls ({cancelled} of 400)"
    );
}
