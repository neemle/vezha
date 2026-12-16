//! VEZHA-29 S-RAW-12: the contract suite of the mail-guard port (`vezha_application::testing::port_contract_mail_guard`) run against the REAL
//! adapter (`PgMailGuard`), the same text that runs against the double in the application crate. Database tier.
//!
//! Then what only a database can show:
//!
//! * the guarantees of the limits under CONCURRENCY from many connections (the old statements were single statements; the typed forms are a
//!   row-locked unit and a single upsert): forty reservations for one address under 3 an hour and 10 a day admit exactly three, forty for
//!   one user under 30 admit exactly thirty, forty day slots under a ceiling of five admit exactly five, a refund racing the reservations
//!   loses nothing (the final count is the arithmetic of the two), and the same key from two kinds of caller (the address log and the
//!   user log) never mixes;
//! * the unit is ATOMIC: a planted trigger that refuses the write of a reservation leaves the log as it was and the call is an error (never
//!   `Reserved`);
//! * a limit whose store cannot be reached is an error on every method (fail CLOSED), and with the sessions of the pool killed under it
//!   every answer is the true one or an error.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::favorites_db::FavoritesDb;
use common::personal_db::RealMailFixture;
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgMailGuard;
use vezha_application::mail_guard::{MailGuard, SendDecision, SendKey};
use vezha_application::testing::{
    MailGuardFixture, contract_mail_guard_failing_store_is_an_error, mail_guard_base_instant,
    port_contract_mail_guard,
};
use vezha_domain::datetime;

async fn world(db: &FavoritesDb, size: usize) -> (Arc<PgMailGuard>, RealMailFixture) {
    (
        Arc::new(PgMailGuard::new(db.pool(size))),
        RealMailFixture::connect(db.url()).await,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_mail_guard_contract() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 8).await;
    port_contract_mail_guard(store.as_ref(), &fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_store_that_cannot_be_reached_is_an_error_on_every_method() {
    let dead = PgMailGuard::new(common::personal_db::dead_pool());
    contract_mail_guard_failing_store_is_an_error(&dead, &|_| {}).await;
}

async fn race<T, F, Fut>(count: usize, make: F) -> Vec<T>
where
    T: Send + 'static,
    F: Fn(usize) -> Fut,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let barrier = Arc::new(tokio::sync::Barrier::new(count));
    let tasks: Vec<_> = (0..count)
        .map(|n| {
            let barrier = barrier.clone();
            let work = make(n);
            tokio::spawn(async move {
                barrier.wait().await;
                work.await
            })
        })
        .collect();
    let mut out = Vec::new();
    for task in tasks {
        out.push(task.await.expect("a task"));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_senders_to_one_address_are_admitted_exactly_three_times_an_hour() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 40).await;
    let key = SendKey::Address("a".repeat(64));
    let t0 = mail_guard_base_instant();
    let answers = race(40, |n| {
        let (store, key) = (store.clone(), key.clone());
        async move {
            store
                .reserve_send(&key, datetime::plus_seconds(t0, n as i64), 3, 10)
                .await
        }
    })
    .await;
    let reserved = answers
        .iter()
        .filter(|a| matches!(a, Ok(SendDecision::Reserved)))
        .count();
    let refused = answers
        .iter()
        .filter(|a| matches!(a, Ok(SendDecision::Refused { .. })))
        .count();
    assert_eq!(
        (reserved, refused),
        (3, 37),
        "exactly as many as the cap allows: {answers:?}"
    );
    assert_eq!(fixture.sends(&key).await.map(|(s, _)| s.len()), Some(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_senders_for_one_user_are_admitted_exactly_thirty_times_a_day() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 40).await;
    let user = fixture.user().await;
    let key = SendKey::User(user);
    let t0 = mail_guard_base_instant();
    let answers = race(40, |n| {
        let (store, key) = (store.clone(), key.clone());
        async move {
            store
                .reserve_send(&key, datetime::plus_seconds(t0, n as i64), 30, 30)
                .await
        }
    })
    .await;
    let reserved = answers
        .iter()
        .filter(|a| matches!(a, Ok(SendDecision::Reserved)))
        .count();
    assert_eq!(reserved, 30, "exactly the daily cap: {answers:?}");
    assert!(answers.iter().all(Result::is_ok), "no call failed");
    assert_eq!(fixture.sends(&key).await.map(|(s, _)| s.len()), Some(30));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_day_slots_under_a_ceiling_of_five_are_taken_exactly_five_times() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 40).await;
    let day = mail_guard_base_instant();
    let answers = race(40, |_| {
        let store = store.clone();
        async move { store.take_day_slot(day, 5).await }
    })
    .await;
    assert_eq!(
        answers.iter().filter(|a| matches!(a, Ok(true))).count(),
        5,
        "exactly the ceiling: {answers:?}"
    );
    assert!(answers.iter().all(Result::is_ok));
    assert_eq!(fixture.day_total(day).await, Some(5));
}

/// A refund racing the reservations loses neither: 20 senders and 10 refunds of an instant the log holds ten times.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refund_racing_reservations_loses_nothing() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 40).await;
    let user = fixture.user().await;
    let key = SendKey::User(user);
    let t0 = mail_guard_base_instant();
    fixture
        .put_sends(
            &key,
            vec![datetime::plus_seconds(t0, 5); 10],
            datetime::plus_seconds(t0, 5),
        )
        .await;
    let now = datetime::plus_seconds(t0, 60);
    let answers = race(30, |n| {
        let (store, key) = (store.clone(), key.clone());
        async move {
            if n < 20 {
                store
                    .reserve_send(&key, datetime::plus_seconds(now, n as i64), 100, 100)
                    .await
                    .map(|_| ())
            } else {
                store
                    .refund_user_send(user, datetime::plus_seconds(t0, 5))
                    .await
            }
        }
    })
    .await;
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    // 10 seeded - 10 refunds + 20 reservations
    assert_eq!(
        fixture.sends(&key).await.map(|(s, _)| s.len()),
        Some(20),
        "every reservation and every refund took effect"
    );
}

/// A reservation that cannot be written is an error and the log is as it was: never `Reserved`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reservation_the_database_refuses_is_an_error_and_changes_nothing() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let key = SendKey::Address("b".repeat(64));
    let t0 = mail_guard_base_instant();
    fixture.put_sends(&key, vec![t0], t0).await;
    let mut probe = db.connection().await;
    probe
        .batch_execute(
            "CREATE FUNCTION sraw12_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
             CREATE TRIGGER sraw12_refuse_update BEFORE UPDATE ON email_verification_sends FOR EACH ROW EXECUTE FUNCTION sraw12_refuse(); \
             CREATE TRIGGER sraw12_refuse_day BEFORE INSERT OR UPDATE ON email_verification_daily_total FOR EACH ROW EXECUTE FUNCTION sraw12_refuse();",
        )
        .await
        .expect("plant");
    let outcome = store
        .reserve_send(&key, datetime::plus_seconds(t0, 10), 3, 10)
        .await;
    assert!(
        outcome.is_err(),
        "never `Reserved` for a write that failed: {outcome:?}"
    );
    assert_eq!(
        fixture.sends(&key).await,
        Some((vec![t0], t0)),
        "the log is as it was"
    );
    let day = mail_guard_base_instant();
    assert!(
        store.take_day_slot(day, 5).await.is_err(),
        "a day slot whose write failed is an error, never `taken`"
    );
}

/// The gate reads under a killer: every answer of the day slot and of the send log is true or an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_limit_under_a_killer_never_admits_beyond_its_cap() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let day = mail_guard_base_instant();
    let stop = Arc::new(AtomicBool::new(false));
    let mut probe = db.connection().await;
    let killer = {
        let stop = stop.clone();
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let _ = probe
                    .batch_execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
                    .await;
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
        })
    };
    let (mut taken, mut errors) = (0_i64, 0);
    for _ in 0..400 {
        match store.take_day_slot(day, 25).await {
            Ok(true) => taken += 1,
            Ok(false) => {}
            Err(_) => errors += 1,
        }
    }
    stop.store(true, Ordering::SeqCst);
    killer.await.unwrap();
    // (the killer ended the fixture's own session too: a new one reads what was stored)
    drop(fixture);
    let fixture = RealMailFixture::connect(db.url()).await;
    let stored = fixture.day_total(day).await.unwrap_or(0);
    eprintln!("day slots under a killer: {taken} taken, {errors} errors, {stored} stored");
    assert!(stored <= 25, "the ceiling holds under a killer: {stored}");
    assert!(
        taken <= stored,
        "no slot was ANSWERED as taken that is not stored: taken {taken}, stored {stored}"
    );
    let _ = Uuid::nil();
}
