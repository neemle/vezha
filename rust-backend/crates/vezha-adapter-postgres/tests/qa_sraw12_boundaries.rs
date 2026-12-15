//! VEZHA-29 S-RAW-12 QA: the EDGES of the windows and instants on the real adapter, the cases the slice's contract suites only reach on a
//! used-up code or not at all (found by planting the edge into the adapter: `qa_sraw12_*` mutants D02 and its kin survived the contracts).
//!
//! * a code with guesses LEFT is refused at the very instant it expires (`expires_at > now`) and handed out one microsecond before;
//! * a send exactly one hour (one day) old is outside the hour (the day) window and one microsecond younger is inside it, for the address
//!   log and for the user log;
//! * the same edges through the whole unit: the answer that refuses carries the counts of the window the edge cut.
//!
//! Instants are the application's (`now` is a parameter of every call, as in the old statements); nothing here reads the database clock.

mod common;

use common::favorites_db::FavoritesDb;
use common::personal_db::{RealMailFixture, RealPersonalFixture};
use uuid::Uuid;
use vezha_adapter_postgres::{PgMailGuard, PgPersonalChannels};
use vezha_application::mail_guard::{MailGuard, SendDecision, SendKey};
use vezha_application::personal_channels::{NewPersonalChannel, PersonalChannels, VerifyAttempt};
use vezha_application::testing::{MailGuardFixture, PersonalFixture, mail_guard_base_instant};
use vezha_domain::datetime::{self, Timestamp};

/// `t` moved by `micros` microseconds.
fn micros(t: Timestamp, micros: i64) -> Timestamp {
    let total = i64::from(datetime::subsec_nanos(t)) + micros * 1_000;
    let secs = datetime::unix_secs(t) + total.div_euclid(1_000_000_000);
    let nanos = total.rem_euclid(1_000_000_000) as u32;
    datetime::from_unix(secs, nanos).expect("an instant")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_code_with_guesses_left_is_refused_at_its_expiry_instant() {
    let db = FavoritesDb::create().await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let store = PgPersonalChannels::new(db.pool(4));
    let user = fixture.user().await;
    let base = mail_guard_base_instant();
    let expires = datetime::plus_seconds(base, 600);
    let mut ids = Vec::new();
    for _ in 0..4 {
        let id = Uuid::new_v4();
        store
            .create_channel(
                &NewPersonalChannel {
                    id,
                    user_id: user,
                    channel_type: "Email".into(),
                    config_json: r#"{"email":"edge@vezha.test"}"#.into(),
                    display_name: None,
                    created_at: base,
                },
                100,
            )
            .await
            .expect("create");
        fixture.put_code(id, "424242", expires, 0).await;
        ids.push(id);
    }
    // at the instant: gone (the code has four guesses left)
    assert_eq!(
        store.take_verify_attempt(ids[0], expires, 5).await.unwrap(),
        VerifyAttempt::NoCode,
        "a code is expired AT its expiry instant, with guesses left"
    );
    assert_eq!(
        fixture.code(ids[0]).await.unwrap().attempts,
        0,
        "and nothing was counted"
    );
    // one microsecond later: gone
    assert_eq!(
        store
            .take_verify_attempt(ids[1], micros(expires, 1), 5)
            .await
            .unwrap(),
        VerifyAttempt::NoCode
    );
    // one microsecond before: handed out and counted
    assert_eq!(
        store
            .take_verify_attempt(ids[2], micros(expires, -1), 5)
            .await
            .unwrap(),
        VerifyAttempt::Compare("424242".into(), 1)
    );
    // a sub-microsecond part is cut to what the server stores (the old statement bound a microsecond timestamp): 999 ns before is the
    // same microsecond as the expiry instant
    assert_eq!(
        store
            .take_verify_attempt(
                ids[3],
                datetime::from_unix(datetime::unix_secs(expires) - 1, 999_999_999).unwrap(),
                5
            )
            .await
            .unwrap(),
        VerifyAttempt::Compare("424242".into(), 1),
        "999,999,999 ns of the second before the expiry is still before it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_send_exactly_an_hour_or_a_day_old_is_outside_its_window() {
    let db = FavoritesDb::create().await;
    let fixture = RealMailFixture::connect(db.url()).await;
    let store = PgMailGuard::new(db.pool(4));
    let now = datetime::plus_seconds(mail_guard_base_instant(), 100_000);
    let hour_ago = datetime::minus_seconds(now, 3_600);
    let day_ago = datetime::minus_seconds(now, 86_400);
    let user = fixture.user().await;
    for (label, key) in [
        ("address", SendKey::Address("1".repeat(64))),
        ("user", SendKey::User(user)),
    ] {
        // three sends, the oldest EXACTLY an hour old: two are in the hour, so a third send (cap 3) is admitted
        let key_hour = match &key {
            SendKey::Address(_) => SendKey::Address("2".repeat(64)),
            SendKey::User(_) => SendKey::User(fixture.user().await),
        };
        fixture
            .put_sends(
                &key_hour,
                vec![
                    hour_ago,
                    datetime::minus_seconds(now, 1_800),
                    datetime::minus_seconds(now, 60),
                ],
                datetime::minus_seconds(now, 60),
            )
            .await;
        assert_eq!(
            store.reserve_send(&key_hour, now, 3, 100).await.unwrap(),
            SendDecision::Reserved,
            "{label}: a send exactly one hour old is outside the hour"
        );
        // ... and one microsecond younger it is inside: the same log is refused
        let key_inside = match &key {
            SendKey::Address(_) => SendKey::Address("3".repeat(64)),
            SendKey::User(_) => SendKey::User(fixture.user().await),
        };
        fixture
            .put_sends(
                &key_inside,
                vec![
                    micros(hour_ago, 1),
                    datetime::minus_seconds(now, 1_800),
                    datetime::minus_seconds(now, 60),
                ],
                datetime::minus_seconds(now, 60),
            )
            .await;
        match store.reserve_send(&key_inside, now, 3, 100).await.unwrap() {
            SendDecision::Refused {
                hour_count,
                hour_oldest,
                ..
            } => {
                assert_eq!(
                    hour_count, 3,
                    "{label}: the send one microsecond inside counts"
                );
                assert_eq!(
                    hour_oldest,
                    Some(micros(hour_ago, 1)),
                    "{label}: and is the oldest"
                );
            }
            other => panic!("{label}: one microsecond inside the hour is counted: {other:?}"),
        }
        // the day: ten sends (cap 10), the oldest exactly a day old: outside, a send is admitted; a microsecond younger: refused
        let sends = |oldest: Timestamp| -> Vec<Timestamp> {
            let mut v = vec![oldest];
            v.extend((1..10).map(|n| datetime::minus_seconds(now, 7_200 + n)));
            v
        };
        let key_day = match &key {
            SendKey::Address(_) => SendKey::Address("4".repeat(64)),
            SendKey::User(_) => SendKey::User(fixture.user().await),
        };
        fixture
            .put_sends(
                &key_day,
                sends(day_ago),
                datetime::minus_seconds(now, 7_201),
            )
            .await;
        assert_eq!(
            store.reserve_send(&key_day, now, 100, 10).await.unwrap(),
            SendDecision::Reserved,
            "{label}: a send exactly one day old is outside the day"
        );
        let (stored, _) = fixture.sends(&key_day).await.unwrap();
        assert_eq!(
            stored.len(),
            10,
            "{label}: the day-old send slid out, the new one is in"
        );
        let key_day_in = match &key {
            SendKey::Address(_) => SendKey::Address("5".repeat(64)),
            SendKey::User(_) => SendKey::User(fixture.user().await),
        };
        fixture
            .put_sends(
                &key_day_in,
                sends(micros(day_ago, 1)),
                datetime::minus_seconds(now, 7_201),
            )
            .await;
        assert!(
            matches!(
                store.reserve_send(&key_day_in, now, 100, 10).await.unwrap(),
                SendDecision::Refused { day_count: 10, .. }
            ),
            "{label}: a send one microsecond inside the day counts"
        );
    }
}

/// The key has a row when the unit's insert finds it and none when its locked read looks (the housekeeping, or another unit's purge, took
/// it in between): the unit goes round again and inserts, so the send is RECORDED. Forced, not raced: another session holds the row, the
/// unit's insert does not wait for a row lock and does nothing, its locked read waits behind the holder; the holder deletes the row and
/// commits, and the read finds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_send_log_row_that_vanishes_under_the_unit_is_recorded_not_just_admitted() {
    use std::sync::Arc;
    use std::time::Duration;

    use diesel_async::SimpleAsyncConnection;

    let db = FavoritesDb::create().await;
    let fixture = RealMailFixture::connect(db.url()).await;
    let store = Arc::new(PgMailGuard::new(db.pool(4)));
    let t0 = mail_guard_base_instant();
    let key = SendKey::Address("9".repeat(64));
    fixture.put_sends(&key, vec![t0], t0).await;
    let mut holder = db.connection().await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM email_verification_sends WHERE address_hash = '{}' FOR UPDATE;",
            "9".repeat(64)
        ))
        .await
        .expect("the holder");
    let now = datetime::plus_seconds(t0, 60);
    let unit = {
        let store = store.clone();
        let key = key.clone();
        tokio::spawn(async move { store.reserve_send(&key, now, 3, 10).await })
    };
    // wait until the unit is blocked on the row (its locked read)
    let mut probe = db.connection().await;
    let mut blocked = false;
    for _ in 0..100 {
        use diesel::prelude::*;
        use diesel_async::RunQueryDsl;
        #[derive(QueryableByName)]
        struct Waiting {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            n: i64,
        }
        let waiting: Vec<Waiting> = diesel::sql_query(
            "SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .load(&mut probe)
        .await
        .expect("activity");
        if waiting[0].n > 0 {
            blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(blocked, "the unit waits for the row the holder has");
    holder
        .batch_execute(&format!(
            "DELETE FROM email_verification_sends WHERE address_hash = '{}'; COMMIT;",
            "9".repeat(64)
        ))
        .await
        .expect("the row goes");
    let decision = unit.await.expect("the unit").expect("an answer");
    assert_eq!(decision, SendDecision::Reserved);
    assert_eq!(
        fixture.sends(&key).await,
        Some((vec![now], now)),
        "an admitted send is a RECORDED send: the unit inserted the row again"
    );
}
