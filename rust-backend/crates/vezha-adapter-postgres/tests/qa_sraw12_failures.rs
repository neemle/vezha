//! VEZHA-29 S-RAW-12 QA: the failure modes the slice's contract did not drive (it drives a pool pointed at a dead port): every method of both
//! ports is an ERROR, never "no code" / "taken" / "locked" / "reserved", when
//!
//! * the pool is EXHAUSTED (both connections of the favourites class held elsewhere; the acquire bound runs out),
//! * a row the method needs is LOCKED by another session for longer than the lock bound (a write that cannot take its row is an error:
//!   the wait ends in the server's `lock_timeout`, the unit rolls back),
//! * a statement runs past the `statement_timeout` of the pool (a slow trigger on the table).
//!
//! In every case the stored state is as it was. Database tier.

mod common;

use std::time::Duration;

use common::favorites_db::FavoritesDb;
use common::personal_db::{RealMailFixture, RealPersonalFixture};
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::{PgMailGuard, PgPersonalChannels, PgPool};
use vezha_application::mail_guard::{MailGuard, SendKey};
use vezha_application::personal_channels::{
    DeadLetterRecord, NewPersonalChannel, PersonalChannels,
};
use vezha_application::testing::{MailGuardFixture, PersonalFixture, mail_guard_base_instant};
use vezha_domain::datetime::{self, Timestamp};

fn now() -> Timestamp {
    datetime::from_unix(time::OffsetDateTime::now_utc().unix_timestamp(), 0).expect("an instant")
}

fn email(id: Uuid, user: Uuid) -> NewPersonalChannel {
    NewPersonalChannel {
        id,
        user_id: user,
        channel_type: "Email".into(),
        config_json: r#"{"email":"qa@vezha.test"}"#.into(),
        display_name: None,
        created_at: now(),
    }
}

/// Every method of both ports against `store` / `mail`, each answer collected as `(name, is_err)`.
async fn every_method(
    store: &PgPersonalChannels,
    mail: &PgMailGuard,
    channel: Uuid,
    user: Uuid,
) -> Vec<(&'static str, bool)> {
    let t = now();
    let day = mail_guard_base_instant();
    let letter = DeadLetterRecord {
        incident_id: None,
        kind: "alert".into(),
        channel_type: "Email".into(),
        attempts: 3,
        error_class: "timeout".into(),
    };
    vec![
        (
            "create_channel",
            store
                .create_channel(&email(Uuid::new_v4(), user), 10)
                .await
                .is_err(),
        ),
        ("list_channels", store.list_channels(user).await.is_err()),
        ("find_channel", store.find_channel(channel).await.is_err()),
        ("channel_owner", store.channel_owner(channel).await.is_err()),
        (
            "rename_channel",
            store
                .rename_channel(channel, user, Some("x"))
                .await
                .is_err(),
        ),
        (
            "delete_channel",
            store.delete_channel(channel).await.is_err(),
        ),
        (
            "resend_guard_expiry",
            store.resend_guard_expiry(channel).await.is_err(),
        ),
        (
            "store_verification_code",
            store
                .store_verification_code(channel, "123456", datetime::plus_seconds(t, 600))
                .await
                .is_err(),
        ),
        (
            "take_verify_attempt",
            store.take_verify_attempt(channel, t, 5).await.is_err(),
        ),
        (
            "take_lifetime_attempt",
            store
                .take_lifetime_attempt(channel, t, datetime::plus_seconds(t, 86_400), 25)
                .await
                .is_err(),
        ),
        (
            "verify_channel",
            store.verify_channel(channel).await.is_err(),
        ),
        (
            "sweep_expired_telegram_links",
            store
                .sweep_expired_telegram_links(86_400, 100)
                .await
                .is_err(),
        ),
        (
            "store_telegram_link",
            store
                .store_telegram_link(Uuid::new_v4(), user, "hash", datetime::plus_seconds(t, 600))
                .await
                .is_err(),
        ),
        (
            "redeem_telegram_link",
            store
                .redeem_telegram_link(&["tok".to_string()], Uuid::new_v4(), r#"{"chat_id":"1"}"#)
                .await
                .is_err(),
        ),
        (
            "record_dead_letter",
            store
                .record_dead_letter(user, "{}", &letter, 1000)
                .await
                .is_err(),
        ),
        ("take_day_slot", mail.take_day_slot(day, 5).await.is_err()),
        ("purge_day_slots", mail.purge_day_slots(day).await.is_err()),
        (
            "release_day_slot",
            mail.release_day_slot(day).await.is_err(),
        ),
        (
            "reserve_send (address)",
            mail.reserve_send(&SendKey::Address("f".repeat(64)), day, 3, 10)
                .await
                .is_err(),
        ),
        (
            "reserve_send (user)",
            mail.reserve_send(&SendKey::User(user), day, 30, 30)
                .await
                .is_err(),
        ),
        (
            "purge_sends",
            mail.purge_sends(&SendKey::Address("f".repeat(64)), day)
                .await
                .is_err(),
        ),
        (
            "refund_user_send",
            mail.refund_user_send(user, day).await.is_err(),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_the_pool_exhausted_every_method_is_an_error() {
    let db = FavoritesDb::create().await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let user = fixture.user().await;
    let channel = Uuid::new_v4();
    PgPersonalChannels::new(db.pool(2))
        .create_channel(&email(channel, user), 10)
        .await
        .expect("seed");
    let mut config = db.config(2);
    config.acquire_timeout = Duration::from_millis(300);
    let pool = PgPool::build(&config).expect("a pool of two");
    let held = (
        pool.get().await.expect("the first connection"),
        pool.get().await.expect("the second connection"),
    );
    let store = PgPersonalChannels::new(pool.clone());
    let mail = PgMailGuard::new(pool.clone());
    let answers = tokio::time::timeout(
        Duration::from_secs(60),
        every_method(&store, &mail, channel, user),
    )
    .await
    .expect("every call ends at the acquire bound");
    drop(held);
    let ok: Vec<_> = answers.iter().filter(|(_, err)| !err).collect();
    assert!(
        ok.is_empty(),
        "a method answered with the pool exhausted: {ok:?}"
    );
    assert_eq!(answers.len(), 22);
    // and the pool works again once the connections are back
    assert!(store.find_channel(channel).await.expect("find").is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_row_another_session_holds_is_an_error_never_an_answer() {
    let db = FavoritesDb::create().await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let mail_fixture = RealMailFixture::connect(db.url()).await;
    let user = fixture.user().await;
    let channel = Uuid::new_v4();
    let t = now();
    // the production kind of pool: a server-side lock bound on every connection (the units set their own 5 s inside their transaction)
    let pool =
        PgPool::build(&db.config(8).with_lock_timeout(Duration::from_millis(600))).expect("a pool");
    let store = PgPersonalChannels::new(pool.clone());
    store
        .create_channel(&email(channel, user), 10)
        .await
        .expect("seed");
    fixture
        .put_code(channel, "424242", datetime::plus_seconds(t, 600), 0)
        .await;
    fixture.put_link(user, "held-token", 600, false).await;
    let day = mail_guard_base_instant();
    let address = SendKey::Address("a".repeat(64));
    let by_user = SendKey::User(user);
    mail_fixture.put_day(day, 1).await;
    mail_fixture.put_sends(&address, vec![day], day).await;
    mail_fixture.put_sends(&by_user, vec![day], day).await;
    let mail = PgMailGuard::new(pool.clone());
    // another session takes every row the methods need and keeps them
    let mut holder = db.connection().await;
    holder
        .batch_execute(&format!(
            "BEGIN; \
             SELECT 1 FROM notification_channels WHERE id = '{channel}' FOR UPDATE; \
             SELECT 1 FROM otps WHERE subject_id = '{channel}' FOR UPDATE; \
             SELECT 1 FROM telegram_link_tokens WHERE token = 'held-token' FOR UPDATE; \
             SELECT 1 FROM email_verification_daily_total FOR UPDATE; \
             SELECT 1 FROM email_verification_sends FOR UPDATE; \
             SELECT 1 FROM email_verification_user_sends FOR UPDATE;"
        ))
        .await
        .expect("the holder");
    let started = std::time::Instant::now();
    let held_token = ["held-token".to_string()];
    let answers = tokio::join!(
        store.take_verify_attempt(channel, t, 5),
        store.take_lifetime_attempt(channel, t, datetime::plus_seconds(t, 86_400), 25),
        store.rename_channel(channel, user, Some("held")),
        store.redeem_telegram_link(&held_token, Uuid::new_v4(), "{}"),
        mail.take_day_slot(day, 5),
        mail.reserve_send(&address, datetime::plus_seconds(day, 5), 3, 10),
        mail.reserve_send(&by_user, datetime::plus_seconds(day, 5), 30, 30),
    );
    eprintln!(
        "locked rows: every answer came after {:?}",
        started.elapsed()
    );
    let verdicts = [
        ("take_verify_attempt", answers.0.is_err()),
        ("take_lifetime_attempt", answers.1.is_err()),
        ("rename_channel", answers.2.is_err()),
        ("redeem_telegram_link", answers.3.is_err()),
        ("take_day_slot", answers.4.is_err()),
        ("reserve_send (address)", answers.5.is_err()),
        ("reserve_send (user)", answers.6.is_err()),
    ];
    let answered: Vec<_> = verdicts.iter().filter(|(_, err)| !err).collect();
    holder.batch_execute("ROLLBACK").await.expect("release");
    assert!(
        answered.is_empty(),
        "these answered although the row they need was held by another session: {answered:?}"
    );
    // the state is as it was
    assert_eq!(fixture.code(channel).await.unwrap().attempts, 0);
    assert_eq!(fixture.channel(channel).await.unwrap().failures, 0);
    assert_eq!(mail_fixture.day_total(day).await, Some(1));
    assert_eq!(mail_fixture.sends(&address).await, Some((vec![day], day)));
    assert!(fixture.links().await.iter().all(|l| !l.used));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_statement_past_the_statement_timeout_is_an_error_and_changes_nothing() {
    let db = FavoritesDb::create().await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let mail_fixture = RealMailFixture::connect(db.url()).await;
    let user = fixture.user().await;
    let channel = Uuid::new_v4();
    let t = now();
    PgPersonalChannels::new(db.pool(2))
        .create_channel(&email(channel, user), 10)
        .await
        .expect("seed");
    fixture
        .put_code(channel, "424242", datetime::plus_seconds(t, 600), 0)
        .await;
    let day = mail_guard_base_instant();
    // a pool whose statements may run 100 ms, on tables whose writes are slow (a trigger that sleeps 400 ms)
    let config = db
        .config(4)
        .with_statement_timeout(Duration::from_millis(100));
    let pool = PgPool::build(&config).expect("a pool");
    let store = PgPersonalChannels::new(pool.clone());
    let mail = PgMailGuard::new(pool.clone());
    let mut probe = db.connection().await;
    probe
        .batch_execute(
            "CREATE FUNCTION qa_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.4); RETURN NEW; END $$; \
             CREATE TRIGGER qa_slow_otps BEFORE UPDATE ON otps FOR EACH ROW EXECUTE FUNCTION qa_slow(); \
             CREATE TRIGGER qa_slow_nc BEFORE UPDATE ON notification_channels FOR EACH ROW EXECUTE FUNCTION qa_slow(); \
             CREATE TRIGGER qa_slow_day BEFORE INSERT OR UPDATE ON email_verification_daily_total FOR EACH ROW EXECUTE FUNCTION qa_slow();",
        )
        .await
        .expect("plant");
    let answers = (
        store.take_verify_attempt(channel, t, 5).await.is_err(),
        store
            .take_lifetime_attempt(channel, t, datetime::plus_seconds(t, 86_400), 25)
            .await
            .is_err(),
        store
            .rename_channel(channel, user, Some("slow"))
            .await
            .is_err(),
        mail.take_day_slot(day, 5).await.is_err(),
    );
    assert_eq!(
        answers,
        (true, true, true, true),
        "a statement cut by the bound is an error"
    );
    assert_eq!(fixture.code(channel).await.unwrap().attempts, 0);
    assert_eq!(fixture.channel(channel).await.unwrap().failures, 0);
    assert_eq!(mail_fixture.day_total(day).await, None);
}
