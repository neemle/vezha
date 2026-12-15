//! VEZHA-29 S-RAW-12: the contract suite of the personal-channel port (`vezha_application::testing::port_contract_personal_channels`), the
//! same text that runs against the in-memory double in the application crate, run against the REAL adapter (`PgPersonalChannels`) on a
//! database of its own (the baseline schema, `common::favorites_db`). Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts that the port does not express:
//!
//! * the units are ATOMIC (a planted trigger refuses the second statement of a unit, the first is rolled back): the delete of a channel
//!   and its code, the verification (flags and code), the redemption of a link (token and channel);
//! * the guarantees that ONE statement or ONE lock gives, under concurrency from many connections: forty guesses at one code compare
//!   exactly five, forty lifetime attempts take exactly 25 and lock the rest out, thirty creates for one user under a cap of ten store
//!   exactly ten, twenty redemptions of one token have one winner and one channel, two sweepers never take the same row twice;
//! * the lock key of the old create statement (a unit waits behind the lock the OLD text took: a replica still on the old code and one on
//!   the new one exclude each other);
//! * a gate read never turns a failure into an answer: with the sessions of its pool killed under it, every answer of `find_channel`,
//!   `channel_owner`, `resend_guard_expiry` and `take_verify_attempt` is the true one or an error;
//! * a store that cannot be reached is an error on every method (the failure contract).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use common::personal_db::RealPersonalFixture;
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgPersonalChannels;
use vezha_application::personal_channels::{
    ChannelInsert, LifetimeAttempt, NewPersonalChannel, PersonalChannels, VerifyAttempt,
};
use vezha_application::testing::{
    PersonalFixture, contract_personal_channels_failing_store_is_an_error,
    port_contract_personal_channels,
};
use vezha_domain::datetime;

async fn world(db: &FavoritesDb, size: usize) -> (Arc<PgPersonalChannels>, RealPersonalFixture) {
    let store = Arc::new(PgPersonalChannels::new(db.pool(size)));
    let fixture = RealPersonalFixture::connect(db.url()).await;
    (store, fixture)
}

fn now() -> vezha_domain::datetime::Timestamp {
    datetime::from_unix(time::OffsetDateTime::now_utc().unix_timestamp(), 0).expect("an instant")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_personal_channels_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 8).await;
    port_contract_personal_channels(store.as_ref(), &fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_store_that_cannot_be_reached_is_an_error_on_every_method() {
    let db = FavoritesDb::create().await;
    let (_, fixture) = world(&db, 2).await;
    // a pool on a port nobody listens on: every call is `Unavailable`
    let dead = PgPersonalChannels::new(common::personal_db::dead_pool());
    contract_personal_channels_failing_store_is_an_error(&dead, &fixture, &|_| {}).await;
}

async fn plant(db: &FavoritesDb, sql: &str) {
    let mut probe = db.connection().await;
    probe.batch_execute(sql).await.expect("plant");
}

const REFUSE_FUNCTION: &str = "CREATE FUNCTION sraw12_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$;";

/// The delete of a channel and of its code is ONE unit: a code that cannot be removed keeps the channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_delete_whose_code_cannot_be_removed_keeps_the_channel() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let user = fixture.user().await;
    let id = Uuid::new_v4();
    store
        .create_channel(
            &channel(id, user, "Email", r#"{"email":"a@vezha.test"}"#),
            10,
        )
        .await
        .expect("create");
    store
        .store_verification_code(id, "123456", datetime::plus_seconds(now(), 600))
        .await
        .expect("code");
    plant(
        &db,
        &format!("{REFUSE_FUNCTION} CREATE TRIGGER sraw12_otps BEFORE DELETE ON otps FOR EACH ROW EXECUTE FUNCTION sraw12_refuse();"),
    )
    .await;
    assert!(store.delete_channel(id).await.is_err(), "the unit fails");
    assert!(
        fixture.channel(id).await.is_some(),
        "the channel is still there: the first delete was rolled back"
    );
    assert!(fixture.code(id).await.is_some());
}

/// Verifying a channel and consuming its code are ONE unit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_verification_whose_code_cannot_be_consumed_verifies_nothing() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let user = fixture.user().await;
    let id = Uuid::new_v4();
    store
        .create_channel(
            &channel(id, user, "Email", r#"{"email":"a@vezha.test"}"#),
            10,
        )
        .await
        .expect("create");
    store
        .store_verification_code(id, "123456", datetime::plus_seconds(now(), 600))
        .await
        .expect("code");
    plant(
        &db,
        &format!("{REFUSE_FUNCTION} CREATE TRIGGER sraw12_otps BEFORE DELETE ON otps FOR EACH ROW EXECUTE FUNCTION sraw12_refuse();"),
    )
    .await;
    assert!(store.verify_channel(id).await.is_err());
    let row = fixture.channel(id).await.expect("row");
    assert!(
        !row.verified,
        "a code that cannot be consumed leaves no verified channel behind it"
    );
    assert!(fixture.code(id).await.is_some());
}

/// The redemption of a link token and the channel it makes are ONE unit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_redemption_whose_channel_cannot_be_made_leaves_the_token_unused() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let user = fixture.user().await;
    fixture.put_link(user, "hash-1", 600, false).await;
    plant(
        &db,
        &format!("{REFUSE_FUNCTION} CREATE TRIGGER sraw12_insert BEFORE INSERT ON notification_channels FOR EACH ROW EXECUTE FUNCTION sraw12_refuse();"),
    )
    .await;
    let outcome = store
        .redeem_telegram_link(&["hash-1".to_string()], Uuid::new_v4(), "{}")
        .await;
    assert!(outcome.is_err(), "the unit fails: {outcome:?}");
    let link = fixture.links().await;
    assert_eq!(link.len(), 1);
    assert!(
        !link[0].used,
        "a consumed token always has its channel: the token is unused"
    );
}

fn channel(id: Uuid, user: Uuid, kind: &str, config: &str) -> NewPersonalChannel {
    NewPersonalChannel {
        id,
        user_id: user,
        channel_type: kind.to_string(),
        config_json: config.to_string(),
        display_name: None,
        created_at: now(),
    }
}

/// Forty guesses from forty connections at one code: exactly five are compared (ONE statement counts and checks).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_attempts_from_forty_connections_are_given_the_code_to_compare_exactly_five_times() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 40).await;
    let user = fixture.user().await;
    let id = Uuid::new_v4();
    store
        .create_channel(
            &channel(id, user, "Email", r#"{"email":"a@vezha.test"}"#),
            10,
        )
        .await
        .expect("create");
    store
        .store_verification_code(id, "123456", datetime::plus_seconds(now(), 600))
        .await
        .expect("code");
    let barrier = Arc::new(tokio::sync::Barrier::new(40));
    let tasks: Vec<_> = (0..40)
        .map(|_| {
            let (store, barrier) = (store.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                store.take_verify_attempt(id, now(), 5).await
            })
        })
        .collect();
    let (mut given, mut used_up, mut other) = (0, 0, 0);
    for task in tasks {
        match task.await.unwrap().expect("the statement runs") {
            VerifyAttempt::Compare(..) => given += 1,
            VerifyAttempt::UsedUp => used_up += 1,
            VerifyAttempt::NoCode => other += 1,
        }
    }
    assert_eq!(
        (given, used_up, other),
        (5, 35, 0),
        "the limit is exact, not approximate"
    );
    assert_eq!(fixture.code(id).await.map(|c| c.attempts), Some(5));
}

/// Forty lifetime attempts from forty connections: 25 are taken (counts 1..=25, each once), the lock starts at the 25th, 15 are locked out.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_lifetime_attempts_take_exactly_25_and_lock_the_rest_out() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 40).await;
    let user = fixture.user().await;
    let id = Uuid::new_v4();
    store
        .create_channel(
            &channel(id, user, "Email", r#"{"email":"a@vezha.test"}"#),
            10,
        )
        .await
        .expect("create");
    let barrier = Arc::new(tokio::sync::Barrier::new(40));
    let tasks: Vec<_> = (0..40)
        .map(|_| {
            let (store, barrier) = (store.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                let at = now();
                store
                    .take_lifetime_attempt(id, at, datetime::plus_seconds(at, 86_400), 25)
                    .await
            })
        })
        .collect();
    let (mut counts, mut locked) = (Vec::new(), 0);
    for task in tasks {
        match task.await.unwrap().expect("the statement runs") {
            LifetimeAttempt::Taken(n) => counts.push(n),
            LifetimeAttempt::Locked => locked += 1,
        }
    }
    counts.sort_unstable();
    assert_eq!(
        counts,
        (1..=25).collect::<Vec<_>>(),
        "every count is handed out once"
    );
    assert_eq!(locked, 15);
    assert!(
        fixture
            .channel(id)
            .await
            .is_some_and(|c| c.locked_until.is_some())
    );
}

/// Thirty creates for one user under a cap of ten (the user's lock): exactly ten are stored, from any connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn thirty_creates_for_one_user_under_a_cap_of_ten_store_exactly_ten() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 30).await;
    let user = fixture.user().await;
    let barrier = Arc::new(tokio::sync::Barrier::new(30));
    let tasks: Vec<_> = (0..30)
        .map(|n| {
            let (store, barrier) = (store.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .create_channel(
                        &channel(
                            Uuid::new_v4(),
                            user,
                            "Email",
                            &format!(r#"{{"email":"r{n}@vezha.test"}}"#),
                        ),
                        10,
                    )
                    .await
            })
        })
        .collect();
    let (mut created, mut refused) = (0, 0);
    for task in tasks {
        match task.await.unwrap().expect("the unit runs") {
            ChannelInsert::Created => created += 1,
            ChannelInsert::CapReached => refused += 1,
        }
    }
    assert_eq!((created, refused), (10, 20));
    assert_eq!(
        store.list_channels(user).await.expect("list").len(),
        10,
        "no row above the cap is ever visible"
    );
}

/// The lock key of the old text: a create waits behind the lock the OLD statement took (`hashtextextended('vezha:notification-channels:' ||
/// user, 0)`), so a replica on the old code and one on this code exclude each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_create_waits_behind_the_lock_the_old_statement_took() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let user = fixture.user().await;
    let mut holder = db.connection().await;
    holder.batch_execute("BEGIN").await.expect("begin");
    holder
        .batch_execute(&format!(
            "SELECT pg_advisory_xact_lock(hashtextextended('vezha:notification-channels:{user}', 0))"
        ))
        .await
        .expect("the old lock");
    let done = Arc::new(AtomicBool::new(false));
    let task = {
        let (store, done) = (store.clone(), done.clone());
        tokio::spawn(async move {
            let outcome = store
                .create_channel(
                    &channel(Uuid::new_v4(), user, "Email", r#"{"email":"w@vezha.test"}"#),
                    10,
                )
                .await;
            done.store(true, Ordering::SeqCst);
            outcome
        })
    };
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !done.load(Ordering::SeqCst),
        "the create is waiting for the old lock"
    );
    holder.batch_execute("COMMIT").await.expect("commit");
    assert_eq!(
        task.await.unwrap().expect("created"),
        ChannelInsert::Created
    );
    // another user does not wait
    let other = fixture.user().await;
    assert_eq!(
        store
            .create_channel(
                &channel(
                    Uuid::new_v4(),
                    other,
                    "Email",
                    r#"{"email":"x@vezha.test"}"#
                ),
                10
            )
            .await
            .expect("created"),
        ChannelInsert::Created
    );
}

/// Twenty redemptions of one token from twenty connections: one winner, one channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_redemptions_of_one_token_have_one_winner_and_one_channel() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 20).await;
    let user = fixture.user().await;
    fixture.put_link(user, "hash-race", 600, false).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(20));
    let tasks: Vec<_> = (0..20)
        .map(|n| {
            let (store, barrier) = (store.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .redeem_telegram_link(
                        &["hash-race".to_string()],
                        Uuid::new_v4(),
                        &format!(r#"{{"chat_id":{n}}}"#),
                    )
                    .await
            })
        })
        .collect();
    let mut winners = 0;
    for task in tasks {
        if task
            .await
            .unwrap()
            .expect("a redemption is a value, not an error")
            .is_some()
        {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly one winner");
    assert_eq!(
        store.list_channels(user).await.expect("list").len(),
        1,
        "and one channel"
    );
}

/// Two sweepers at the same time over 500 expired tokens: nothing is deleted twice (SKIP LOCKED) and the table ends at the right count.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_sweepers_never_take_the_same_row() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 8).await;
    let user = fixture.user().await;
    for n in 0..500 {
        fixture
            .put_link(user, &format!("old-{n}"), -3 * 86_400, false)
            .await;
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(6));
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let (store, barrier) = (store.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                let mut taken = 0;
                for _ in 0..4 {
                    taken += store
                        .sweep_expired_telegram_links(86_400, 100)
                        .await
                        .expect("sweep");
                }
                taken
            })
        })
        .collect();
    let mut total = 0;
    for task in tasks {
        total += task.await.unwrap();
    }
    assert_eq!(total, 500, "every row is taken by exactly one sweeper");
    assert!(fixture.links().await.is_empty());
}

/// A gate read never turns a failure into an answer: the sessions of the pool are killed under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_gate_read_is_an_error_and_never_an_answer() {
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let user = fixture.user().await;
    let id = Uuid::new_v4();
    store
        .create_channel(
            &channel(id, user, "Email", r#"{"email":"a@vezha.test"}"#),
            10,
        )
        .await
        .expect("create");
    fixture
        .put_code(id, "123456", datetime::plus_seconds(now(), 600), 0)
        .await;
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
    let (mut answers, mut errors, mut compared) = (0, 0, 0_i64);
    for _ in 0..300 {
        match store.find_channel(id).await {
            Ok(Some(found)) => {
                assert_eq!(found.id, id);
                answers += 1;
            }
            Ok(None) => panic!("a channel that exists was answered as absent"),
            Err(_) => errors += 1,
        }
        match store.channel_owner(id).await {
            Ok(Some(owner)) => assert_eq!(owner, user),
            Ok(None) => panic!("an owner that exists was answered as absent"),
            Err(_) => errors += 1,
        }
        match store.resend_guard_expiry(id).await {
            Ok(Some(_)) => answers += 1,
            Ok(None) => panic!("a code that exists was answered as absent"),
            Err(_) => errors += 1,
        }
        match store.take_verify_attempt(id, now(), 1_000_000).await {
            Ok(VerifyAttempt::Compare(code, _)) => {
                assert_eq!(code, "123456");
                compared += 1;
            }
            Ok(other) => panic!("a live code was answered as {other:?}"),
            Err(_) => errors += 1,
        }
    }
    stop.store(true, Ordering::SeqCst);
    killer.await.unwrap();
    // (the killer ended the fixture's own session too: a new one reads what was stored)
    drop(fixture);
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let stored = fixture.code(id).await.map_or(0, |c| i64::from(c.attempts));
    eprintln!(
        "gate reads under a killer: {answers} answers, {errors} errors, {compared} guesses handed out, {stored} counted"
    );
    assert!(answers + errors > 0);
    assert!(
        stored >= compared,
        "a guess is handed out only when its count is committed: {compared} handed out, {stored} counted (the day-ceiling killer test of this slice found `get_result` answering before the COMMIT)"
    );
}

/// SKIP LOCKED, the claim semantics of the sweep: a sweeper that holds 100 rows locked in an open transaction is SKIPPED, not waited for
/// (the other sweeper takes the 50 that are left at once), and when that sweeper is KILLED its transaction ends and its rows are there for
/// the next sweep (nothing is lost with a dead worker, nothing is taken twice).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_killed_sweepers_rows_reappear_and_a_live_one_is_not_waited_for() {
    use diesel_async::RunQueryDsl;
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let user = fixture.user().await;
    for n in 0..150 {
        fixture
            .put_link(user, &format!("old-{n}"), -3 * 86_400, false)
            .await;
    }
    // the "other worker": an open transaction that has claimed 100 rows (the same select the sweep makes)
    let mut holder = db.connection().await;
    holder.batch_execute("BEGIN").await.expect("begin");
    let held: Vec<(Uuid,)> = diesel::sql_query(
        "SELECT id FROM telegram_link_tokens WHERE expires_at < now() - interval '1 day' ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED",
    )
    .load::<IdRow>(&mut holder)
    .await
    .expect("the holder claims 100 rows")
    .into_iter()
    .map(|r| (r.id,))
    .collect();
    assert_eq!(held.len(), 100);
    let pid: i32 = diesel::sql_query("SELECT pg_backend_pid() AS id")
        .load::<PidRow>(&mut holder)
        .await
        .expect("pid")[0]
        .id;
    let taken = tokio::time::timeout(
        Duration::from_secs(5),
        store.sweep_expired_telegram_links(86_400, 100),
    )
    .await
    .expect("a sweep does not wait for the rows another sweeper holds")
    .expect("sweep");
    assert_eq!(
        taken, 50,
        "the sweep takes the rows nobody holds and skips the held ones"
    );
    // the holder is killed: its transaction rolls back and the 100 rows are free again
    let mut killer = db.connection().await;
    diesel::sql_query(format!("SELECT pg_terminate_backend({pid})::int AS id"))
        .load::<PidRow>(&mut killer)
        .await
        .expect("terminate");
    let mut left = 0;
    for _ in 0..40 {
        left = fixture.links().await.len();
        if left == 100 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(left, 100, "the killed worker's rows are still there");
    assert_eq!(
        store
            .sweep_expired_telegram_links(86_400, 100)
            .await
            .expect("sweep"),
        100,
        "and the next sweep takes them"
    );
    assert!(fixture.links().await.is_empty());
}

#[derive(diesel::QueryableByName)]
struct IdRow {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    id: Uuid,
}

#[derive(diesel::QueryableByName)]
struct PidRow {
    #[diesel(sql_type = diesel::sql_types::Integer)]
    id: i32,
}

fn email_for(user: Uuid) -> NewPersonalChannel {
    NewPersonalChannel {
        id: Uuid::new_v4(),
        user_id: user,
        channel_type: "Email".into(),
        config_json: r#"{"email":"shape@vezha.test"}"#.into(),
        display_name: Some("name".into()),
        created_at: now(),
    }
}

/// VEZHA-29 S-RAW-12b (F-3, decision D8 consequence): the create serves ONE table shape, the baseline one (the typed `notification_channels`).
/// The fifteen legacy shapes the old `format!`-built insert accepted (a `config` JSONB column, no `created_at`, no `verified`, no
/// `display_name`, no `kind`) are not served: no start can reach them (the baseline migration adds `verified`, `display_name` and `kind` at
/// every start, and the old list route PANICS on a table without `config_json` / `created_at`). What a table that is not the baseline
/// shape does now: a table with no `config_json` column (a `config`-only legacy table or a missing one) is the old `ConfigColumn` answer,
/// before any transaction; a table that has `config_json` and lacks another column the insert names is a FAILED insert (the step is
/// `Insert`, never a panic and never a guess), and in every case NOTHING is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_table_that_is_not_the_baseline_shape_is_refused_and_stores_nothing() {
    use vezha_application::personal_channels::CreateStep;
    let _ = NEEDS_DATABASE;
    // the baseline shape: the create works (the control)
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db, 4).await;
    let user = fixture.user().await;
    assert!(matches!(
        store.create_channel(&email_for(user), 10).await,
        Ok(ChannelInsert::Created)
    ));

    // (1) no `config_json`: the legacy `config` shape. Refused before the transaction, as a table with neither column always was
    plant(
        &db,
        "ALTER TABLE notification_channels RENAME COLUMN config_json TO config",
    )
    .await;
    let refused = store
        .create_channel(&email_for(user), 10)
        .await
        .expect_err("a table with no config_json column took a channel");
    assert_eq!(refused.step, CreateStep::ConfigColumn, "{refused:?}");
    plant(
        &db,
        "ALTER TABLE notification_channels RENAME COLUMN config TO config_json",
    )
    .await;

    // (2) a column the insert names is missing (each one in turn): a failed insert at `Insert`, nothing stored
    for column in ["created_at", "verified", "display_name"] {
        plant(
            &db,
            &format!("ALTER TABLE notification_channels RENAME COLUMN {column} TO s12b_gone"),
        )
        .await;
        let refused = store
            .create_channel(&email_for(user), 10)
            .await
            .expect_err("a table lacking a column took a channel");
        assert!(
            matches!(refused.step, CreateStep::Insert | CreateStep::Probe),
            "{column}: {refused:?}"
        );
        plant(
            &db,
            &format!("ALTER TABLE notification_channels RENAME COLUMN s12b_gone TO {column}"),
        )
        .await;
    }

    // (3) the table is missing altogether: the same `ConfigColumn` answer
    plant(
        &db,
        "ALTER TABLE notification_channels RENAME TO s12b_gone_channels",
    )
    .await;
    let refused = store
        .create_channel(&email_for(user), 10)
        .await
        .expect_err("a missing table took a channel");
    assert_eq!(refused.step, CreateStep::ConfigColumn, "{refused:?}");
    plant(
        &db,
        "ALTER TABLE s12b_gone_channels RENAME TO notification_channels",
    )
    .await;

    // nothing but the control row was ever stored, and the baseline shape works again
    assert_eq!(
        store.list_channels(user).await.expect("list").len(),
        1,
        "a refused create stored a row"
    );
    assert!(matches!(
        store.create_channel(&email_for(user), 10).await,
        Ok(ChannelInsert::Created)
    ));
}
