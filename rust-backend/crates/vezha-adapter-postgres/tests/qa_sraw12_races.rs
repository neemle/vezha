//! VEZHA-29 S-RAW-12 QA: the races of the two ports at a hostile size (200 callers where the slice's own tests use 40), the sweepers with
//! a killed session, the route's own order of calls (user's allowance, address allowance, refund) under contention, and every
//! limit-deciding write under a KILLER that terminates every session of the database a few times a millisecond. Database tier.
//!
//! The invariant of a limit under a killer is one-sided: an answer that says "taken / compared / created / reserved / redeemed" is true
//! (the write is stored); a write that is stored and was never answered is the safe direction (the caller saw an error and refuses).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::favorites_db::FavoritesDb;
use common::personal_db::{RealMailFixture, RealPersonalFixture};
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::{PgMailGuard, PgPersonalChannels};
use vezha_application::mail_guard::{MailGuard, SendDecision, SendKey};
use vezha_application::personal_channels::{
    ChannelInsert, LifetimeAttempt, NewPersonalChannel, PersonalChannels, VerifyAttempt,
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

/// The tests of this file each open a pool of up to 64 connections and run 200 tasks on it, and the tier runs the tests of a binary eight at a
/// time on a server with 300 connections: the first run of the tier put four of them out of connections (32 errors among 200 answers; the
/// exact counts held, the "no errors" assertion did not). One at a time.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

/// Runs `body` while every other session of the database is terminated every few milliseconds.
async fn under_killer<T>(
    db: &FavoritesDb,
    min_gap_ms: u64,
    spread_ms: u64,
    body: impl std::future::Future<Output = T>,
) -> T {
    let stop = Arc::new(AtomicBool::new(false));
    let mut probe = db.connection().await;
    let killer = {
        let stop = stop.clone();
        tokio::spawn(async move {
            // a gap of 9 to 30 ms between two sweeps of the killer (a gap of 2 ms leaves nothing that succeeds: the first draft of this
            // test answered 1 guess in 150 calls), the jitter from a small generator so that it lands on every statement of a unit in turn
            let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
            while !stop.load(Ordering::SeqCst) {
                let _ = probe
                    .batch_execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
                    .await;
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(min_gap_ms + (seed >> 33) % spread_ms))
                    .await;
            }
        })
    };
    let out = body.await;
    stop.store(true, Ordering::SeqCst);
    killer.await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_hundred_guesses_at_one_code_compare_exactly_five() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgPersonalChannels::new(db.pool(64)));
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let user = fixture.user().await;
    let channel = Uuid::new_v4();
    store
        .create_channel(&email(channel, user), 10)
        .await
        .unwrap();
    fixture
        .put_code(channel, "424242", datetime::plus_seconds(now(), 600), 0)
        .await;
    let t = now();
    let answers = race(200, |_| {
        let store = store.clone();
        async move { store.take_verify_attempt(channel, t, 5).await }
    })
    .await;
    let compared = answers
        .iter()
        .filter(|a| matches!(a, Ok(VerifyAttempt::Compare(..))))
        .count();
    let used_up = answers
        .iter()
        .filter(|a| matches!(a, Ok(VerifyAttempt::UsedUp)))
        .count();
    let errors = answers.iter().filter(|a| a.is_err()).count();
    eprintln!("200 guesses: {compared} compared, {used_up} used up, {errors} errors");
    assert_eq!((compared, errors), (5, 0));
    assert_eq!(used_up, 195);
    assert_eq!(fixture.code(channel).await.unwrap().attempts, 5);
    // the attempt counts handed out are exactly 1..=5, each once
    let mut counts: Vec<i32> = answers
        .iter()
        .filter_map(|a| match a {
            Ok(VerifyAttempt::Compare(_, n)) => Some(*n),
            _ => None,
        })
        .collect();
    counts.sort();
    assert_eq!(counts, vec![1, 2, 3, 4, 5]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_hundred_lifetime_attempts_take_exactly_25() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgPersonalChannels::new(db.pool(64)));
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let user = fixture.user().await;
    let channel = Uuid::new_v4();
    store
        .create_channel(&email(channel, user), 10)
        .await
        .unwrap();
    let t = now();
    let answers = race(200, |_| {
        let store = store.clone();
        async move {
            store
                .take_lifetime_attempt(channel, t, datetime::plus_seconds(t, 86_400), 25)
                .await
        }
    })
    .await;
    let mut taken: Vec<i32> = answers
        .iter()
        .filter_map(|a| match a {
            Ok(LifetimeAttempt::Taken(n)) => Some(*n),
            _ => None,
        })
        .collect();
    taken.sort();
    let locked = answers
        .iter()
        .filter(|a| matches!(a, Ok(LifetimeAttempt::Locked)))
        .count();
    assert_eq!(
        taken,
        (1..=25).collect::<Vec<i32>>(),
        "25 attempts, each count once"
    );
    assert_eq!(locked, 175);
    let stored = fixture.channel(channel).await.unwrap();
    assert_eq!(stored.failures, 25);
    assert!(stored.locked_until.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_hundred_creates_under_a_cap_of_ten_store_ten_per_user() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgPersonalChannels::new(db.pool(64)));
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let users = [fixture.user().await, fixture.user().await];
    let answers = race(200, |n| {
        let store = store.clone();
        let user = users[n % 2];
        async move {
            (
                user,
                store.create_channel(&email(Uuid::new_v4(), user), 10).await,
            )
        }
    })
    .await;
    for user in users {
        let created = answers
            .iter()
            .filter(|(u, a)| *u == user && matches!(a, Ok(ChannelInsert::Created)))
            .count();
        assert_eq!(
            created, 10,
            "10 created for each of two users racing at once"
        );
        assert_eq!(store.list_channels(user).await.unwrap().len(), 10);
    }
    assert!(answers.iter().all(|(_, a)| a.is_ok()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_hundred_redemptions_of_one_token_have_one_winner_and_fifty_tokens_have_fifty() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgPersonalChannels::new(db.pool(64)));
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let user = fixture.user().await;
    fixture.put_link(user, "one-token", 600, false).await;
    let answers = race(200, |_| {
        let store = store.clone();
        async move {
            store
                .redeem_telegram_link(
                    &["one-token".to_string()],
                    Uuid::new_v4(),
                    r#"{"chat_id":"7"}"#,
                )
                .await
        }
    })
    .await;
    let winners = answers.iter().filter(|a| matches!(a, Ok(Some(_)))).count();
    assert_eq!(
        (winners, answers.iter().filter(|a| a.is_err()).count()),
        (1, 0)
    );
    assert_eq!(store.list_channels(user).await.unwrap().len(), 1);

    // fifty tokens of fifty users, four callers each
    let mut owners = Vec::new();
    for n in 0..50 {
        let owner = fixture.user().await;
        fixture
            .put_link(owner, &format!("tok-{n}"), 600, false)
            .await;
        owners.push(owner);
    }
    let answers = race(200, |n| {
        let store = store.clone();
        async move {
            (
                n % 50,
                store
                    .redeem_telegram_link(
                        &[format!("tok-{}", n % 50)],
                        Uuid::new_v4(),
                        r#"{"chat_id":"8"}"#,
                    )
                    .await,
            )
        }
    })
    .await;
    for (n, owner) in owners.iter().enumerate() {
        let winners: Vec<_> = answers
            .iter()
            .filter(|(k, a)| *k == n && matches!(a, Ok(Some(_))))
            .collect();
        assert_eq!(winners.len(), 1, "token {n}: one winner");
        assert_eq!(
            store.list_channels(*owner).await.unwrap().len(),
            1,
            "token {n}: one channel for its owner"
        );
    }
}

/// The route's own order of calls: the user's allowance, then the address's, the user's refunded when the address refuses. 200 callers,
/// 20 addresses, one user at 30 a day and each address at 3 an hour; once with a distinct instant per caller, once with ONE instant for
/// all (the refund takes out the first EQUAL entry, so equal instants are the hostile case).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_routes_order_of_calls_keeps_both_logs_consistent_under_contention() {
    let _one = ONE_AT_A_TIME.lock().await;
    for same_instant in [false, true] {
        let db = FavoritesDb::create().await;
        let store = Arc::new(PgMailGuard::new(db.pool(64)));
        let fixture = RealMailFixture::connect(db.url()).await;
        let user = fixture.user().await;
        let base = mail_guard_base_instant();
        let answers = race(200, |n| {
            let store = store.clone();
            async move {
                type Admitted =
                    Result<(usize, Timestamp, &'static str), vezha_application::RepoError>;
                let run = async {
                    let at = if same_instant {
                        base
                    } else {
                        datetime::plus_seconds(base, n as i64)
                    };
                    let address = SendKey::Address(format!("{:064}", n % 20));
                    match store.reserve_send(&SendKey::User(user), at, 30, 30).await? {
                        SendDecision::Reserved => {}
                        SendDecision::Refused { .. } => return Ok((n % 20, at, "user-refused")),
                    }
                    match store.reserve_send(&address, at, 3, 10).await? {
                        SendDecision::Reserved => Ok((n % 20, at, "admitted")),
                        SendDecision::Refused { .. } => {
                            store.refund_user_send(user, at).await?;
                            Ok((n % 20, at, "address-refused"))
                        }
                    }
                };
                let answer: Admitted = run.await;
                answer
            }
        })
        .await;
        let mut admitted = 0;
        let mut per_address = [0_usize; 20];
        for answer in &answers {
            match answer {
                Ok((a, _, "admitted")) => {
                    admitted += 1;
                    per_address[*a] += 1;
                }
                Ok(_) => {}
                Err(e) => panic!("a store error under contention: {e:?}"),
            }
        }
        let user_log = fixture
            .sends(&SendKey::User(user))
            .await
            .map(|(sent, _)| sent.len())
            .unwrap_or(0);
        eprintln!(
            "same instant {same_instant}: {admitted} admitted, user log {user_log}, per address {per_address:?}"
        );
        assert!(
            admitted <= 30,
            "never more than the user's 30 a day: {admitted}"
        );
        assert!(
            per_address.iter().all(|n| *n <= 3),
            "never more than 3 an hour for an address"
        );
        assert_eq!(
            user_log, admitted,
            "every refund took out exactly its own reservation: the user's log is the admitted sends"
        );
        for (a, n) in per_address.iter().enumerate() {
            let stored = fixture
                .sends(&SendKey::Address(format!("{a:064}")))
                .await
                .map(|(sent, _)| sent.len())
                .unwrap_or(0);
            assert_eq!(stored, *n, "address {a}: its log is what was admitted");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_hundred_senders_two_hundred_slots_and_releases_balance() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgMailGuard::new(db.pool(64)));
    let fixture = RealMailFixture::connect(db.url()).await;
    let base = mail_guard_base_instant();

    // 200 senders to one address under 3 an hour and 10 a day
    let key = SendKey::Address("d".repeat(64));
    let answers = race(200, |n| {
        let store = store.clone();
        let key = key.clone();
        async move {
            store
                .reserve_send(&key, datetime::plus_seconds(base, n as i64), 3, 10)
                .await
        }
    })
    .await;
    assert_eq!(
        answers
            .iter()
            .filter(|a| matches!(a, Ok(SendDecision::Reserved)))
            .count(),
        3
    );
    assert!(answers.iter().all(|a| a.is_ok()));

    // 200 day slots under a ceiling of 5
    let day = datetime::plus_seconds(base, 86_400);
    let slots = race(200, |_| {
        let store = store.clone();
        async move { store.take_day_slot(day, 5).await }
    })
    .await;
    assert_eq!(slots.iter().filter(|a| matches!(a, Ok(true))).count(), 5);
    assert_eq!(fixture.day_total(day).await, Some(5));

    // takes and releases mixed: the total is takes - releases and never below 0 or above the ceiling
    let day2 = datetime::plus_seconds(base, 2 * 86_400);
    let mixed = race(200, |n| {
        let store = store.clone();
        async move {
            let taken = store.take_day_slot(day2, 50).await?;
            if taken && n % 2 == 0 {
                store.release_day_slot(day2).await?;
                Ok::<_, vezha_application::RepoError>((true, true))
            } else {
                Ok((taken, false))
            }
        }
    })
    .await;
    let takes = mixed.iter().filter(|a| matches!(a, Ok((true, _)))).count() as i64;
    let releases = mixed.iter().filter(|a| matches!(a, Ok((_, true)))).count() as i64;
    let total = fixture.day_total(day2).await.unwrap();
    eprintln!("takes {takes}, releases {releases}, stored {total}");
    assert_eq!(total, takes - releases);
    assert!((0..=50).contains(&total));
}

/// Twelve sweepers over 2000 expired tokens, then the same with every session terminated now and then: no row is deleted twice (the
/// counts sum to what is gone) and none is lost (gone + left = 2000).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twelve_sweepers_over_two_thousand_rows_take_each_row_once_even_when_sessions_die() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgPersonalChannels::new(db.pool(24)));
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let user = fixture.user().await;
    for n in 0..2000 {
        fixture
            .put_link(user, &format!("old-{n}"), -3 * 86_400, false)
            .await;
    }
    let sums = race(12, |_| {
        let store = store.clone();
        async move {
            let mut total = 0_u64;
            loop {
                let taken = store
                    .sweep_expired_telegram_links(86_400, 100)
                    .await
                    .expect("a sweep");
                total += taken;
                if taken == 0 {
                    return total;
                }
            }
        }
    })
    .await;
    assert_eq!(
        sums.iter().sum::<u64>(),
        2000,
        "each row taken once: {sums:?}"
    );
    assert!(fixture.links().await.is_empty());

    for n in 0..2000 {
        fixture
            .put_link(user, &format!("older-{n}"), -3 * 86_400, false)
            .await;
    }
    let before = fixture.links().await.len();
    let (taken, errors) = under_killer(&db, 9, 22, async {
        let sums = race(12, |_| {
            let store = store.clone();
            async move {
                // a bounded number of attempts (a sweep that fails is not retried forever)
                let (mut total, mut errors) = (0_u64, 0_u64);
                for _ in 0..80 {
                    match store.sweep_expired_telegram_links(86_400, 100).await {
                        Ok(n) => total += n,
                        Err(_) => errors += 1,
                    }
                }
                (total, errors)
            }
        })
        .await;
        (
            sums.iter().map(|s| s.0).sum::<u64>(),
            sums.iter().map(|s| s.1).sum::<u64>(),
        )
    })
    .await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let left = fixture.links().await.len() as u64;
    eprintln!("under a killer: {taken} answered taken, {errors} errors, {left} left of {before}");
    // an answer is a committed delete (so answered <= gone); a delete whose answer was lost is the safe direction
    assert!(
        taken <= before as u64 - left,
        "no row answered twice or answered and not gone"
    );
    assert!(before as u64 >= left);
}

/// Every limit-deciding write under a killer: what was answered as granted is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_limit_deciding_write_answers_granted_for_a_write_that_is_not_stored_under_a_killer() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgPersonalChannels::new(db.pool(16)));
    let mail = Arc::new(PgMailGuard::new(db.pool(16)));
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let user = fixture.user().await;
    let t = now();

    // seed: a code with a huge allowance, a channel for the lifetime counter, 40 link tokens
    let channel = Uuid::new_v4();
    store
        .create_channel(&email(channel, user), 10_000)
        .await
        .unwrap();
    fixture
        .put_code(channel, "424242", datetime::plus_seconds(t, 600), 0)
        .await;
    let mut tokens = Vec::new();
    for n in 0..40 {
        fixture.put_link(user, &format!("kt-{n}"), 600, false).await;
        tokens.push(format!("kt-{n}"));
    }
    drop(fixture);

    let key = SendKey::Address("e".repeat(64));
    let base = mail_guard_base_instant();
    let (compares, taken, redeemed, reserved) = under_killer(&db, 9, 22, async {
        let (mut compares, mut taken, mut redeemed, mut reserved) =
            (0_i64, 0_i64, Vec::new(), 0_i64);
        for n in 0..300_i64 {
            if let Ok(VerifyAttempt::Compare(..)) =
                store.take_verify_attempt(channel, t, 1_000_000).await
            {
                compares += 1;
            }
            if let Ok(LifetimeAttempt::Taken(_)) = store
                .take_lifetime_attempt(channel, t, datetime::plus_seconds(t, 86_400), 1_000_000)
                .await
            {
                taken += 1;
            }
            {
                let token = tokens[n as usize % tokens.len()].clone();
                let id = Uuid::new_v4();
                if let Ok(Some(_)) = store
                    .redeem_telegram_link(std::slice::from_ref(&token), id, r#"{"chat_id":"9"}"#)
                    .await
                {
                    redeemed.push((token.clone(), id));
                }
            }
            if let Ok(SendDecision::Reserved) = mail
                .reserve_send(&key, datetime::plus_seconds(base, n), 1_000_000, 1_000_000)
                .await
            {
                reserved += 1;
            }
        }
        (compares, taken, redeemed, reserved)
    })
    .await;
    // the create unit is longer (the shape probe, the lock, the count, the insert, the commit): a killer that is slower
    let created = under_killer(&db, 60, 140, async {
        let mut created = 0_i64;
        for _ in 0..120 {
            if let Ok(ChannelInsert::Created) = store
                .create_channel(&email(Uuid::new_v4(), user), 1_000_000)
                .await
            {
                created += 1;
            }
        }
        created
    })
    .await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let mail_fixture = RealMailFixture::connect(db.url()).await;
    let code = fixture.code(channel).await.unwrap();
    let stored_channel = fixture.channel(channel).await.unwrap();
    // (the redeemed Telegram channels of the same user are not the creates)
    let channels = store
        .list_channels(user)
        .await
        .unwrap()
        .iter()
        .filter(|c| c.channel_type == "Email")
        .count() as i64;
    let sends = mail_fixture
        .sends(&key)
        .await
        .map(|(sent, _)| sent.len() as i64)
        .unwrap_or(0);
    let links = fixture.links().await;
    eprintln!(
        "killer: guesses {compares}/{} stored, lifetime {taken}/{} stored, creates {created}/{} stored, redeemed {}, sends {reserved}/{sends} stored",
        code.attempts,
        stored_channel.failures,
        channels - 1,
        redeemed.len()
    );
    eprintln!(
        "killer, creates: {created} answered, {} Email channels stored besides the seed",
        channels - 1
    );
    assert!(
        compares <= i64::from(code.attempts),
        "a guess handed out is a guess counted"
    );
    assert!(
        taken <= i64::from(stored_channel.failures),
        "a lifetime attempt answered is stored"
    );
    assert!(
        created < channels,
        "a channel answered as created is there (`channels` counts the seed channel too)"
    );
    assert!(
        reserved <= sends,
        "a send answered as reserved is in the log"
    );
    let distinct: std::collections::HashSet<_> = redeemed.iter().map(|(t, _)| t).collect();
    assert_eq!(distinct.len(), redeemed.len(), "no token redeemed twice");
    for (token, id) in &redeemed {
        assert!(
            links.iter().any(|l| &l.token == token && l.used),
            "a token answered as redeemed is used"
        );
        assert!(
            fixture.channel(*id).await.is_some(),
            "and its channel is there"
        );
    }
}
