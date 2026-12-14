//! The contract of [`MailGuard`] (VEZHA-29 S-RAW-12): what every implementation keeps, run against the in-memory double (plain tier) and
//! against Postgres (database tier, `vezha-adapter-postgres/tests/mail_guard_contract.rs`, which adds the races). Every assertion message
//! BEGINS with the rule it pins (`RULE <name>:`), so a planted flaw (`mail_guard_tests.rs`) is told apart by the text of the failure.
//!
//! * `day`: a day's total takes slots until `ceiling` and refuses the next; a day is its own; a given-back slot is taken again and a
//!   count never goes below 0; the purge removes the days before the cut-off only;
//! * `sends`: a send of a key is recorded unless the key has `per_hour` sends in the last hour OR `per_day` in the last day
//!   (a send exactly an hour ago is NOT in the hour); a refusal records nothing and says what the log held (counts and oldest sends);
//!   a key with no row is admitted without a check; the sends older than a day leave the row; the user log and the address log are
//!   different logs;
//! * `refund`: exactly ONE entry of that instant goes (a second equal one stays), nothing else changes, an unknown user or instant is
//!   nothing;
//! * `purge`: the rows of the KIND of the key whose last send is older than the cut-off go;
//! * `fail-closed`: a failing store is an error on every method.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use crate::mail_guard::{MailGuard, SendDecision, SendKey};
use crate::repo::RepoError;

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait MailGuardFixture: Send + Sync {
    /// A live account (the user log's key), new on every call.
    async fn user(&self) -> Uuid;
    /// The counter of the day, when it has a row.
    async fn day_total(&self, day_start: Timestamp) -> Option<i64>;
    /// Writes a day's counter.
    async fn put_day(&self, day_start: Timestamp, sent: i64);
    /// The log of a key: the send instants in stored order, and the last send.
    async fn sends(&self, key: &SendKey) -> Option<(Vec<Timestamp>, Timestamp)>;
    /// Writes a log row the port did not make.
    async fn put_sends(&self, key: &SendKey, sent_at: Vec<Timestamp>, last_sent_at: Timestamp);
}

fn at(base: Timestamp, secs: i64) -> Timestamp {
    datetime::plus_seconds(base, secs)
}

/// A whole-second instant (the double and the database agree on it exactly).
pub fn base_instant() -> Timestamp {
    datetime::from_unix(1_798_761_600, 0).expect("an instant")
}

/// Every section on one implementation.
pub async fn port_contract_mail_guard(port: &dyn MailGuard, fixture: &dyn MailGuardFixture) {
    contract_day(port, fixture).await;
    contract_sends(port, fixture).await;
    contract_refund(port, fixture).await;
    contract_purge(port, fixture).await;
}

/// `day`.
pub async fn contract_day(port: &dyn MailGuard, fixture: &dyn MailGuardFixture) {
    let day = at(base_instant(), 86_400 * 11);
    let other_day = at(day, 86_400);
    for n in 1..=3 {
        assert!(
            port.take_day_slot(day, 3).await.expect("take"),
            "RULE day: slot {n} of 3 is taken"
        );
    }
    assert!(
        !port.take_day_slot(day, 3).await.expect("take"),
        "RULE day: the slot after the ceiling is refused"
    );
    assert_eq!(
        fixture.day_total(day).await,
        Some(3),
        "RULE day: a refusal takes nothing"
    );
    assert!(
        port.take_day_slot(other_day, 3).await.expect("take"),
        "RULE day: another day has its own total"
    );
    port.release_day_slot(day).await.expect("release");
    assert_eq!(
        fixture.day_total(day).await,
        Some(2),
        "RULE day: a slot given back"
    );
    assert!(
        port.take_day_slot(day, 3).await.expect("take"),
        "RULE day: a given-back slot is taken again"
    );
    assert!(
        !port.take_day_slot(day, 3).await.expect("take"),
        "RULE day: and only once"
    );
    let empty = at(day, 86_400 * 5);
    fixture.put_day(empty, 0).await;
    port.release_day_slot(empty).await.expect("release");
    assert_eq!(
        fixture.day_total(empty).await,
        Some(0),
        "RULE day: a count never goes below 0"
    );
    port.release_day_slot(at(empty, 86_400))
        .await
        .expect("releasing a day with no row is nothing");
    assert_eq!(fixture.day_total(at(empty, 86_400)).await, None);
    // the purge: rows before the cut-off only
    let old = at(day, -86_400 * 9);
    fixture.put_day(old, 5).await;
    fixture.put_day(at(day, -86_400 * 6), 5).await;
    let gone = port
        .purge_day_slots(at(day, -86_400 * 7))
        .await
        .expect("purge");
    assert!(gone >= 1, "RULE day: the purge counts what it deleted");
    assert_eq!(
        fixture.day_total(old).await,
        None,
        "RULE day: a day before the cut-off is purged"
    );
    assert_eq!(
        fixture.day_total(at(day, -86_400 * 6)).await,
        Some(5),
        "RULE day: a day after the cut-off stays"
    );
    assert_eq!(
        fixture.day_total(day).await,
        Some(3),
        "RULE day: today's total stays"
    );
}

fn address(n: &str) -> SendKey {
    SendKey::Address(format!("{n:0>64}"))
}

/// `sends`.
pub async fn contract_sends(port: &dyn MailGuard, fixture: &dyn MailGuardFixture) {
    let t0 = base_instant();
    // a key with no row is admitted, and its first send is the row
    let key = address("a1");
    assert_eq!(
        port.reserve_send(&key, t0, 3, 10).await.expect("reserve"),
        SendDecision::Reserved,
        "RULE sends: a key with no row is admitted"
    );
    assert_eq!(
        fixture.sends(&key).await.map(|(s, l)| (s.len(), l)),
        Some((1, t0))
    );
    let zero = address("a0");
    assert_eq!(
        port.reserve_send(&zero, t0, 0, 0).await.expect("reserve"),
        SendDecision::Reserved,
        "RULE sends: the first send of a key is never checked (as the upsert's insert branch)"
    );
    // three in the hour, the fourth refused with what the log held
    assert_eq!(
        port.reserve_send(&key, at(t0, 600), 3, 10)
            .await
            .expect("reserve"),
        SendDecision::Reserved
    );
    assert_eq!(
        port.reserve_send(&key, at(t0, 1200), 3, 10)
            .await
            .expect("reserve"),
        SendDecision::Reserved
    );
    let refused = port
        .reserve_send(&key, at(t0, 1800), 3, 10)
        .await
        .expect("reserve");
    assert_eq!(
        refused,
        SendDecision::Refused {
            hour_count: 3,
            hour_oldest: Some(t0),
            day_count: 3,
            day_oldest: Some(t0),
        },
        "RULE sends: the hourly cap refuses the fourth send and says what the log held"
    );
    assert_eq!(
        fixture.sends(&key).await.map(|(s, l)| (s, l)),
        Some((vec![t0, at(t0, 600), at(t0, 1200)], at(t0, 1200))),
        "RULE sends: a refusal records nothing"
    );
    // the window slides: a send exactly an hour old is NOT in the hour
    assert_eq!(
        port.reserve_send(&key, at(t0, 3600), 3, 10)
            .await
            .expect("reserve"),
        SendDecision::Reserved,
        "RULE sends: a send exactly an hour ago is outside the hour"
    );
    let (sent, last) = fixture.sends(&key).await.expect("row");
    assert_eq!(
        (sent.len(), last),
        (4, at(t0, 3600)),
        "RULE sends: the new send is recorded and the last send moves"
    );
    // the day: ten in the day with the hour empty
    let daily = address("d1");
    for n in 0..10 {
        assert_eq!(
            port.reserve_send(&daily, at(t0, n * 7200), 3, 10)
                .await
                .expect("reserve"),
            SendDecision::Reserved,
            "RULE sends: send {n} of the day"
        );
    }
    assert_eq!(
        port.reserve_send(&daily, at(t0, 10 * 7200 - 7200 + 60), 3, 10)
            .await
            .expect("reserve"),
        SendDecision::Refused {
            hour_count: 1,
            hour_oldest: Some(at(t0, 9 * 7200)),
            day_count: 10,
            day_oldest: Some(t0),
        },
        "RULE sends: the daily cap refuses with the hour window below its cap, and says what the log held"
    );
    // the sends older than a day leave the row
    let slid = port
        .reserve_send(&daily, at(t0, 86_400 + 3 * 7200 + 5), 3, 10)
        .await
        .expect("reserve");
    assert_eq!(
        slid,
        SendDecision::Reserved,
        "RULE sends: once the oldest ones are a day old the cap frees"
    );
    let (sent, _) = fixture.sends(&daily).await.expect("row");
    assert!(
        sent.iter().all(|t| *t > at(t0, 3 * 7200 + 5)),
        "RULE sends: the sends older than a day left the row: {sent:?}"
    );
    // the two logs are two logs
    let user = SendKey::User(fixture.user().await);
    assert_eq!(
        port.reserve_send(&user, t0, 2, 2).await.expect("reserve"),
        SendDecision::Reserved
    );
    assert_eq!(
        port.reserve_send(&user, at(t0, 1), 2, 2)
            .await
            .expect("reserve"),
        SendDecision::Reserved
    );
    assert!(
        matches!(
            port.reserve_send(&user, at(t0, 2), 2, 2)
                .await
                .expect("reserve"),
            SendDecision::Refused { day_count: 2, .. }
        ),
        "RULE sends: the user log is capped by its own numbers"
    );
}

/// `refund`.
pub async fn contract_refund(port: &dyn MailGuard, fixture: &dyn MailGuardFixture) {
    let t0 = base_instant();
    let user = fixture.user().await;
    let key = SendKey::User(user);
    fixture
        .put_sends(&key, vec![t0, at(t0, 5), at(t0, 5), at(t0, 9)], at(t0, 9))
        .await;
    port.refund_user_send(user, at(t0, 5))
        .await
        .expect("refund");
    assert_eq!(
        fixture.sends(&key).await.map(|(s, _)| s),
        Some(vec![t0, at(t0, 5), at(t0, 9)]),
        "RULE refund: exactly ONE entry of that instant goes (array_remove would take both)"
    );
    port.refund_user_send(user, at(t0, 777))
        .await
        .expect("refund");
    assert_eq!(
        fixture.sends(&key).await.map(|(s, _)| s.len()),
        Some(3),
        "RULE refund: an instant the log does not hold is nothing"
    );
    port.refund_user_send(user, t0).await.expect("refund");
    assert_eq!(
        fixture.sends(&key).await,
        Some((vec![at(t0, 5), at(t0, 9)], at(t0, 9))),
        "RULE refund: the other entries and the last send are untouched, the order is kept"
    );
    port.refund_user_send(fixture.user().await, t0)
        .await
        .expect("refunding a user with no row is nothing");
}

/// `purge`.
pub async fn contract_purge(port: &dyn MailGuard, fixture: &dyn MailGuardFixture) {
    let t0 = base_instant();
    let old_address = address("p1");
    let new_address = address("p2");
    let old_user = SendKey::User(fixture.user().await);
    fixture
        .put_sends(&old_address, vec![at(t0, -200_000)], at(t0, -200_000))
        .await;
    fixture
        .put_sends(&new_address, vec![at(t0, -100)], at(t0, -100))
        .await;
    fixture
        .put_sends(&old_user, vec![at(t0, -200_000)], at(t0, -200_000))
        .await;
    let gone = port
        .purge_sends(&old_address, at(t0, -86_400))
        .await
        .expect("purge");
    assert!(gone >= 1, "RULE purge: the purge counts what it deleted");
    assert!(
        fixture.sends(&old_address).await.is_none(),
        "RULE purge: an address idle for a day is gone"
    );
    assert!(
        fixture.sends(&new_address).await.is_some(),
        "RULE purge: a recent one stays"
    );
    assert!(
        fixture.sends(&old_user).await.is_some(),
        "RULE purge: the purge of the ADDRESS log leaves the user log alone"
    );
    port.purge_sends(&old_user, at(t0, -86_400))
        .await
        .expect("purge");
    assert!(
        fixture.sends(&old_user).await.is_none(),
        "RULE purge: and the user log has its own purge"
    );
}

/// The failure contract: a failing store is an error on EVERY method.
pub async fn contract_a_failing_store_is_an_error(
    port: &dyn MailGuard,
    failing: &dyn Fn(Option<RepoError>),
) {
    let t0 = base_instant();
    failing(Some(RepoError::Unavailable("scripted".into())));
    let key = address("f1");
    assert!(
        port.take_day_slot(t0, 10).await.is_err(),
        "RULE fail-closed: a failed day slot is an error, never `taken`"
    );
    assert!(
        port.purge_day_slots(t0).await.is_err(),
        "RULE fail-closed: purge day"
    );
    assert!(
        port.release_day_slot(t0).await.is_err(),
        "RULE fail-closed: release"
    );
    assert!(
        port.reserve_send(&key, t0, 3, 10).await.is_err(),
        "RULE fail-closed: a failed reserve is an error, never `Reserved`"
    );
    assert!(
        port.purge_sends(&key, t0).await.is_err(),
        "RULE fail-closed: purge sends"
    );
    assert!(
        port.refund_user_send(Uuid::nil(), t0).await.is_err(),
        "RULE fail-closed: refund"
    );
    failing(None);
}
