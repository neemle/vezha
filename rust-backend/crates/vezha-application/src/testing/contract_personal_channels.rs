//! The contract of [`PersonalChannels`] (VEZHA-29 S-RAW-12): what every implementation keeps, run against the in-memory double (plain
//! tier) and against Postgres (database tier, `vezha-adapter-postgres/tests/personal_channels_contract.rs`). Each section is a function of
//! its own on identities of its own, and every assertion message BEGINS with the rule it pins (`RULE <name>:`), so a planted flaw
//! (`personal_channels_tests.rs`) is told apart by the text of the failure.
//!
//! The rules (the numbers are the old constants, passed as arguments):
//!
//! * `cap`: an Email channel is refused at `cap` UNVERIFIED Email channels of its owner (verified ones, other types and other users' do
//!   not count); a stored channel is unverified whatever the caller built;
//! * `personal-only`: no method reads, lists, renames, deletes, counts or verifies a channel of a CLUSTER (`kind` set), even one whose
//!   creator is the caller (VEZHA-208 S7b-1 QA F-4);
//! * `own-only`: `rename_channel` changes the caller's own channel and no other;
//! * `delete-unit`: the channel and its stored code go together;
//! * `code`: a stored code replaces the one before it and sets its attempts back to 0; the resend guard reads its expiry;
//! * `attempts`: exactly `max_attempts` guesses of a code are handed out (every one counts), then `UsedUp`; an expired code (at the
//!   instant it expires too) and a missing one are `NoCode`; a fresh code starts again;
//! * `lifetime`: failures are counted, the `cap`-th starts the lock, a running lock refuses, a lock that ran out (at its very instant too)
//!   starts a new period at 1;
//! * `verify`: verified, failures and lock cleared, the code consumed, in one unit;
//! * `links`: a link token is redeemed once, by the DATABASE's clock, under any of its spellings, and a consumed token always has its
//!   verified Telegram channel (a refused channel insert leaves the token unused); the sweep removes only the expired-for-a-day rows, at
//!   most `limit`;
//! * `dead-letters`: the channel is the OLDEST of the identical ones (none when deleted), the table keeps its newest `keep` rows.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use crate::personal_channels::{
    ChannelInsert, DeadLetterRecord, LifetimeAttempt, NewPersonalChannel, PersonalChannels,
    VerifyAttempt,
};
use crate::repo::RepoError;

/// A channel row as the fixture reads it (any channel, a cluster's too).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredChannel {
    /// Verified.
    pub verified: bool,
    /// The lifetime failure count.
    pub failures: i32,
    /// The lock, when one is set.
    pub locked_until: Option<Timestamp>,
    /// The display name.
    pub display_name: Option<String>,
    /// A channel of a cluster.
    pub cluster: bool,
}

/// A stored verification code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCode {
    /// The code.
    pub code: String,
    /// Guesses taken.
    pub attempts: i32,
    /// Expiry.
    pub expires_at: Timestamp,
}

/// A stored link token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLink {
    /// Its user.
    pub user: Uuid,
    /// The token column (the hash).
    pub token: String,
    /// Redeemed.
    pub used: bool,
}

/// A stored dead letter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLetter {
    /// The channel found.
    pub channel: Option<Uuid>,
    /// The incident.
    pub incident: Option<Uuid>,
    /// The kind.
    pub kind: String,
    /// The channel type.
    pub channel_type: String,
    /// Attempts.
    pub attempts: i32,
    /// The error class.
    pub error_class: String,
}

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait PersonalFixture: Send + Sync {
    /// A live account, new on every call.
    async fn user(&self) -> Uuid;
    /// A fresh id.
    async fn id(&self) -> Uuid;
    /// A channel of a CLUSTER (`kind` set), made by `creator`, new on every call.
    async fn cluster_channel(&self, creator: Uuid) -> Uuid;
    /// The row of any channel.
    async fn channel(&self, id: Uuid) -> Option<StoredChannel>;
    /// Sets `verified` of a channel.
    async fn set_verified(&self, id: Uuid, verified: bool);
    /// Sets the lifetime failure count of a channel.
    async fn set_failures(&self, id: Uuid, failures: i32);
    /// The stored code of a channel.
    async fn code(&self, channel: Uuid) -> Option<StoredCode>;
    /// Writes a code row the port did not make.
    async fn put_code(&self, channel: Uuid, code: &str, expires_at: Timestamp, attempts: i32);
    /// Every link token.
    async fn links(&self) -> Vec<StoredLink>;
    /// Writes a link token expiring `expires_in_secs` from the DATABASE's now (negative: expired).
    async fn put_link(&self, user: Uuid, token: &str, expires_in_secs: i64, used: bool);
    /// The dead letters, oldest first.
    async fn letters(&self) -> Vec<StoredLetter>;
    /// Writes `count` seed dead letters.
    async fn seed_letters(&self, count: usize);
    /// The database's now (whole seconds).
    async fn db_now(&self) -> Timestamp;
}

fn at(base: Timestamp, secs: i64) -> Timestamp {
    datetime::plus_seconds(base, secs)
}

fn new_channel(
    id: Uuid,
    user: Uuid,
    kind: &str,
    config: &str,
    created_at: Timestamp,
) -> NewPersonalChannel {
    NewPersonalChannel {
        id,
        user_id: user,
        channel_type: kind.to_string(),
        config_json: config.to_string(),
        display_name: None,
        created_at,
    }
}

async fn make(
    port: &dyn PersonalChannels,
    fixture: &dyn PersonalFixture,
    user: Uuid,
    kind: &str,
    config: &str,
    created_at: Timestamp,
) -> Uuid {
    let id = fixture.id().await;
    let outcome = port
        .create_channel(&new_channel(id, user, kind, config, created_at), 1000)
        .await
        .expect("a channel is stored");
    assert_eq!(outcome, ChannelInsert::Created, "the fixture's own channel");
    id
}

/// Every section on one implementation.
pub async fn port_contract_personal_channels(
    port: &dyn PersonalChannels,
    fixture: &dyn PersonalFixture,
) {
    contract_cap(port, fixture).await;
    contract_personal_only(port, fixture).await;
    contract_reads_and_rename(port, fixture).await;
    contract_delete_unit(port, fixture).await;
    contract_codes(port, fixture).await;
    contract_attempts(port, fixture).await;
    contract_lifetime(port, fixture).await;
    contract_verify(port, fixture).await;
    contract_links(port, fixture).await;
    contract_dead_letters(port, fixture).await;
}

/// `cap`.
pub async fn contract_cap(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let (user, other) = (fixture.user().await, fixture.user().await);
    let mut emails = Vec::new();
    for n in 0..10 {
        let id = fixture.id().await;
        let channel = new_channel(
            id,
            user,
            "Email",
            &format!(r#"{{"email":"cap{n}@vezha.test"}}"#),
            now,
        );
        assert_eq!(
            port.create_channel(&channel, 10).await.expect("create"),
            ChannelInsert::Created,
            "RULE cap: the {n}th Email channel is under the cap of 10"
        );
        emails.push(id);
    }
    let refused = new_channel(
        fixture.id().await,
        user,
        "Email",
        r#"{"email":"over@vezha.test"}"#,
        now,
    );
    assert_eq!(
        port.create_channel(&refused, 10).await.expect("create"),
        ChannelInsert::CapReached,
        "RULE cap: the 11th unverified Email channel is refused"
    );
    assert!(
        fixture.channel(refused.id).await.is_none(),
        "RULE cap: a refused channel is not stored"
    );
    let stored = fixture.channel(emails[0]).await.expect("stored");
    assert!(!stored.verified, "RULE cap: a stored channel is unverified");
    // a Telegram channel is not counted and not capped
    let telegram = new_channel(
        fixture.id().await,
        user,
        "Telegram",
        r#"{"chat_id":7}"#,
        now,
    );
    assert_eq!(
        port.create_channel(&telegram, 10).await.expect("create"),
        ChannelInsert::Created,
        "RULE cap: only Email channels are capped"
    );
    // another user's count is his own
    let others = new_channel(
        fixture.id().await,
        other,
        "Email",
        r#"{"email":"o@vezha.test"}"#,
        now,
    );
    assert_eq!(
        port.create_channel(&others, 10).await.expect("create"),
        ChannelInsert::Created,
        "RULE cap: the cap is per user"
    );
    // a VERIFIED channel does not count
    fixture.set_verified(emails[0], true).await;
    let again = new_channel(
        fixture.id().await,
        user,
        "Email",
        r#"{"email":"again@vezha.test"}"#,
        now,
    );
    assert_eq!(
        port.create_channel(&again, 10).await.expect("create"),
        ChannelInsert::Created,
        "RULE cap: a verified Email channel does not count against the cap"
    );
    let once_more = new_channel(
        fixture.id().await,
        user,
        "Email",
        r#"{"email":"more@vezha.test"}"#,
        now,
    );
    assert_eq!(
        port.create_channel(&once_more, 10).await.expect("create"),
        ChannelInsert::CapReached,
        "RULE cap: the cap is reached again after the freed place was used"
    );
    // a CLUSTER channel of the user is not counted either
    fixture.cluster_channel(other).await;
    let for_other = new_channel(
        fixture.id().await,
        other,
        "Email",
        r#"{"email":"o2@vezha.test"}"#,
        now,
    );
    assert_eq!(
        port.create_channel(&for_other, 1).await.expect("create"),
        ChannelInsert::CapReached,
        "RULE cap: a cap of 1 refuses the second unverified Email channel"
    );
    let third = fixture.user().await;
    fixture.cluster_channel(third).await;
    let mine = new_channel(
        fixture.id().await,
        third,
        "Email",
        r#"{"email":"t@vezha.test"}"#,
        now,
    );
    assert_eq!(
        port.create_channel(&mine, 1).await.expect("create"),
        ChannelInsert::Created,
        "RULE personal-only: a channel of a cluster is not one of the user's unverified Email channels"
    );
}

/// `personal-only`.
pub async fn contract_personal_only(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster_channel(user).await;
    let before = fixture.channel(cluster).await.expect("the cluster channel");
    assert!(before.cluster, "the fixture's channel is a cluster's");
    assert!(
        port.list_channels(user).await.expect("list").is_empty(),
        "RULE personal-only: a cluster channel is never listed, even one this user made"
    );
    assert_eq!(
        port.find_channel(cluster).await.expect("find"),
        None,
        "RULE personal-only: a cluster channel is not found"
    );
    assert_eq!(
        port.channel_owner(cluster).await.expect("owner"),
        None,
        "RULE personal-only: a cluster channel has no personal owner"
    );
    assert_eq!(
        port.rename_channel(cluster, user, Some("hijack"))
            .await
            .expect("rename"),
        None,
        "RULE personal-only: a cluster channel is not renamed through the personal route"
    );
    fixture.put_code(cluster, "123456", at(now, 600), 0).await;
    port.delete_channel(cluster).await.expect("delete");
    let after = fixture.channel(cluster).await;
    assert_eq!(
        after.as_ref().map(|c| c.display_name.clone()),
        Some(before.display_name.clone()),
        "RULE personal-only: a cluster channel is not deleted or renamed by the personal route"
    );
    assert_eq!(
        port.take_lifetime_attempt(cluster, now, at(now, 86_400), 25)
            .await
            .expect("attempt"),
        LifetimeAttempt::Locked,
        "RULE personal-only: no lifetime attempt is taken on a cluster channel"
    );
    port.verify_channel(cluster).await.expect("verify");
    assert_eq!(
        fixture.channel(cluster).await.map(|c| c.verified),
        Some(false),
        "RULE personal-only: a cluster channel is not marked verified by the personal route"
    );
}

/// Reads and the rename.
pub async fn contract_reads_and_rename(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let (user, other) = (fixture.user().await, fixture.user().await);
    let newer = make(
        port,
        fixture,
        user,
        "Email",
        r#"{"email":"b@vezha.test"}"#,
        at(now, -10),
    )
    .await;
    let older = make(
        port,
        fixture,
        user,
        "Telegram",
        r#"{"chat_id":1}"#,
        at(now, -100),
    )
    .await;
    let foreign = make(
        port,
        fixture,
        other,
        "Email",
        r#"{"email":"f@vezha.test"}"#,
        at(now, -50),
    )
    .await;
    let listed = port.list_channels(user).await.expect("list");
    assert_eq!(
        listed.iter().map(|c| c.id).collect::<Vec<_>>(),
        [older, newer],
        "RULE reads: the channels of the user, OLDEST first, and nobody else's"
    );
    assert_eq!(listed[0].user_id, user);
    assert_eq!(listed[0].channel_type, "Telegram");
    assert_eq!(listed[1].config_json, r#"{"email":"b@vezha.test"}"#);
    assert!(!listed[1].verified);
    assert_eq!(
        port.channel_owner(foreign).await.expect("owner"),
        Some(other),
        "RULE reads: the owner of a personal channel"
    );
    assert_eq!(
        port.channel_owner(fixture.id().await).await.expect("owner"),
        None
    );
    assert_eq!(
        port.find_channel(newer)
            .await
            .expect("find")
            .map(|c| (c.id, c.user_id)),
        Some((newer, user))
    );
    // the rename
    let renamed = port
        .rename_channel(newer, user, Some("Night shift"))
        .await
        .expect("rename")
        .expect("the owner's channel");
    assert_eq!(renamed.display_name.as_deref(), Some("Night shift"));
    assert_eq!(
        port.rename_channel(newer, other, Some("Mine now"))
            .await
            .expect("rename"),
        None,
        "RULE own-only: another user's channel is not renamed"
    );
    assert_eq!(
        fixture.channel(newer).await.map(|c| c.display_name),
        Some(Some("Night shift".to_string())),
        "RULE own-only: and it is unchanged"
    );
    assert_eq!(
        port.rename_channel(fixture.id().await, user, Some("x"))
            .await
            .expect("rename"),
        None,
        "RULE own-only: an unknown id is nothing"
    );
    let cleared = port
        .rename_channel(newer, user, None)
        .await
        .expect("rename")
        .expect("row");
    assert_eq!(
        cleared.display_name, None,
        "RULE own-only: a name is cleared by None"
    );
}

/// `delete-unit`.
pub async fn contract_delete_unit(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let (user, other) = (fixture.user().await, fixture.user().await);
    let doomed = make(
        port,
        fixture,
        user,
        "Email",
        r#"{"email":"d@vezha.test"}"#,
        now,
    )
    .await;
    let kept = make(
        port,
        fixture,
        other,
        "Email",
        r#"{"email":"k@vezha.test"}"#,
        now,
    )
    .await;
    port.store_verification_code(doomed, "111111", at(now, 600))
        .await
        .expect("code");
    port.store_verification_code(kept, "222222", at(now, 600))
        .await
        .expect("code");
    port.delete_channel(doomed).await.expect("delete");
    assert!(
        fixture.channel(doomed).await.is_none(),
        "RULE delete-unit: the channel is gone"
    );
    assert!(
        fixture.code(doomed).await.is_none(),
        "RULE delete-unit: and its stored code went with it"
    );
    assert!(
        fixture.channel(kept).await.is_some() && fixture.code(kept).await.is_some(),
        "RULE delete-unit: another channel and its code are untouched"
    );
    port.delete_channel(fixture.id().await)
        .await
        .expect("deleting nothing is not an error");
}

/// `code`.
pub async fn contract_codes(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let user = fixture.user().await;
    let channel = make(
        port,
        fixture,
        user,
        "Email",
        r#"{"email":"c@vezha.test"}"#,
        now,
    )
    .await;
    assert_eq!(
        port.resend_guard_expiry(channel).await.expect("guard"),
        None
    );
    port.store_verification_code(channel, "123456", at(now, 600))
        .await
        .expect("store");
    assert_eq!(
        port.resend_guard_expiry(channel).await.expect("guard"),
        Some(at(now, 600)),
        "RULE code: the resend guard reads the expiry of the stored code"
    );
    port.take_verify_attempt(channel, now, 5)
        .await
        .expect("attempt");
    port.take_verify_attempt(channel, now, 5)
        .await
        .expect("attempt");
    assert_eq!(fixture.code(channel).await.map(|c| c.attempts), Some(2));
    port.store_verification_code(channel, "654321", at(now, 900))
        .await
        .expect("store");
    let stored = fixture.code(channel).await.expect("code");
    assert_eq!(
        (stored.code.as_str(), stored.attempts, stored.expires_at),
        ("654321", 0, at(now, 900)),
        "RULE code: a fresh code replaces the old one and starts its attempts again at 0"
    );
}

/// `attempts`.
pub async fn contract_attempts(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let user = fixture.user().await;
    let channel = make(
        port,
        fixture,
        user,
        "Email",
        r#"{"email":"a@vezha.test"}"#,
        now,
    )
    .await;
    let neighbour = make(
        port,
        fixture,
        user,
        "Email",
        r#"{"email":"n@vezha.test"}"#,
        now,
    )
    .await;
    assert_eq!(
        port.take_verify_attempt(channel, now, 5)
            .await
            .expect("attempt"),
        VerifyAttempt::NoCode,
        "RULE attempts: a channel with no code has no code"
    );
    port.store_verification_code(channel, "123456", at(now, 600))
        .await
        .expect("store");
    port.store_verification_code(neighbour, "999999", at(now, 600))
        .await
        .expect("store");
    for n in 1..=5 {
        assert_eq!(
            port.take_verify_attempt(channel, now, 5)
                .await
                .expect("attempt"),
            VerifyAttempt::Compare("123456".to_string(), n),
            "RULE attempts: guess {n} of 5 is handed out with its count"
        );
    }
    for _ in 0..3 {
        assert_eq!(
            port.take_verify_attempt(channel, now, 5)
                .await
                .expect("attempt"),
            VerifyAttempt::UsedUp,
            "RULE attempts: the sixth guess and every later one find the code used up"
        );
    }
    assert_eq!(
        fixture.code(channel).await.map(|c| c.attempts),
        Some(5),
        "RULE attempts: a refused guess takes nothing"
    );
    assert_eq!(
        fixture.code(neighbour).await.map(|c| c.attempts),
        Some(0),
        "RULE attempts: another channel's code is untouched"
    );
    // expiry: at the instant it expires it is gone (`expires_at > now`)
    assert_eq!(
        port.take_verify_attempt(channel, at(now, 600), 5)
            .await
            .expect("attempt"),
        VerifyAttempt::NoCode,
        "RULE attempts: a code is expired AT its expiry instant, whatever its attempts"
    );
    assert_eq!(
        port.take_verify_attempt(neighbour, at(now, 599), 5)
            .await
            .expect("attempt"),
        VerifyAttempt::Compare("999999".to_string(), 1),
        "RULE attempts: one second before its expiry a code is still good"
    );
    port.store_verification_code(channel, "777777", at(now, 600))
        .await
        .expect("store");
    assert_eq!(
        port.take_verify_attempt(channel, now, 5)
            .await
            .expect("attempt"),
        VerifyAttempt::Compare("777777".to_string(), 1),
        "RULE attempts: a new code starts again"
    );
}

/// `lifetime`.
pub async fn contract_lifetime(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let user = fixture.user().await;
    let channel = make(
        port,
        fixture,
        user,
        "Email",
        r#"{"email":"l@vezha.test"}"#,
        now,
    )
    .await;
    let lock_until = at(now, 86_400);
    for n in 1..=24 {
        assert_eq!(
            port.take_lifetime_attempt(channel, now, lock_until, 25)
                .await
                .expect("attempt"),
            LifetimeAttempt::Taken(n),
            "RULE lifetime: failure {n} is counted"
        );
    }
    assert_eq!(
        fixture.channel(channel).await.and_then(|c| c.locked_until),
        None,
        "RULE lifetime: the lock starts at the cap, not before"
    );
    assert_eq!(
        port.take_lifetime_attempt(channel, now, lock_until, 25)
            .await
            .expect("attempt"),
        LifetimeAttempt::Taken(25),
        "RULE lifetime: the 25th attempt is still taken"
    );
    assert_eq!(
        fixture.channel(channel).await.and_then(|c| c.locked_until),
        Some(lock_until),
        "RULE lifetime: and it starts the lock"
    );
    for _ in 0..3 {
        assert_eq!(
            port.take_lifetime_attempt(channel, at(now, 10), lock_until, 25)
                .await
                .expect("attempt"),
            LifetimeAttempt::Locked,
            "RULE lifetime: a running lock refuses"
        );
    }
    assert_eq!(
        fixture.channel(channel).await.map(|c| c.failures),
        Some(25),
        "RULE lifetime: a refusal counts nothing"
    );
    assert_eq!(
        port.take_lifetime_attempt(channel, at(now, 86_399), lock_until, 25)
            .await
            .expect("attempt"),
        LifetimeAttempt::Locked,
        "RULE lifetime: the lock holds until its instant"
    );
    assert_eq!(
        port.take_lifetime_attempt(channel, lock_until, at(lock_until, 86_400), 25)
            .await
            .expect("attempt"),
        LifetimeAttempt::Taken(1),
        "RULE lifetime: at its instant the lock has run out and a new period starts at 1"
    );
    let after = fixture.channel(channel).await.expect("row");
    assert_eq!(
        (after.failures, after.locked_until),
        (1, None),
        "RULE lifetime: the new period is unlocked"
    );
    assert_eq!(
        port.take_lifetime_attempt(fixture.id().await, now, lock_until, 25)
            .await
            .expect("attempt"),
        LifetimeAttempt::Locked,
        "RULE lifetime: no row, no attempt"
    );
}

/// `verify`.
pub async fn contract_verify(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let user = fixture.user().await;
    let channel = make(
        port,
        fixture,
        user,
        "Email",
        r#"{"email":"v@vezha.test"}"#,
        now,
    )
    .await;
    let neighbour = make(
        port,
        fixture,
        user,
        "Email",
        r#"{"email":"w@vezha.test"}"#,
        now,
    )
    .await;
    for _ in 0..25 {
        port.take_lifetime_attempt(channel, now, at(now, 86_400), 25)
            .await
            .expect("attempt");
    }
    port.store_verification_code(channel, "123456", at(now, 600))
        .await
        .expect("store");
    port.store_verification_code(neighbour, "654321", at(now, 600))
        .await
        .expect("store");
    assert_eq!(
        fixture
            .channel(channel)
            .await
            .map(|c| (c.failures, c.locked_until.is_some())),
        Some((25, true))
    );
    port.verify_channel(channel).await.expect("verify");
    let row = fixture.channel(channel).await.expect("row");
    assert_eq!(
        (row.verified, row.failures, row.locked_until),
        (true, 0, None),
        "RULE verify: verified, the failure count and the lock cleared"
    );
    assert!(
        fixture.code(channel).await.is_none(),
        "RULE verify: the code is consumed"
    );
    assert!(
        fixture.code(neighbour).await.is_some()
            && fixture
                .channel(neighbour)
                .await
                .is_some_and(|c| !c.verified),
        "RULE verify: another channel is untouched"
    );
}

/// `links`.
pub async fn contract_links(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let (user, other) = (fixture.user().await, fixture.user().await);
    let id = fixture.id().await;
    port.store_telegram_link(id, user, "hash-ok", at(now, 900))
        .await
        .expect("store");
    assert!(
        port.store_telegram_link(fixture.id().await, user, "hash-ok", at(now, 900))
            .await
            .is_err(),
        "RULE links: a token column is unique"
    );
    let channel = fixture.id().await;
    let spellings = vec!["unknown".to_string(), "hash-ok".to_string()];
    assert_eq!(
        port.redeem_telegram_link(&spellings, channel, r#"{"chat_id":42}"#)
            .await
            .expect("redeem"),
        Some(user),
        "RULE links: a live token is redeemed for its user, under any of the spellings"
    );
    let made = port
        .find_channel(channel)
        .await
        .expect("find")
        .expect("RULE links: a consumed token has its channel");
    assert_eq!(
        (
            made.user_id,
            made.channel_type.as_str(),
            made.config_json.as_str(),
            made.verified
        ),
        (user, "Telegram", r#"{"chat_id":42}"#, true),
        "RULE links: the channel is a VERIFIED Telegram one with the chat id"
    );
    assert!(
        fixture
            .links()
            .await
            .iter()
            .any(|l| l.token == "hash-ok" && l.used),
        "RULE links: the token is marked used"
    );
    assert_eq!(
        port.redeem_telegram_link(&spellings, fixture.id().await, r#"{"chat_id":43}"#)
            .await
            .expect("redeem"),
        None,
        "RULE links: a token is redeemed ONCE"
    );
    assert_eq!(
        port.list_channels(user).await.expect("list").len(),
        1,
        "RULE links: and makes one channel"
    );
    // expired and used rows
    fixture.put_link(other, "hash-late", -1, false).await;
    fixture.put_link(other, "hash-spent", 600, true).await;
    for token in ["hash-late", "hash-spent", "hash-nobody"] {
        let before = port.list_channels(other).await.expect("list").len();
        assert_eq!(
            port.redeem_telegram_link(&[token.to_string()], fixture.id().await, "{}")
                .await
                .expect("redeem"),
            None,
            "RULE links: an expired, a used and an unknown token redeem nothing ({token})"
        );
        assert_eq!(
            port.list_channels(other).await.expect("list").len(),
            before,
            "RULE links: and make no channel"
        );
    }
    assert!(
        fixture
            .links()
            .await
            .iter()
            .filter(|l| l.token == "hash-late")
            .all(|l| !l.used),
        "RULE links: a refused redemption does not mark the token"
    );
    // a consumed token always has its channel: a refused channel insert leaves the token unused
    fixture.put_link(other, "hash-atomic", 600, false).await;
    let taken = make(port, fixture, other, "Telegram", r#"{"chat_id":1}"#, now).await;
    assert!(
        port.redeem_telegram_link(&["hash-atomic".to_string()], taken, "{}")
            .await
            .is_err(),
        "RULE links: a channel id that exists makes the redemption fail"
    );
    assert!(
        fixture
            .links()
            .await
            .iter()
            .filter(|l| l.token == "hash-atomic")
            .all(|l| !l.used),
        "RULE links: a redemption whose channel could not be made leaves the token UNUSED"
    );
    // the sweep
    for (token, secs) in [
        ("old-1", -2 * 86_400),
        ("old-2", -3 * 86_400),
        ("old-3", -90_000),
        ("recent", -43_200),
        ("live", 600),
    ] {
        fixture.put_link(user, token, secs, token == "old-2").await;
    }
    assert_eq!(
        port.sweep_expired_telegram_links(86_400, 2)
            .await
            .expect("sweep"),
        2,
        "RULE links: the sweep takes at most `limit` rows"
    );
    assert_eq!(
        port.sweep_expired_telegram_links(86_400, 100)
            .await
            .expect("sweep"),
        1,
        "RULE links: the rest of the rows expired more than a day ago go, used or not"
    );
    let left: Vec<String> = fixture.links().await.into_iter().map(|l| l.token).collect();
    for token in ["recent", "live", "hash-late"] {
        assert!(
            left.iter().any(|t| t == token),
            "RULE links: {token} is not swept (it expired less than a day ago or lives)"
        );
    }
    assert!(
        !left.iter().any(|t| t.starts_with("old-")),
        "RULE links: the old ones are gone"
    );
}

/// `dead-letters`.
pub async fn contract_dead_letters(port: &dyn PersonalChannels, fixture: &dyn PersonalFixture) {
    let now = fixture.db_now().await;
    let (user, other) = (fixture.user().await, fixture.user().await);
    let config = r#"{"email":"twin@vezha.test"}"#;
    let older = make(port, fixture, user, "Email", config, at(now, -200)).await;
    let _newer = make(port, fixture, user, "Email", config, at(now, -100)).await;
    let incident = fixture.id().await;
    let letter = |channel_type: &str, kind: &str| DeadLetterRecord {
        incident_id: Some(incident),
        kind: kind.to_string(),
        channel_type: channel_type.to_string(),
        attempts: 3,
        error_class: "timeout".to_string(),
    };
    let base = fixture.letters().await.len();
    assert_eq!(
        port.record_dead_letter(user, config, &letter("Email", "alert"), 1000)
            .await
            .expect("letter"),
        Some(older),
        "RULE dead-letters: the channel named is the OLDEST of the identical ones"
    );
    assert_eq!(
        port.record_dead_letter(other, config, &letter("Email", "resolved"), 1000)
            .await
            .expect("letter"),
        None,
        "RULE dead-letters: another user's identical config is not this channel"
    );
    assert_eq!(
        port.record_dead_letter(user, config, &letter("Telegram", "other"), 1000)
            .await
            .expect("letter"),
        None,
        "RULE dead-letters: another type is not this channel"
    );
    let rows = fixture.letters().await;
    assert_eq!(
        rows.len(),
        base + 3,
        "RULE dead-letters: one row per letter"
    );
    let last = &rows[base];
    assert_eq!(
        (
            last.channel,
            last.incident,
            last.kind.as_str(),
            last.channel_type.as_str(),
            last.attempts,
            last.error_class.as_str()
        ),
        (Some(older), Some(incident), "alert", "Email", 3, "timeout"),
        "RULE dead-letters: the row holds the ids, the kind, the type, the attempts and the class"
    );
    assert_eq!(rows[base + 1].channel, None);
    // the prune: the newest `keep` rows stay
    fixture.seed_letters(10).await;
    for n in 0..4 {
        port.record_dead_letter(user, "{}", &letter("Email", &format!("n{n}")), 6)
            .await
            .expect("letter");
    }
    let rows = fixture.letters().await;
    assert_eq!(
        rows.len(),
        6,
        "RULE dead-letters: the table keeps its newest `keep` rows"
    );
    let kinds: Vec<&str> = rows.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(
        kinds[2..],
        ["n0", "n1", "n2", "n3"],
        "RULE dead-letters: the newest letters stay in order, the oldest rows go first: {kinds:?}"
    );
    port.record_dead_letter(user, "{}", &letter("Email", "n4"), 6)
        .await
        .expect("letter");
    assert_eq!(
        fixture.letters().await.len(),
        6,
        "RULE dead-letters: and it stays at `keep`"
    );
}

/// The failure contract: a failing store is an error on EVERY method (no method answers with a value it did not read).
pub async fn contract_a_failing_store_is_an_error(
    port: &dyn PersonalChannels,
    fixture: &dyn PersonalFixture,
    failing: &dyn Fn(Option<RepoError>),
) {
    let now = fixture.db_now().await;
    let (user, id) = (fixture.user().await, fixture.id().await);
    failing(Some(RepoError::Unavailable("scripted".into())));
    let letter = DeadLetterRecord {
        incident_id: None,
        kind: "alert".into(),
        channel_type: "Email".into(),
        attempts: 1,
        error_class: "timeout".into(),
    };
    let channel = new_channel(id, user, "Email", "{}", now);
    assert!(
        port.create_channel(&channel, 10).await.is_err(),
        "RULE fail-closed: create"
    );
    assert!(
        port.list_channels(user).await.is_err(),
        "RULE fail-closed: list"
    );
    assert!(
        port.find_channel(id).await.is_err(),
        "RULE fail-closed: find"
    );
    assert!(
        port.channel_owner(id).await.is_err(),
        "RULE fail-closed: owner"
    );
    assert!(
        port.rename_channel(id, user, None).await.is_err(),
        "RULE fail-closed: rename"
    );
    assert!(
        port.delete_channel(id).await.is_err(),
        "RULE fail-closed: delete"
    );
    assert!(
        port.resend_guard_expiry(id).await.is_err(),
        "RULE fail-closed: guard"
    );
    assert!(
        port.store_verification_code(id, "1", now).await.is_err(),
        "RULE fail-closed: store code"
    );
    assert!(
        port.take_verify_attempt(id, now, 5).await.is_err(),
        "RULE fail-closed: a failed read is never `NoCode` and never a guess that was not counted"
    );
    assert!(
        port.take_lifetime_attempt(id, now, now, 25).await.is_err(),
        "RULE fail-closed: a failed read is never `Locked` nor `Taken`"
    );
    assert!(
        port.verify_channel(id).await.is_err(),
        "RULE fail-closed: verify"
    );
    assert!(
        port.sweep_expired_telegram_links(1, 1).await.is_err(),
        "RULE fail-closed: sweep"
    );
    assert!(
        port.store_telegram_link(id, user, "t", now).await.is_err(),
        "RULE fail-closed: store link"
    );
    assert!(
        port.redeem_telegram_link(&["t".to_string()], id, "{}")
            .await
            .is_err(),
        "RULE fail-closed: redeem"
    );
    assert!(
        port.record_dead_letter(user, "{}", &letter, 10)
            .await
            .is_err(),
        "RULE fail-closed: dead letter"
    );
    failing(None);
}
