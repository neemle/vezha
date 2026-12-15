//! The personal-channel double (VEZHA-29 S-RAW-12): the rules of [`PersonalChannels`] over plain collections, a small database of its own:
//! channels (personal and the cluster's), the stored verification codes, the Telegram link tokens and the dead letters. The clock is the
//! DATABASE's clock of the Telegram statements (`NOW()` of the real statements); the methods that take `now` take it from the caller, as the
//! real ones do. `fail_with` scripts a failing store.
//!
//! The double plays the [`PersonalFixture`] of the contract suite for itself; the adapter's tests bring one over the real tables.
//!
//! One lock guards the whole state and a unit of work holds it from its first read to its last write (the user's advisory lock of the
//! real create and the row locks of the counters are the double's only lock); a unit that fails writes nothing, because nothing is written
//! before the last failure can happen.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use super::clock::ManualClock;
use super::contract_personal_channels::{
    PersonalFixture, StoredChannel, StoredCode, StoredLetter, StoredLink,
};
use crate::clock::Clock;
use crate::personal_channels::{
    ChannelInsert, CreateStep, DeadLetterRecord, DeleteStep, LifetimeAttempt, NewPersonalChannel,
    PersonalChannel, PersonalChannels, StepError as UnitError, VerifyAttempt, VerifyStep,
};
use crate::repo::RepoError;

struct Row {
    channel: PersonalChannel,
    /// A channel of a CLUSTER (`kind` set): never visible to the personal routes.
    cluster: bool,
    failures: i32,
}

struct Code {
    code: String,
    expires_at: Timestamp,
    attempts: i32,
}

struct Link {
    id: Uuid,
    user: Uuid,
    token: String,
    expires_at: Timestamp,
    used: bool,
}

struct Letter {
    id: i64,
    channel: Option<Uuid>,
    incident: Option<Uuid>,
    kind: String,
    channel_type: String,
    attempts: i32,
    error_class: String,
}

#[derive(Default)]
struct State {
    users: Vec<Uuid>,
    channels: Vec<Row>,
    codes: HashMap<Uuid, Code>,
    links: Vec<Link>,
    letters: Vec<Letter>,
    next_letter: i64,
    ids: u64,
}

/// A deliberate break of one rule of the port, for the PLANTS of `personal_channels_tests.rs`: the contract suite must be red on each
/// (rulebook 701.1: a test that cannot fail proves nothing). Only [`InMemoryPersonalChannels::planted`] builds a double with one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonalFlaw {
    /// The cap counts verified Email channels too.
    CapCountsVerified,
    /// The cap counts the channels of a cluster as the user's.
    CapCountsClusterChannels,
    /// A listing includes the channels of a cluster the user made.
    ListIncludesClusterChannels,
    /// A rename changes any user's channel.
    RenameAnyUser,
    /// A delete leaves the stored code behind.
    DeleteLeavesTheCode,
    /// A new code keeps the attempts of the old one.
    NewCodeKeepsAttempts,
    /// One guess too many is handed out.
    OneGuessTooMany,
    /// A code is still good at the instant it expires.
    CodeGoodAtItsInstant,
    /// A running lifetime lock does not refuse.
    LockIgnored,
    /// A verified channel keeps its code.
    VerifyKeepsTheCode,
    /// A redeemed token is not marked used (redeemable again).
    TokenNotConsumed,
    /// An expired token is redeemed.
    ExpiredTokenRedeemed,
    /// A token is marked used even when its channel cannot be made.
    TokenConsumedWhenTheInsertFails,
    /// The sweep ignores its limit.
    SweepIgnoresLimit,
    /// The dead letter names the NEWEST of identical channels.
    DeadLetterNewestChannel,
    /// The dead letter table is never pruned.
    NoPrune,
    /// A failing store reads as "no code" (fail OPEN).
    FailOpenNoCode,
}

/// The personal channels in memory.
pub struct InMemoryPersonalChannels {
    clock: Arc<ManualClock>,
    state: Mutex<State>,
    failure: Mutex<Option<RepoError>>,
    flaw: Option<PersonalFlaw>,
}

impl InMemoryPersonalChannels {
    /// A store whose database clock is `clock`.
    pub fn new(clock: Arc<ManualClock>) -> Self {
        InMemoryPersonalChannels {
            clock,
            state: Mutex::new(State {
                next_letter: 1,
                ..State::default()
            }),
            failure: Mutex::new(None),
            flaw: None,
        }
    }

    /// A store with ONE rule broken on purpose (a plant of the contract suite).
    pub fn planted(clock: Arc<ManualClock>, flaw: PersonalFlaw) -> Self {
        InMemoryPersonalChannels {
            flaw: Some(flaw),
            ..Self::new(clock)
        }
    }

    fn flawed(&self, flaw: PersonalFlaw) -> bool {
        self.flaw == Some(flaw)
    }

    /// Makes every call fail with `error` (`None` makes them work again).
    pub fn fail_with(&self, error: Option<RepoError>) {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = error;
    }

    fn check(&self) -> Result<(), RepoError> {
        match self
            .failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }
}

impl State {
    fn personal(&self, id: Uuid) -> Option<&Row> {
        self.channels
            .iter()
            .find(|row| row.channel.id == id && !row.cluster)
    }

    fn personal_mut(&mut self, id: Uuid) -> Option<&mut Row> {
        self.channels
            .iter_mut()
            .find(|row| row.channel.id == id && !row.cluster)
    }
}

#[async_trait]
impl PersonalChannels for InMemoryPersonalChannels {
    async fn create_channel(
        &self,
        channel: &NewPersonalChannel,
        unverified_email_cap: i64,
    ) -> Result<ChannelInsert, UnitError<CreateStep>> {
        self.check()
            .map_err(|e| UnitError::new(CreateStep::Begin, e))?;
        let mut state = self.state();
        if channel.channel_type == "Email" {
            let unverified = state
                .channels
                .iter()
                .filter(|row| {
                    row.channel.user_id == channel.user_id
                        && (!row.cluster || self.flawed(PersonalFlaw::CapCountsClusterChannels))
                        && row.channel.channel_type == "Email"
                        && (!row.channel.verified || self.flawed(PersonalFlaw::CapCountsVerified))
                })
                .count() as i64;
            if unverified >= unverified_email_cap {
                return Ok(ChannelInsert::CapReached);
            }
        }
        if state
            .channels
            .iter()
            .any(|row| row.channel.id == channel.id)
        {
            return Err(UnitError::new(
                CreateStep::Insert,
                RepoError::Conflict {
                    constraint: Some("notification_channels_pkey".into()),
                },
            ));
        }
        state.channels.push(Row {
            channel: PersonalChannel {
                id: channel.id,
                user_id: channel.user_id,
                channel_type: channel.channel_type.clone(),
                config_json: channel.config_json.clone(),
                display_name: channel.display_name.clone(),
                verified: false,
                created_at: channel.created_at,
                verify_locked_until: None,
            },
            cluster: false,
            failures: 0,
        });
        Ok(ChannelInsert::Created)
    }

    async fn list_channels(&self, user: Uuid) -> Result<Vec<PersonalChannel>, RepoError> {
        self.check()?;
        let state = self.state();
        let mut rows: Vec<&Row> = state
            .channels
            .iter()
            .filter(|row| {
                (!row.cluster || self.flawed(PersonalFlaw::ListIncludesClusterChannels))
                    && row.channel.user_id == user
            })
            .collect();
        rows.sort_by_key(|row| (row.channel.created_at, row.channel.id));
        Ok(rows.into_iter().map(|row| row.channel.clone()).collect())
    }

    async fn find_channel(&self, id: Uuid) -> Result<Option<PersonalChannel>, RepoError> {
        self.check()?;
        Ok(self.state().personal(id).map(|row| row.channel.clone()))
    }

    async fn channel_owner(&self, id: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.check()?;
        Ok(self.state().personal(id).map(|row| row.channel.user_id))
    }

    async fn rename_channel(
        &self,
        id: Uuid,
        user: Uuid,
        display_name: Option<&str>,
    ) -> Result<Option<PersonalChannel>, RepoError> {
        self.check()?;
        let mut state = self.state();
        Ok(state
            .personal_mut(id)
            .filter(|row| {
                row.channel.user_id == user || self.flaw == Some(PersonalFlaw::RenameAnyUser)
            })
            .map(|row| {
                row.channel.display_name = display_name.map(str::to_string);
                row.channel.clone()
            }))
    }

    async fn delete_channel(&self, id: Uuid) -> Result<(), UnitError<DeleteStep>> {
        self.check()
            .map_err(|e| UnitError::new(DeleteStep::Begin, e))?;
        let mut state = self.state();
        state
            .channels
            .retain(|row| !(row.channel.id == id && !row.cluster));
        if !self.flawed(PersonalFlaw::DeleteLeavesTheCode) {
            state.codes.remove(&id);
        }
        Ok(())
    }

    async fn resend_guard_expiry(&self, channel: Uuid) -> Result<Option<Timestamp>, RepoError> {
        self.check()?;
        Ok(self.state().codes.get(&channel).map(|code| code.expires_at))
    }

    async fn store_verification_code(
        &self,
        channel: Uuid,
        code: &str,
        expires_at: Timestamp,
    ) -> Result<(), RepoError> {
        self.check()?;
        let mut state = self.state();
        let attempts = if self.flawed(PersonalFlaw::NewCodeKeepsAttempts) {
            state.codes.get(&channel).map_or(0, |old| old.attempts)
        } else {
            0
        };
        state.codes.insert(
            channel,
            Code {
                code: code.to_string(),
                expires_at,
                attempts,
            },
        );
        Ok(())
    }

    async fn take_verify_attempt(
        &self,
        channel: Uuid,
        now: Timestamp,
        max_attempts: i32,
    ) -> Result<VerifyAttempt, RepoError> {
        if self.flawed(PersonalFlaw::FailOpenNoCode) && self.check().is_err() {
            return Ok(VerifyAttempt::NoCode);
        }
        self.check()?;
        let mut state = self.state();
        let Some(code) = state.codes.get_mut(&channel) else {
            return Ok(VerifyAttempt::NoCode);
        };
        let expired = if self.flawed(PersonalFlaw::CodeGoodAtItsInstant) {
            code.expires_at < now
        } else {
            code.expires_at <= now
        };
        if expired {
            return Ok(VerifyAttempt::NoCode);
        }
        let max_attempts = max_attempts + i32::from(self.flawed(PersonalFlaw::OneGuessTooMany));
        if code.attempts < max_attempts {
            code.attempts += 1;
            return Ok(VerifyAttempt::Compare(code.code.clone(), code.attempts));
        }
        Ok(VerifyAttempt::UsedUp)
    }

    async fn take_lifetime_attempt(
        &self,
        channel: Uuid,
        now: Timestamp,
        locked_until: Timestamp,
        failure_cap: i32,
    ) -> Result<LifetimeAttempt, RepoError> {
        self.check()?;
        let mut state = self.state();
        let Some(row) = state.personal_mut(channel) else {
            return Ok(LifetimeAttempt::Locked);
        };
        if row
            .channel
            .verify_locked_until
            .is_some_and(|until| until > now)
            && !self.flawed(PersonalFlaw::LockIgnored)
        {
            return Ok(LifetimeAttempt::Locked);
        }
        let next = if row.channel.verify_locked_until.is_none() {
            row.failures + 1
        } else {
            1
        };
        row.failures = next;
        row.channel.verify_locked_until = (next >= failure_cap).then_some(locked_until);
        Ok(LifetimeAttempt::Taken(next))
    }

    async fn verify_channel(&self, channel: Uuid) -> Result<(), UnitError<VerifyStep>> {
        self.check()
            .map_err(|e| UnitError::new(VerifyStep::Begin, e))?;
        let mut state = self.state();
        if let Some(row) = state.personal_mut(channel) {
            row.channel.verified = true;
            row.failures = 0;
            row.channel.verify_locked_until = None;
        }
        if !self.flawed(PersonalFlaw::VerifyKeepsTheCode) {
            state.codes.remove(&channel);
        }
        Ok(())
    }

    async fn sweep_expired_telegram_links(
        &self,
        older_than_secs: i64,
        limit: i64,
    ) -> Result<u64, RepoError> {
        self.check()?;
        let cutoff = datetime::minus_seconds(self.now(), older_than_secs);
        let mut state = self.state();
        let mut taken = 0_i64;
        let unlimited = self.flawed(PersonalFlaw::SweepIgnoresLimit);
        state.links.retain(|link| {
            if (unlimited || taken < limit) && link.expires_at < cutoff {
                taken += 1;
                false
            } else {
                true
            }
        });
        Ok(taken as u64)
    }

    async fn store_telegram_link(
        &self,
        id: Uuid,
        user: Uuid,
        token_hash: &str,
        expires_at: Timestamp,
    ) -> Result<(), RepoError> {
        self.check()?;
        let mut state = self.state();
        if state
            .links
            .iter()
            .any(|link| link.id == id || link.token == token_hash)
        {
            return Err(RepoError::Conflict {
                constraint: Some("telegram_link_tokens_pkey".into()),
            });
        }
        state.links.push(Link {
            id,
            user,
            token: token_hash.to_string(),
            expires_at,
            used: false,
        });
        Ok(())
    }

    async fn redeem_telegram_link(
        &self,
        spellings: &[String],
        channel_id: Uuid,
        config_json: &str,
    ) -> Result<Option<Uuid>, RepoError> {
        self.check()?;
        let now = self.now();
        let mut state = self.state();
        let matching: Vec<usize> = state
            .links
            .iter()
            .enumerate()
            .filter(|(_, link)| {
                spellings.contains(&link.token)
                    && (!link.used || self.flawed(PersonalFlaw::TokenNotConsumed))
                    && (link.expires_at > now || self.flawed(PersonalFlaw::ExpiredTokenRedeemed))
            })
            .map(|(at, _)| at)
            .collect();
        // the unit: the channel is made for every token the update returned; a failed insert (the id exists, or a second row would insert
        // it twice) leaves every token unused
        let mut made: Vec<Uuid> = Vec::new();
        let mut taken_id = state
            .channels
            .iter()
            .any(|row| row.channel.id == channel_id);
        for at in &matching {
            if taken_id {
                if self.flawed(PersonalFlaw::TokenConsumedWhenTheInsertFails) {
                    for marked in &matching {
                        state.links[*marked].used = true;
                    }
                }
                return Err(RepoError::Conflict {
                    constraint: Some("notification_channels_pkey".into()),
                });
            }
            made.push(state.links[*at].user);
            taken_id = true;
        }
        for (position, at) in matching.iter().enumerate() {
            state.links[*at].used = !self.flawed(PersonalFlaw::TokenNotConsumed);
            if position == 0 {
                let user = state.links[*at].user;
                state.channels.push(Row {
                    channel: PersonalChannel {
                        id: channel_id,
                        user_id: user,
                        channel_type: "Telegram".to_string(),
                        config_json: config_json.to_string(),
                        display_name: None,
                        verified: true,
                        created_at: now,
                        verify_locked_until: None,
                    },
                    cluster: false,
                    failures: 0,
                });
            }
        }
        Ok(made.first().copied())
    }

    async fn record_dead_letter(
        &self,
        user: Uuid,
        config_json: &str,
        letter: &DeadLetterRecord,
        keep: i64,
    ) -> Result<Option<Uuid>, RepoError> {
        self.check()?;
        let mut state = self.state();
        let mut candidates: Vec<&Row> = state
            .channels
            .iter()
            .filter(|row| {
                row.channel.user_id == user
                    && row.channel.channel_type == letter.channel_type
                    && row.channel.config_json == config_json
            })
            .collect();
        candidates.sort_by_key(|row| (row.channel.created_at, row.channel.id));
        let channel = if self.flawed(PersonalFlaw::DeadLetterNewestChannel) {
            candidates.last()
        } else {
            candidates.first()
        }
        .map(|row| row.channel.id);
        let id = state.next_letter;
        state.next_letter += 1;
        state.letters.push(Letter {
            id,
            channel,
            incident: letter.incident_id,
            kind: letter.kind.clone(),
            channel_type: letter.channel_type.clone(),
            attempts: letter.attempts,
            error_class: letter.error_class.clone(),
        });
        // DELETE .. WHERE id <= (SELECT id .. ORDER BY id DESC OFFSET keep LIMIT 1): the row `keep` places from the newest and every older
        let mut ids: Vec<i64> = state.letters.iter().map(|l| l.id).collect();
        ids.sort_unstable_by(|a, b| b.cmp(a));
        if let Some(cut) = usize::try_from(keep).ok().and_then(|k| ids.get(k)).copied()
            && !self.flawed(PersonalFlaw::NoPrune)
        {
            state.letters.retain(|l| l.id > cut);
        }
        Ok(channel)
    }
}

#[async_trait]
impl PersonalFixture for InMemoryPersonalChannels {
    async fn user(&self) -> Uuid {
        let mut state = self.state();
        state.ids += 1;
        let id = Uuid::from_u128(0x5000_0000_0000_0000_0000_0000_0000_0000 + u128::from(state.ids));
        state.users.push(id);
        id
    }

    async fn id(&self) -> Uuid {
        let mut state = self.state();
        state.ids += 1;
        Uuid::from_u128(0x6000_0000_0000_0000_0000_0000_0000_0000 + u128::from(state.ids))
    }

    async fn cluster_channel(&self, creator: Uuid) -> Uuid {
        let mut state = self.state();
        state.ids += 1;
        let id = Uuid::from_u128(0x7000_0000_0000_0000_0000_0000_0000_0000 + u128::from(state.ids));
        let now = self.now();
        state.channels.push(Row {
            channel: PersonalChannel {
                id,
                user_id: creator,
                channel_type: "Email".to_string(),
                config_json: r#"{"email":"cluster@vezha.test"}"#.to_string(),
                display_name: Some("the cluster's pager".to_string()),
                verified: false,
                created_at: now,
                verify_locked_until: None,
            },
            cluster: true,
            failures: 0,
        });
        id
    }

    async fn channel(&self, id: Uuid) -> Option<StoredChannel> {
        self.state()
            .channels
            .iter()
            .find(|row| row.channel.id == id)
            .map(|row| StoredChannel {
                verified: row.channel.verified,
                failures: row.failures,
                locked_until: row.channel.verify_locked_until,
                display_name: row.channel.display_name.clone(),
                cluster: row.cluster,
            })
    }

    async fn set_verified(&self, id: Uuid, verified: bool) {
        if let Some(row) = self
            .state()
            .channels
            .iter_mut()
            .find(|row| row.channel.id == id)
        {
            row.channel.verified = verified;
        }
    }

    async fn set_failures(&self, id: Uuid, failures: i32) {
        if let Some(row) = self
            .state()
            .channels
            .iter_mut()
            .find(|row| row.channel.id == id)
        {
            row.failures = failures;
        }
    }

    async fn code(&self, channel: Uuid) -> Option<StoredCode> {
        self.state().codes.get(&channel).map(|code| StoredCode {
            code: code.code.clone(),
            attempts: code.attempts,
            expires_at: code.expires_at,
        })
    }

    async fn put_code(&self, channel: Uuid, code: &str, expires_at: Timestamp, attempts: i32) {
        self.state().codes.insert(
            channel,
            Code {
                code: code.to_string(),
                expires_at,
                attempts,
            },
        );
    }

    async fn links(&self) -> Vec<StoredLink> {
        self.state()
            .links
            .iter()
            .map(|link| StoredLink {
                user: link.user,
                token: link.token.clone(),
                used: link.used,
            })
            .collect()
    }

    async fn put_link(&self, user: Uuid, token: &str, expires_in_secs: i64, used: bool) {
        let expires_at = datetime::plus_seconds(self.now(), expires_in_secs);
        let mut state = self.state();
        state.ids += 1;
        let id = Uuid::from_u128(0x8000_0000_0000_0000_0000_0000_0000_0000 + u128::from(state.ids));
        state.links.push(Link {
            id,
            user,
            token: token.to_string(),
            expires_at,
            used,
        });
    }

    async fn letters(&self) -> Vec<StoredLetter> {
        let state = self.state();
        let mut letters: Vec<&Letter> = state.letters.iter().collect();
        letters.sort_by_key(|l| l.id);
        letters
            .into_iter()
            .map(|l| StoredLetter {
                channel: l.channel,
                incident: l.incident,
                kind: l.kind.clone(),
                channel_type: l.channel_type.clone(),
                attempts: l.attempts,
                error_class: l.error_class.clone(),
            })
            .collect()
    }

    async fn seed_letters(&self, count: usize) {
        let mut state = self.state();
        for _ in 0..count {
            let id = state.next_letter;
            state.next_letter += 1;
            state.letters.push(Letter {
                id,
                channel: None,
                incident: None,
                kind: "seed".to_string(),
                channel_type: "Email".to_string(),
                attempts: 1,
                error_class: "timeout".to_string(),
            });
        }
    }

    async fn db_now(&self) -> Timestamp {
        self.now()
    }
}
