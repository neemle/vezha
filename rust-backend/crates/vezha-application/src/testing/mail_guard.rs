//! The mail-guard double (VEZHA-29 S-RAW-12): the rules of [`MailGuard`] over plain collections: the day counters and the two send logs
//! (the array of send instants of a key and the last one). The instants are the caller's (`now` is a parameter of every method that
//! compares), so the double needs no clock. `fail_with` scripts a failing store (every call fails: the limit's store cannot be read).
//!
//! One lock guards the whole state and each method holds it from its first read to its last write: the row locks of the real unit are the
//! double's only lock.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use super::contract_mail_guard::MailGuardFixture;
use crate::mail_guard::{MailGuard, SendDecision, SendKey};
use crate::repo::RepoError;

const HOUR: i64 = 3600;
const DAY: i64 = 24 * 3600;

#[derive(Clone)]
struct Log {
    sent_at: Vec<Timestamp>,
    last_sent_at: Timestamp,
}

#[derive(Default)]
struct State {
    days: HashMap<Timestamp, i64>,
    addresses: HashMap<String, Log>,
    users: HashMap<Uuid, Log>,
}

/// A deliberate break of one rule of the port, for the PLANTS of `mail_guard_tests.rs` (the contract suite must be red on each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailFlaw {
    /// The day ceiling lets one slot more through.
    CeilingOffByOne,
    /// A given-back slot can take a count below 0.
    ReleaseGoesNegative,
    /// The purge of the day counters deletes everything.
    PurgeDaysDeletesAll,
    /// A send exactly an hour old still counts in the hour.
    HourWindowInclusive,
    /// A refused send is recorded anyway.
    RefusalRecords,
    /// The daily cap is not checked.
    DayCapIgnored,
    /// The sends older than a day stay in the row.
    SlideKeepsOldSends,
    /// A refund takes EVERY entry of the instant (`array_remove`).
    RefundTakesAllEqual,
    /// The first send of a key is checked against the caps.
    FirstSendChecked,
    /// A failing store reads as "the slot was taken" (fail OPEN).
    FailOpenDaySlot,
    /// The purge of one log kind deletes the other kind too.
    PurgeBothLogs,
}

/// The mail guard's store in memory.
#[derive(Default)]
pub struct InMemoryMailGuard {
    state: Mutex<State>,
    failure: Mutex<Option<RepoError>>,
    /// The ids the fixture hands out (the double needs no random source).
    ids: AtomicU64,
    flaw: Option<MailFlaw>,
}

impl InMemoryMailGuard {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// A store with ONE rule broken on purpose (a plant of the contract suite).
    pub fn planted(flaw: MailFlaw) -> Self {
        Self {
            flaw: Some(flaw),
            ..Self::default()
        }
    }

    fn flawed(&self, flaw: MailFlaw) -> bool {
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
}

fn log_of<'a>(state: &'a mut State, key: &SendKey) -> Option<&'a mut Log> {
    match key {
        SendKey::Address(hash) => state.addresses.get_mut(hash),
        SendKey::User(user) => state.users.get_mut(user),
    }
}

#[async_trait]
impl MailGuard for InMemoryMailGuard {
    async fn take_day_slot(&self, day_start: Timestamp, ceiling: i64) -> Result<bool, RepoError> {
        if self.flawed(MailFlaw::FailOpenDaySlot) && self.check().is_err() {
            return Ok(true);
        }
        self.check()?;
        let ceiling = ceiling + i64::from(self.flawed(MailFlaw::CeilingOffByOne));
        let mut state = self.state();
        let Some(sent) = state.days.get_mut(&day_start) else {
            // a day with no row takes its first slot unconditionally (the insert branch of the upsert)
            state.days.insert(day_start, 1);
            return Ok(true);
        };
        if *sent < ceiling {
            *sent += 1;
            return Ok(true);
        }
        Ok(false)
    }

    async fn purge_day_slots(&self, before: Timestamp) -> Result<u64, RepoError> {
        self.check()?;
        let mut state = self.state();
        let count = state.days.len();
        if self.flawed(MailFlaw::PurgeDaysDeletesAll) {
            state.days.clear();
        } else {
            state.days.retain(|day, _| *day >= before);
        }
        Ok((count - state.days.len()) as u64)
    }

    async fn release_day_slot(&self, day_start: Timestamp) -> Result<(), RepoError> {
        self.check()?;
        if let Some(sent) = self.state().days.get_mut(&day_start) {
            *sent = if self.flawed(MailFlaw::ReleaseGoesNegative) {
                *sent - 1
            } else {
                (*sent - 1).max(0)
            };
        }
        Ok(())
    }

    async fn reserve_send(
        &self,
        key: &SendKey,
        now: Timestamp,
        per_hour: i64,
        per_day: i64,
    ) -> Result<SendDecision, RepoError> {
        self.check()?;
        let mut state = self.state();
        let hour_ago = datetime::minus_seconds(now, HOUR);
        let day_ago = datetime::minus_seconds(now, DAY);
        let Some(log) = log_of(&mut state, key) else {
            if self.flawed(MailFlaw::FirstSendChecked) && (per_hour <= 0 || per_day <= 0) {
                return Ok(SendDecision::Refused {
                    hour_count: 0,
                    hour_oldest: None,
                    day_count: 0,
                    day_oldest: None,
                });
            }
            let log = Log {
                sent_at: vec![now],
                last_sent_at: now,
            };
            match key {
                SendKey::Address(hash) => state.addresses.insert(hash.clone(), log),
                SendKey::User(user) => state.users.insert(*user, log),
            };
            return Ok(SendDecision::Reserved);
        };
        let inclusive = self.flawed(MailFlaw::HourWindowInclusive);
        let in_hour: Vec<Timestamp> = log
            .sent_at
            .iter()
            .copied()
            .filter(|t| *t > hour_ago || (inclusive && *t == hour_ago))
            .collect();
        let in_day: Vec<Timestamp> = log
            .sent_at
            .iter()
            .copied()
            .filter(|t| *t > day_ago)
            .collect();
        let day_ok = (in_day.len() as i64) < per_day || self.flawed(MailFlaw::DayCapIgnored);
        if (in_hour.len() as i64) < per_hour && day_ok {
            let mut slid = if self.flawed(MailFlaw::SlideKeepsOldSends) {
                log.sent_at.clone()
            } else {
                in_day
            };
            slid.push(now);
            log.sent_at = slid;
            log.last_sent_at = log.last_sent_at.max(now);
            return Ok(SendDecision::Reserved);
        }
        if self.flawed(MailFlaw::RefusalRecords) {
            log.sent_at.push(now);
        }
        Ok(SendDecision::Refused {
            hour_count: in_hour.len() as i64,
            hour_oldest: in_hour.iter().copied().min(),
            day_count: in_day.len() as i64,
            day_oldest: in_day.iter().copied().min(),
        })
    }

    async fn purge_sends(&self, key: &SendKey, before: Timestamp) -> Result<u64, RepoError> {
        self.check()?;
        let mut state = self.state();
        let both = self.flawed(MailFlaw::PurgeBothLogs);
        let mut gone = 0;
        if both || matches!(key, SendKey::Address(_)) {
            let count = state.addresses.len();
            state.addresses.retain(|_, log| log.last_sent_at >= before);
            gone += count - state.addresses.len();
        }
        if both || matches!(key, SendKey::User(_)) {
            let count = state.users.len();
            state.users.retain(|_, log| log.last_sent_at >= before);
            gone += count - state.users.len();
        }
        Ok(gone as u64)
    }

    async fn refund_user_send(&self, user: Uuid, at: Timestamp) -> Result<(), RepoError> {
        self.check()?;
        let all = self.flawed(MailFlaw::RefundTakesAllEqual);
        if let Some(log) = self.state().users.get_mut(&user) {
            if all {
                log.sent_at.retain(|t| *t != at);
            } else if let Some(first) = log.sent_at.iter().position(|t| *t == at) {
                log.sent_at.remove(first);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl MailGuardFixture for InMemoryMailGuard {
    async fn user(&self) -> Uuid {
        let n = self.ids.fetch_add(1, Ordering::Relaxed) + 1;
        Uuid::from_u128(0x9000_0000_0000_0000_0000_0000_0000_0000 + u128::from(n))
    }

    async fn day_total(&self, day_start: Timestamp) -> Option<i64> {
        self.state().days.get(&day_start).copied()
    }

    async fn put_day(&self, day_start: Timestamp, sent: i64) {
        self.state().days.insert(day_start, sent);
    }

    async fn sends(&self, key: &SendKey) -> Option<(Vec<Timestamp>, Timestamp)> {
        let state = self.state();
        match key {
            SendKey::Address(hash) => state.addresses.get(hash),
            SendKey::User(user) => state.users.get(user),
        }
        .map(|log| (log.sent_at.clone(), log.last_sent_at))
    }

    async fn put_sends(&self, key: &SendKey, sent_at: Vec<Timestamp>, last_sent_at: Timestamp) {
        let log = Log {
            sent_at,
            last_sent_at,
        };
        let mut state = self.state();
        match key {
            SendKey::Address(hash) => state.addresses.insert(hash.clone(), log),
            SendKey::User(user) => state.users.insert(*user, log),
        };
    }
}
