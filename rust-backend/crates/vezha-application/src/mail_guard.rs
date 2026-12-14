//! The mail-guard port (VEZHA-29 S-RAW-12): the DATABASE side of the limits on the verification mail the platform sends (VEZHA-201 per
//! address and per user, VEZHA-235 the global day ceiling). The in-memory limits (per source, per recipient domain) and the decision
//! of what a refusal says stay in the backend (`verification_mail_guard.rs`); what a limit COUNTS is here, because the count is the
//! security (N concurrent senders must get through exactly as many as the cap allows, from any replica).
//!
//! Classification (rulebook 201.1): Persistence, authoritative, an abuse limit. **A failed call is an error and the caller REFUSES the
//! mail** (fail CLOSED): `take_day_slot` and `reserve_send` error out of the route before anything is mailed; no method here answers
//! "allowed" for a statement that did not run. Giving back is best effort and says so (the caller logs and goes on): a failed give-back
//! keeps the slot, which only costs the day's ceiling one mail.
//!
//! | method | the fact or the change | before |
//! |---|---|---|
//! | [`MailGuard::take_day_slot`] | one slot of the UTC day's total, ONE statement (`ON CONFLICT .. DO UPDATE .. WHERE sent < ceiling`): exactly `ceiling` are admitted | `VerificationMailGuard::take_day_slot` |
//! | [`MailGuard::purge_day_slots`], [`MailGuard::release_day_slot`] | the week-old counters out; a slot given back (never below 0) | `take_day_slot` (housekeeping), `release` |
//! | [`MailGuard::reserve_send`] | one send of an ADDRESS or a USER recorded unless the hour or the day cap is reached, ONE statement; on a refusal the counts and the oldest sends that tell the caller how long to wait | `reserve_in_send_log` (a CTE pipeline over `unnest`) |
//! | [`MailGuard::purge_sends`] | the keys idle for a day out | the `DELETE` of `reserve_in_send_log` |
//! | [`MailGuard::refund_user_send`] | exactly ONE send of that instant taken out of the user's log | `refund_user_verify_send` (`unnest .. WITH ORDINALITY`) |

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::repo::RepoError;

/// Whose sends a log holds: the destination ADDRESS (the SHA-256 hex of its canonical mailbox, made by the caller) or a USER.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendKey {
    /// One row per destination address: the key is its hash.
    Address(String),
    /// One row per user.
    User(Uuid),
}

/// What [`MailGuard::reserve_send`] decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendDecision {
    /// The send is recorded.
    Reserved,
    /// A cap is reached; nothing was recorded. What the log held, for the caller's `Retry-After`: the sends inside each window and the
    /// oldest of them (`None` when the window has none).
    Refused {
        /// Sends in the last hour.
        hour_count: i64,
        /// The oldest send in the last hour.
        hour_oldest: Option<Timestamp>,
        /// Sends in the last day.
        day_count: i64,
        /// The oldest send in the last day.
        day_oldest: Option<Timestamp>,
    },
}

/// The database side of the verification-mail limits.
#[async_trait]
pub trait MailGuard: Send + Sync {
    /// Takes one slot of the day that starts at `day_start` (00:00 UTC), unless `ceiling` slots are taken. `true` when taken. ONE
    /// statement: concurrent callers (any replica) are admitted one after the other and exactly `ceiling` get through.
    async fn take_day_slot(&self, day_start: Timestamp, ceiling: i64) -> Result<bool, RepoError>;

    /// Deletes the day counters older than `before`; the number deleted.
    async fn purge_day_slots(&self, before: Timestamp) -> Result<u64, RepoError>;

    /// Gives one slot of the day back (never below 0).
    async fn release_day_slot(&self, day_start: Timestamp) -> Result<(), RepoError>;

    /// Records one send of `key` at `now` unless it already has `per_hour` sends in the last hour or `per_day` in the last day, in ONE
    /// statement: the row of the key is locked by the upsert and the cap is evaluated again on the latest committed version after a
    /// wait, so concurrent sends are admitted one after the other and exactly as many as the caps allow get through. The same call drops
    /// the sends older than a day from the row. A key with no row yet is always admitted (as before).
    async fn reserve_send(
        &self,
        key: &SendKey,
        now: Timestamp,
        per_hour: i64,
        per_day: i64,
    ) -> Result<SendDecision, RepoError>;

    /// Deletes the log rows of the kind of `key` whose last send is older than `before`; the number deleted (housekeeping: any send does it).
    async fn purge_sends(&self, key: &SendKey, before: Timestamp) -> Result<u64, RepoError>;

    /// Takes exactly ONE send made at `at` out of the user's log (a second equal entry stays).
    async fn refund_user_send(&self, user: Uuid, at: Timestamp) -> Result<(), RepoError>;
}
