//! The personal-channel port (VEZHA-29 S-RAW-12, decision D8 of the plan: port the legacy per-user Email / Telegram path behaviour for
//! behaviour): everything the routes of `/api/notifications/*`, the notification worker's dead letters and the Telegram `/link`
//! command read and write, behind ONE port. Before this slice the statements sat in `http/notifications.rs`, `notify.rs` and
//! `notify/retry.rs` on a `tokio_postgres::Client`; the adapter is `vezha-adapter-postgres` (`PgPersonalChannels`, on the typed diesel
//! DSL), the in-memory double is [`crate::testing::InMemoryPersonalChannels`], and the contract suite
//! [`crate::testing::port_contract_personal_channels`] runs against both. The send limiters of the verification mail are the sibling
//! port [`crate::mail_guard::MailGuard`].
//!
//! A PERSONAL channel is a row of `notification_channels` with `kind` NULL (Email, Telegram; the user's own). A channel of a CLUSTER
//! (`kind` set) is the cluster's, managed under its role checks and audit trail by [`crate::ChannelRepo`]: **no method here reads,
//! changes or deletes one** (VEZHA-208 S7b-1 QA F-4), and the contract says so.
//!
//! Classification (rulebook 201.1): Persistence, authoritative. The verification code, the attempt counters and the lock are the
//! SECURITY of an address (a verified channel gates incident mail): a failed call is an error the caller answers, never a fact. No method
//! turns a failure into `None`, `false` or `0`.
//!
//! Time. Two clocks, as before the move: the methods that take `now` take the APPLICATION's clock (the route reads it once and the
//! statement compares against it: the code's expiry, the lifetime lock), and the Telegram link statements use the DATABASE's clock
//! (`NOW()` in the statement; the injected clock in the double), so every replica agrees on a link token's life.
//!
//! | method | the fact or the change | before |
//! |---|---|---|
//! | [`PersonalChannels::create_channel`] | the create, ONE unit: the user's lock (Email), the unverified-Email cap, the insert | `insert_notification_channel` (a transaction, `INSERT .. SELECT .. WHERE count < N`) |
//! | [`PersonalChannels::list_channels`], [`PersonalChannels::find_channel`], [`PersonalChannels::channel_owner`] | the reads | `SELECT * .. WHERE user_id AND kind IS NULL`, the owner read of delete, the channel read of send-otp / verify-otp |
//! | [`PersonalChannels::rename_channel`] | the display name, only of the caller's own channel | `UPDATE .. RETURNING` |
//! | [`PersonalChannels::delete_channel`] | the channel and its stored code, ONE unit | the two deletes of `delete_notification_channel` |
//! | [`PersonalChannels::resend_guard_expiry`], [`PersonalChannels::store_verification_code`] | the stored code's expiry (the resend guard) and the upsert of a fresh code (attempts back to 0) | two statements of `send_channel_otp` |
//! | [`PersonalChannels::take_verify_attempt`] | one of the five guesses of a code, in ONE statement (exactly N compared however many arrive) | `take_email_verify_attempt` |
//! | [`PersonalChannels::take_lifetime_attempt`] | one of the 25 lifetime failures, the lock decided in ONE statement | `take_lifetime_verify_attempt` |
//! | [`PersonalChannels::verify_channel`] | verified + counters cleared + the code consumed, ONE unit | the transaction of `verify_channel_otp` |
//! | [`PersonalChannels::sweep_expired_telegram_links`], [`PersonalChannels::store_telegram_link`] | the bounded sweep of old link tokens, the mint | `create_telegram_link` |
//! | [`PersonalChannels::redeem_telegram_link`] | the redemption, ONE unit: the token is consumed and its Telegram channel created, or neither | the data-modifying CTE of `handle_telegram_update` |
//! | [`PersonalChannels::record_dead_letter`] | the dead letter of a delivery given up on (the channel looked up by owner, type and config) and the prune to the newest N | `record_dead_letter` (a `SELECT`, an `INSERT`, a `DELETE`) |

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::repo::RepoError;

/// A personal channel as the routes show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonalChannel {
    /// The channel.
    pub id: Uuid,
    /// Its owner.
    pub user_id: Uuid,
    /// `Email` or `Telegram`.
    pub channel_type: String,
    /// The stored configuration (JSON text; an Email's address, a Telegram chat id).
    pub config_json: String,
    /// The name the owner gave it.
    pub display_name: Option<String>,
    /// Whether the address or chat was verified.
    pub verified: bool,
    /// When it was made.
    pub created_at: Timestamp,
    /// Until when verification is locked (25 failures), when it is.
    pub verify_locked_until: Option<Timestamp>,
}

/// A channel to store: always UNVERIFIED, whatever the caller built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewPersonalChannel {
    /// The channel (made by the caller).
    pub id: Uuid,
    /// Its owner.
    pub user_id: Uuid,
    /// `Email` or `Telegram`.
    pub channel_type: String,
    /// The validated configuration.
    pub config_json: String,
    /// The display name given at create.
    pub display_name: Option<String>,
    /// When it was made (the caller's clock, as before).
    pub created_at: Timestamp,
}

/// What [`PersonalChannels::create_channel`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelInsert {
    /// Stored.
    Created,
    /// An Email channel, and the owner already has `unverified_email_cap` unverified Email channels: nothing was stored.
    CapReached,
}

/// The step of the create unit that failed (the route keeps the text it always had for each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateStep {
    /// Asking the table which columns it has.
    Probe,
    /// The table has neither a `config_json` nor a `config` column (not a channel table): nothing was stored and nothing was begun. The
    /// route answers its own 500 (`0x00060004`), as it always did.
    ConfigColumn,
    /// `BEGIN` (and the bounds of the transaction).
    Begin,
    /// The user's advisory lock.
    Lock,
    /// The count and the insert.
    Insert,
    /// `COMMIT`.
    Commit,
}

/// The step of the delete unit that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteStep {
    /// `BEGIN`.
    Begin,
    /// The delete of the channel.
    Channel,
    /// The delete of its stored code.
    Code,
    /// `COMMIT`.
    Commit,
}

/// The step of the verification unit that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyStep {
    /// `BEGIN`.
    Begin,
    /// The update of the channel.
    Channel,
    /// The delete of the consumed code.
    Code,
    /// `COMMIT`.
    Commit,
}

/// A unit of work that failed, and the step it failed at (the route's text is chosen by the step; a failure is never an answer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepError<S> {
    /// Where it failed.
    pub step: S,
    /// Why.
    pub error: RepoError,
}

impl<S> StepError<S> {
    /// A failure of `step`.
    pub fn new(step: S, error: RepoError) -> Self {
        StepError { step, error }
    }
}

impl<S: std::fmt::Debug> std::fmt::Display for StepError<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.step, self.error)
    }
}

/// What [`PersonalChannels::take_verify_attempt`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyAttempt {
    /// An attempt was taken: the stored code to compare, and how many attempts this code has taken now (this one included).
    Compare(String, i32),
    /// The code has not expired but its attempts are used up.
    UsedUp,
    /// The channel has no code, or it has expired.
    NoCode,
}

/// What [`PersonalChannels::take_lifetime_attempt`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifetimeAttempt {
    /// An attempt was taken; the channel's failure count now. The attempt that reaches the cap also starts the lock.
    Taken(i32),
    /// The channel is locked: nothing was taken.
    Locked,
}

/// A delivery the worker gave up on. Holds no message text, no address, no chat id, no token, no error text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadLetterRecord {
    /// The incident the message named.
    pub incident_id: Option<Uuid>,
    /// `alert`, `group_alert`, `resolved` or `other`.
    pub kind: String,
    /// `Email` or `Telegram`.
    pub channel_type: String,
    /// How many attempts were made.
    pub attempts: i32,
    /// The class of the last error (a fixed word).
    pub error_class: String,
}

/// The legacy per-user channel path.
#[async_trait]
pub trait PersonalChannels: Send + Sync {
    /// Stores `channel` (unverified). An Email channel is refused with [`ChannelInsert::CapReached`] when its owner already has
    /// `unverified_email_cap` UNVERIFIED Email channels (verified channels and other types do not count). ONE unit: the owner's lock
    /// (Email only; the key text is the old one so a replica on the old code excludes one on the new), the count, the insert; two
    /// creates for one user, on any connection of any replica, serialise, so exactly `cap` are admitted however many arrive together.
    async fn create_channel(
        &self,
        channel: &NewPersonalChannel,
        unverified_email_cap: i64,
    ) -> Result<ChannelInsert, StepError<CreateStep>>;

    /// The personal channels of `user`, oldest first (a cluster channel is never listed, even one this user made).
    async fn list_channels(&self, user: Uuid) -> Result<Vec<PersonalChannel>, RepoError>;

    /// The personal channel `id`, whoever owns it (the caller decides ownership); `None` for an unknown id and for a cluster channel.
    async fn find_channel(&self, id: Uuid) -> Result<Option<PersonalChannel>, RepoError>;

    /// The owner of the personal channel `id`; `None` for an unknown id and for a cluster channel.
    async fn channel_owner(&self, id: Uuid) -> Result<Option<Uuid>, RepoError>;

    /// Sets the display name of the channel `id` ONLY when `user` owns it (and it is personal); the channel as stored, or `None`.
    async fn rename_channel(
        &self,
        id: Uuid,
        user: Uuid,
        display_name: Option<&str>,
    ) -> Result<Option<PersonalChannel>, RepoError>;

    /// Deletes the personal channel `id` and its stored verification code, ONE unit (never a channel deleted with its code left behind,
    /// nor kept when the code cannot be removed). A cluster channel is not touched.
    async fn delete_channel(&self, id: Uuid) -> Result<(), StepError<DeleteStep>>;

    /// The expiry of the verification code stored for `channel` (the resend guard reads it), `None` when there is no code.
    async fn resend_guard_expiry(&self, channel: Uuid) -> Result<Option<Timestamp>, RepoError>;

    /// Stores a fresh code for `channel`, replacing a stored one and setting its attempts back to 0.
    async fn store_verification_code(
        &self,
        channel: Uuid,
        code: &str,
        expires_at: Timestamp,
    ) -> Result<(), RepoError>;

    /// Takes one of the `max_attempts` guesses of the stored code of `channel` that has not expired at `now`, in ONE statement:
    /// concurrent callers serialise on the row, so at most `max_attempts` guesses are ever compared per code. Every guess takes one.
    async fn take_verify_attempt(
        &self,
        channel: Uuid,
        now: Timestamp,
        max_attempts: i32,
    ) -> Result<VerifyAttempt, RepoError>;

    /// Takes one lifetime failure of `channel`, in ONE statement: counts it, starts the lock (`locked_until`) when the count reaches
    /// `failure_cap`, and refuses while a lock that has not run out at `now` is running. A lock that has run out starts again at 1.
    async fn take_lifetime_attempt(
        &self,
        channel: Uuid,
        now: Timestamp,
        locked_until: Timestamp,
        failure_cap: i32,
    ) -> Result<LifetimeAttempt, RepoError>;

    /// Marks `channel` verified, clears its failure count and lock and consumes its code, ONE unit.
    async fn verify_channel(&self, channel: Uuid) -> Result<(), StepError<VerifyStep>>;

    /// Deletes up to `limit` link tokens that expired more than `older_than_secs` ago (used or not; rows another sweeper holds are
    /// skipped); the number deleted.
    async fn sweep_expired_telegram_links(
        &self,
        older_than_secs: i64,
        limit: i64,
    ) -> Result<u64, RepoError>;

    /// Stores a link token (`token_hash` is the SHA-256 the caller made; the token itself never reaches the store).
    async fn store_telegram_link(
        &self,
        id: Uuid,
        user: Uuid,
        token_hash: &str,
        expires_at: Timestamp,
    ) -> Result<(), RepoError>;

    /// Redeems a link token under any of `spellings` (the hash, and the token itself for a row of the previous release): the token must
    /// be unused and unexpired by the DATABASE's clock. ONE unit: the token is marked used and a VERIFIED Telegram channel with
    /// `channel_id` and `config_json` is created for its user, or nothing changes. Two redemptions of one token serialise on the row:
    /// one wins. The user the channel was made for, `None` when no token matched.
    async fn redeem_telegram_link(
        &self,
        spellings: &[String],
        channel_id: Uuid,
        config_json: &str,
    ) -> Result<Option<Uuid>, RepoError>;

    /// Records a dead letter and prunes the table to its newest `keep` rows. The channel id is looked up by the owner, type and
    /// configuration (the OLDEST of identical channels, `None` when it was deleted since); the configuration is used for the lookup only.
    /// Three statements as before (no unit: a failed prune leaves the letter). The channel id found.
    async fn record_dead_letter(
        &self,
        user: Uuid,
        config_json: &str,
        letter: &DeadLetterRecord,
        keep: i64,
    ) -> Result<Option<Uuid>, RepoError>;
}
