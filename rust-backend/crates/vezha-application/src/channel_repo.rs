//! The channel repository port (VEZHA-208 S7a declared it, S7b-1 completes it): where the notification channels of a CLUSTER are
//! stored, with their secrets SEALED, and where the legacy personal channels (Email, Telegram) can be read. The adapter is
//! `vezha-adapter-postgres` (`PgChannels`); the tables and the SQL live there and nowhere else. The use cases over it are in
//! [`crate::channels`].
//!
//! Classification (rulebook 201.1): Persistence, authoritative: a failed call is an error the caller shows, never "no channels".
//!
//! # Two kinds of row
//!
//! * A **cluster channel** (`kind` set; made by this port): belongs to a cluster ([`ChannelScope::Cluster`]), has a registry kind (the
//!   lowercase word of a [`crate::NotificationChannel`]), a per-channel `enabled` flag, a minimum severity, a retry policy, a creator and an
//!   updater, and a `version` that every update compares and bumps. Its config is stored SPLIT: the non-secret fields as they are, the
//!   fields the kind names in [`crate::NotificationChannel::secret_fields`] SEALED through the [`crate::SecretCipher`] port
//!   ([`seal_config`] / [`open_config`] are the one implementation of the split, used by the adapter and by the double alike).
//! * A **legacy channel** (made by the old handlers; the tables's `kind` is NULL): belongs to a user ([`ChannelScope::Personal`]), is
//!   `Email` or `Telegram` (`type` in the stored spelling, matched case-insensitively), has no secret (the bot token is the platform's,
//!   an address is not a secret), is read through this port with its kind mapped to the LOWERCASE spelling (`email`, `telegram`), and
//!   is NEVER written by it: [`ChannelRepo::update`] and [`ChannelRepo::delete`] find no such channel (the legacy handlers own those rows
//!   until PG2e moves them; nothing of the old data is migrated).
//!
//! # Rules every implementation keeps (the contract suites `port_contract_channel_repo*` pin them for the double and the adapter)
//!
//! * **No secret leaves in a read.** [`StoredChannel`] (what [`ChannelRepo::list_for_cluster`], [`ChannelRepo::list_for_user`] and
//!   [`ChannelRepo::get`] return) holds the NON-secret fields and the NAMES of the secret fields that are set, never a value. Only
//!   [`ChannelRepo::open`] returns the unsealed config ([`OpenChannel`]), for the two callers that must have it: the validation of an
//!   update and the send. `Debug` of every type here prints names and lengths, never a value.
//! * **No secret is stored in clear**: not in the config column, not in the sealed column, not in an audit row.
//! * **Optimistic concurrency**: [`ChannelRepo::update`] succeeds only for the version the caller read; the loser of two concurrent
//!   updates of one version gets [`ChannelUpdateOutcome::VersionConflict`] and changes nothing.
//! * **The audit row is part of the write** (VEZHA-106: both or neither): create, update and delete each write one row of the cluster's
//!   audit trail in the same unit, with the actor, the client address and a detail of `{"name", "kind"}` (and, for an update, the
//!   NAMES of what changed: never a value).
//! * **A cluster has at most [`MAX_CHANNELS_PER_CLUSTER`] channels**; the create that would exceed it is [`ChannelCreateOutcome::LimitReached`]
//!   and writes nothing, whatever the concurrency.
//! * A channel goes with its cluster.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::notification::{ChannelConfig, ChannelRegistry};
use crate::repo::RepoError;
use crate::secret_cipher::{SecretCipher, SecretError};

/// The most channels one cluster may have.
pub const MAX_CHANNELS_PER_CLUSTER: usize = 50;

/// The longest display name, in characters.
pub const MAX_DISPLAY_NAME_CHARACTERS: usize = 100;

/// The most fields a config may have.
pub const MAX_CONFIG_FIELDS: usize = 32;

/// The most bytes the names and values of a config may add up to (the cap of today's `channel_config.rs`).
pub const MAX_CONFIG_BYTES: usize = 8 * 1024;

/// What a list or a form shows in place of a secret value that is set; sent back in an update it means "keep the stored value".
pub const REDACTED_SECRET: &str = "********";

/// The audit action of a create.
pub const AUDIT_CREATE_CHANNEL: &str = "CreateNotificationChannel";
/// The audit action of an update.
pub const AUDIT_UPDATE_CHANNEL: &str = "UpdateNotificationChannel";
/// The audit action of a delete.
pub const AUDIT_DELETE_CHANNEL: &str = "DeleteNotificationChannel";
/// The resource type of the three.
pub const AUDIT_RESOURCE_NOTIFICATION_CHANNEL: &str = "NotificationChannel";
/// How many characters of the display name an audit detail keeps.
pub const AUDIT_NAME_CHARACTERS: usize = 64;

/// What a channel belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelScope {
    /// A cluster's channel (the new kinds; managed through [`crate::channels::ChannelService`]).
    Cluster(Uuid),
    /// A user's own channel (the legacy Email and Telegram channels).
    Personal(Uuid),
}

/// The lowest severity a channel takes. A `Clear` is never held back by it (it closes what a delivered warning or critical
/// opened; which channels got the opening is the policy's business).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinSeverity {
    /// Warnings and criticals.
    Warning,
    /// Criticals only.
    Critical,
}

impl MinSeverity {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            MinSeverity::Warning => "warning",
            MinSeverity::Critical => "critical",
        }
    }

    /// The value of a stored word; `None` for anything else.
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "warning" => Some(MinSeverity::Warning),
            "critical" => Some(MinSeverity::Critical),
            _ => None,
        }
    }
}

/// How the worker retries a delivery that failed in a way a later attempt can fix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// How many attempts in all (the first included): 1 to 10.
    pub max_attempts: u32,
    /// The wait before the second attempt, in seconds, doubled for each later one: 1 to 3600.
    pub backoff_seconds: u32,
}

impl RetryPolicy {
    /// What a channel gets when nothing else is said: 5 attempts, 30 s doubling.
    pub const DEFAULT: RetryPolicy = RetryPolicy {
        max_attempts: 5,
        backoff_seconds: 30,
    };

    /// The bounds of `max_attempts` (inclusive): the catalog (S7d-1) publishes them from here.
    pub const ATTEMPTS: (u32, u32) = (1, 10);

    /// The bounds of `backoff_seconds` (inclusive).
    pub const BACKOFF_SECONDS: (u32, u32) = (1, 3600);

    /// Whether the numbers are inside their bounds.
    pub fn is_valid(self) -> bool {
        (Self::ATTEMPTS.0..=Self::ATTEMPTS.1).contains(&self.max_attempts)
            && (Self::BACKOFF_SECONDS.0..=Self::BACKOFF_SECONDS.1).contains(&self.backoff_seconds)
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A stored channel as every read returns it: no secret value in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredChannel {
    /// The channel.
    pub id: Uuid,
    /// What it belongs to.
    pub scope: ChannelScope,
    /// The kind, lowercase: a registry kind for a cluster channel, `email` / `telegram` for a legacy one.
    pub kind: String,
    /// Whether this is a legacy row (made by the old handlers: no secrets, read only here).
    pub legacy: bool,
    /// The name shown to the user.
    pub display_name: Option<String>,
    /// The NON-secret fields of the config (every secret field of the kind is absent; `Debug` prints lengths).
    pub config: ChannelConfig,
    /// The names of the secret fields that hold a value.
    pub secrets_set: BTreeSet<String>,
    /// Whether the channel takes notifications at all.
    pub enabled: bool,
    /// The lowest severity it takes.
    pub min_severity: MinSeverity,
    /// How a failed delivery is retried.
    pub retry: RetryPolicy,
    /// Whether the destination was verified (a legacy Email channel's code; `false` for a cluster channel).
    pub verified: bool,
    /// Who created it (`None` for a legacy row).
    pub created_by: Option<Uuid>,
    /// Who changed it last (`None` while nobody did).
    pub updated_by: Option<Uuid>,
    /// When it was stored.
    pub created_at: Timestamp,
    /// When it was last changed (`None` while nobody did).
    pub updated_at: Option<Timestamp>,
    /// The optimistic-concurrency token: 1 at create, +1 at every update.
    pub version: i64,
}

/// A channel with its secrets unsealed, for the two callers that need them (the validation of an update, the send). Never log it,
/// never return it from a use case: `Debug` prints names and lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenChannel {
    /// The channel as a read returns it.
    pub channel: StoredChannel,
    /// The WHOLE config: the non-secret fields and the unsealed secrets.
    pub config: ChannelConfig,
}

impl fmt::Debug for OpenChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenChannel")
            .field("channel", &self.channel)
            .field("config", &self.config)
            .finish()
    }
}

/// A cluster channel to store: the id comes from the caller (the port has no random source). The config is the WHOLE config, secrets
/// in clear: the adapter splits and seals it; no clear secret is written anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewChannel {
    /// The id of the new channel.
    pub id: Uuid,
    /// The cluster.
    pub cluster_id: Uuid,
    /// The registry kind.
    pub kind: String,
    /// The name shown to the user.
    pub display_name: Option<String>,
    /// The whole config.
    pub config: ChannelConfig,
    /// Whether it takes notifications.
    pub enabled: bool,
    /// The lowest severity it takes.
    pub min_severity: MinSeverity,
    /// The retry policy.
    pub retry: RetryPolicy,
    /// The creating user (also the actor of the audit row).
    pub created_by: Uuid,
}

/// The new state of a cluster channel (a full replacement; the kind and the cluster never change). The config is the WHOLE config,
/// secrets in clear (the use case merged the ones the caller left unchanged).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelUpdate {
    /// The version the caller read; the update applies only to it.
    pub expected_version: i64,
    /// The name shown to the user.
    pub display_name: Option<String>,
    /// The whole config.
    pub config: ChannelConfig,
    /// Whether it takes notifications.
    pub enabled: bool,
    /// The lowest severity it takes.
    pub min_severity: MinSeverity,
    /// The retry policy.
    pub retry: RetryPolicy,
    /// The updating user (also the actor of the audit row).
    pub updated_by: Uuid,
}

/// The answer of [`ChannelRepo::create`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelCreateOutcome {
    /// Stored (and its audit row written); the row as stored.
    Created(Box<StoredChannel>),
    /// The cluster already has [`MAX_CHANNELS_PER_CLUSTER`]: nothing was written.
    LimitReached,
}

/// The answer of [`ChannelRepo::update`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelUpdateOutcome {
    /// Stored (version bumped, audit row written); the row as stored.
    Updated(Box<StoredChannel>),
    /// The channel is at another version than the caller read: nothing was written.
    VersionConflict {
        /// The version it is at.
        current: i64,
    },
    /// There is no such cluster channel (a legacy channel is not one): nothing was written.
    NotFound,
}

/// Why a channel store call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelStoreError {
    /// The database (or the double standing in for it) failed.
    Repo(RepoError),
    /// A secret could not be sealed or opened ([`SecretError::Unreadable`] on an open names a stored value that no longer opens: a
    /// key that was removed, a row that was tampered with).
    Secret(SecretError),
    /// The kind of the channel is not one the registry knows: its secret fields cannot be told.
    UnknownKind,
}

impl From<RepoError> for ChannelStoreError {
    fn from(error: RepoError) -> Self {
        ChannelStoreError::Repo(error)
    }
}

impl From<SecretError> for ChannelStoreError {
    fn from(error: SecretError) -> Self {
        ChannelStoreError::Secret(error)
    }
}

impl fmt::Display for ChannelStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChannelStoreError::Repo(e) => fmt::Display::fmt(e, f),
            ChannelStoreError::Secret(e) => fmt::Display::fmt(e, f),
            ChannelStoreError::UnknownKind => f.write_str("the channel kind is not known"),
        }
    }
}

impl std::error::Error for ChannelStoreError {}

/// The notification channels.
#[async_trait]
pub trait ChannelRepo: Send + Sync {
    /// The cluster channels of `cluster`, oldest first (equal dates by id); empty for a cluster without any or without existing.
    async fn list_for_cluster(
        &self,
        cluster: Uuid,
    ) -> Result<Vec<StoredChannel>, ChannelStoreError>;

    /// The legacy personal channels of `user`, oldest first (equal dates by id), kinds in the lowercase spelling; empty for a user
    /// without any. A cluster channel is never in it (even one the user created).
    async fn list_for_user(&self, user: Uuid) -> Result<Vec<StoredChannel>, ChannelStoreError>;

    /// The channel `id` (a cluster channel or a legacy one), without any secret value; `None` when there is none.
    async fn get(&self, id: Uuid) -> Result<Option<StoredChannel>, ChannelStoreError>;

    /// The channel `id` with its secrets unsealed. A secret that does not open is [`ChannelStoreError::Secret`] (the channel is not
    /// returned half-open).
    async fn open(&self, id: Uuid) -> Result<Option<OpenChannel>, ChannelStoreError>;

    /// Stores `new` (not verified, version 1) and writes the audit row of the create with `client_ip` (one unit), unless the cluster
    /// already has [`MAX_CHANNELS_PER_CLUSTER`]. An id that exists is [`RepoError::Conflict`], a cluster that does not exist is
    /// [`RepoError::Reference`], a kind the registry does not know is [`ChannelStoreError::UnknownKind`]; nothing is written then.
    async fn create(
        &self,
        new: NewChannel,
        client_ip: Option<&str>,
    ) -> Result<ChannelCreateOutcome, ChannelStoreError>;

    /// Replaces the state of the cluster channel `id` when it is at `update.expected_version`, bumps the version, stamps the
    /// updater and the time, and writes the audit row (one unit).
    async fn update(
        &self,
        id: Uuid,
        update: ChannelUpdate,
        client_ip: Option<&str>,
    ) -> Result<ChannelUpdateOutcome, ChannelStoreError>;

    /// Deletes the cluster channel `id` OF `cluster` and writes the audit row for `actor` (one unit); `true` when a row was deleted,
    /// `false` (and nothing written) when there was none in that cluster, a legacy channel included (a delete that lost a race is not an
    /// error). It reads no secret and opens no envelope: a channel whose sealed column is damaged, or sealed under a key that is gone, can
    /// be deleted (S7b-1 QA F-10).
    async fn delete(
        &self,
        cluster: Uuid,
        id: Uuid,
        actor: Uuid,
        client_ip: Option<&str>,
    ) -> Result<bool, ChannelStoreError>;

    /// Whether this store can seal a secret NOW: its cipher is configured (VEZHA-208 S7d-1: the channel catalog tells the page before
    /// the first save, so the administrator notice for the missing key is not a surprise at the 503 `0x00110017`). A fact about the
    /// process only: it reads no row, makes no call and reveals no key id and no path.
    fn secrets_storable(&self) -> bool;
}

/// The context a secret value is sealed for: bound into the envelope, so a sealed value cannot be moved to another channel, another
/// field or another cluster (S7b-1 QA F-11: a row moved by SQL to another cluster keeps its secrets closed).
pub fn secret_context(cluster: Uuid, channel: Uuid, field: &str) -> String {
    format!("cluster/{cluster}/channel/{channel}/{field}")
}

/// A config split for storage: the non-secret fields, and the sealed secrets by field name.
#[derive(Clone, PartialEq, Eq)]
pub struct SplitConfig {
    /// The fields that are not secret, as they are.
    pub plain: ChannelConfig,
    /// The secret fields that have a value, each sealed.
    pub sealed: BTreeMap<String, String>,
}

impl fmt::Debug for SplitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplitConfig")
            .field("plain", &self.plain)
            .field("sealed_fields", &self.sealed.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Splits `config` of a channel of `kind` by the kind's secret fields and seals each secret for `(cluster, channel, field)`. A secret that is empty is
/// left out (it is not set); a secret that is [`REDACTED_SECRET`] is refused ([`SecretError::Failed`]: it is the placeholder of an
/// output, never a value; the use case resolves it BEFORE the repository). Fails with [`ChannelStoreError::UnknownKind`] for a kind the
/// registry does not know.
pub fn seal_config(
    registry: &ChannelRegistry,
    cipher: &dyn SecretCipher,
    cluster: Uuid,
    channel: Uuid,
    kind: &str,
    config: &ChannelConfig,
) -> Result<SplitConfig, ChannelStoreError> {
    let secrets = registry
        .get(kind)
        .ok_or(ChannelStoreError::UnknownKind)?
        .secret_fields();
    let mut plain = ChannelConfig::new();
    let mut sealed = BTreeMap::new();
    for name in config.names() {
        let value = config.get(name).unwrap_or_default();
        if secrets.contains(&name) {
            if value.is_empty() {
                continue;
            }
            if value == REDACTED_SECRET {
                return Err(SecretError::Failed.into());
            }
            sealed.insert(
                name.to_string(),
                cipher.seal(&secret_context(cluster, channel, name), value)?,
            );
        } else {
            plain = plain.with(name, value);
        }
    }
    Ok(SplitConfig { plain, sealed })
}

/// The whole config of a stored channel: `plain` with every sealed secret opened for `(cluster, channel, field)`. A secret that does not open is
/// [`SecretError::Unreadable`]; nothing partial is returned.
pub fn open_config(
    cipher: &dyn SecretCipher,
    cluster: Uuid,
    channel: Uuid,
    plain: &ChannelConfig,
    sealed: &BTreeMap<String, String>,
) -> Result<ChannelConfig, SecretError> {
    let mut config = plain.clone();
    for (name, envelope) in sealed {
        let value = cipher.open(&secret_context(cluster, channel, name), envelope)?;
        config = config.with(name, &value);
    }
    Ok(config)
}

/// The text of an audit detail's `name`: the first [`AUDIT_NAME_CHARACTERS`] CHARACTERS of the display name.
pub fn audit_name(display_name: Option<&str>) -> Option<String> {
    display_name.map(|name| name.chars().take(AUDIT_NAME_CHARACTERS).collect())
}

/// What changed in an update, by NAME (the audit row says what, never the values): `name`, `config`, `secrets`, `enabled`,
/// `min_severity`, `retry`, in that order. `secret_fields` are the kind's secret field names; `old` is the channel as it was (opened)
/// and `new` the update. An empty secret is a secret that is not set.
pub fn changed_fields(
    secret_fields: &[&str],
    old: &OpenChannel,
    new: &ChannelUpdate,
) -> Vec<&'static str> {
    type Parts = (BTreeMap<String, String>, BTreeMap<String, String>);
    let parts = |config: &ChannelConfig| -> Parts {
        let mut plain = BTreeMap::new();
        let mut secret = BTreeMap::new();
        for name in config.names() {
            let value = config.get(name).unwrap_or_default().to_string();
            if !secret_fields.contains(&name) {
                plain.insert(name.to_string(), value);
            } else if !value.is_empty() {
                secret.insert(name.to_string(), value);
            }
        }
        (plain, secret)
    };
    let (old_plain, old_secret) = parts(&old.config);
    let (new_plain, new_secret) = parts(&new.config);
    let mut changed = Vec::new();
    if old.channel.display_name != new.display_name {
        changed.push("name");
    }
    if old_plain != new_plain {
        changed.push("config");
    }
    if old_secret != new_secret {
        changed.push("secrets");
    }
    if old.channel.enabled != new.enabled {
        changed.push("enabled");
    }
    if old.channel.min_severity != new.min_severity {
        changed.push("min_severity");
    }
    if old.channel.retry != new.retry {
        changed.push("retry");
    }
    changed
}

/// The delay a retry policy gives the attempt after `attempt` (1 for the first): the base back-off doubled for each earlier retry,
/// at most [`RETRY_DELAY_CAP`].
pub fn backoff_after(policy: RetryPolicy, attempt: u32) -> Duration {
    let doublings = attempt.saturating_sub(1).min(20);
    let seconds = u64::from(policy.backoff_seconds).saturating_mul(1u64 << doublings);
    Duration::from_secs(seconds.min(RETRY_DELAY_CAP.as_secs()))
}

/// The longest a retry is put off, whatever the policy or the destination's advice says.
pub const RETRY_DELAY_CAP: Duration = Duration::from_secs(3600);
