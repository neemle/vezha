//! The channel use cases (VEZHA-208 S7b-1): create, update, delete and list the notification channels of a cluster, send a test
//! message through one, and the entry the notification worker calls to deliver a message through one and learn what to do next. Over the
//! ports [`crate::ChannelRepo`], [`crate::DeliveryLog`], [`crate::ChannelRegistry`] and [`crate::Clock`]; no HTTP type, no ORM type, no
//! route: S7b-2 wires the routes and the worker onto these methods.
//!
//! # Authorization stays with the caller
//!
//! Nothing here asks WHO may do it: the handler decides, with the cluster role of the caller ([`crate::ClusterAccess`] and the role
//! ladder of `vezha_domain::access`), BEFORE it calls a method, and passes the cluster the route names. What S7b-2 wired
//! (`http/notification_channels.rs`, the existing rule of the cluster objects of `http/access.rs`; the owner's veto applies as there):
//!
//! | role | list / read a channel and its delivery history | create | update, delete, test send |
//! |---|---|---|---|
//! | Owner, Admin | yes | yes | yes |
//! | Manager | yes | yes | only a channel it created |
//! | Viewer | no (a channel's config names destinations and holds secrets, even redacted it shows what the cluster pages) | no | no |
//! | a user who is not a member | no | no | no |
//!
//! A channel whose creator is gone (the account was deleted: `created_by` is forgotten, the channel is the cluster's) is changed by an
//! Admin or above only.
//!
//! What the use cases DO enforce is that a channel is addressed THROUGH its cluster: every command carries the `cluster_id` of the route
//! and a channel of another cluster (or a legacy personal channel) is [`ChannelServiceError::NotFound`], the same answer as an unknown id (no
//! existence oracle, no cross-cluster read or write by guessing an id).
//!
//! # Secrets
//!
//! A secret field of a channel (the names [`crate::NotificationChannel::secret_fields`] gives for its kind) never leaves this module in
//! an output: [`ChannelView`] shows [`crate::REDACTED_SECRET`] for a secret that is set and nothing for one that is not; the commands carry
//! clear values IN, the repository seals them. An update that sends the placeholder back (or leaves the field out) keeps the stored
//! value; an empty value clears it; any other value replaces it. The delivery log and the test-send report carry the channel's
//! fixed-vocabulary error text, scrubbed of the channel's own secret values. This module has no logger (the application crate has no
//! logging dependency); what a caller logs is the typed output, which holds no secret.
//!
//! # Retry
//!
//! [`ChannelService::send`] answers with a [`RetryDecision`] computed from the ONE error table ([`crate::ChannelErrorKind::is_retryable`],
//! [`crate::ChannelErrorKind::retry_after`]) and the channel's own retry policy: a failure no later attempt can fix gives up at once; a
//! retryable one waits the larger of the policy's back-off (base, doubled for each earlier attempt, capped at
//! [`crate::channel_repo::RETRY_DELAY_CAP`]) and the destination's advice, until the policy's attempts are used up.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use crate::channel_catalog::{CHANNEL_CATALOG_VERSION, CatalogLimits, ChannelCatalog};
use crate::channel_repo::{
    ChannelCreateOutcome, ChannelRepo, ChannelScope, ChannelStoreError, ChannelUpdate,
    ChannelUpdateOutcome, MAX_CONFIG_BYTES, MAX_CONFIG_FIELDS, MAX_DISPLAY_NAME_CHARACTERS,
    MinSeverity, NewChannel, REDACTED_SECRET, RETRY_DELAY_CAP, RetryPolicy, StoredChannel,
    backoff_after,
};
use crate::clock::Clock;
use crate::delivery_log::{
    DELIVERY_LOG_RETENTION_DAYS, DeliveryLog, DeliveryOrigin, DeliveryRecord, LogCursor,
    NewDelivery, OUTCOME_DELIVERED, OUTCOME_SKIPPED_DISABLED, OUTCOME_SKIPPED_MISSING,
    OUTCOME_SKIPPED_SEVERITY, PRUNE_BATCH, clip_dedupe_key, safe_error_text, status_class_of,
};
use crate::notification::{
    ChannelConfig, ChannelError, ChannelErrorKind, ChannelRegistry, NotificationChannel,
    NotificationMessage, SendLimits, Severity,
};
use crate::repo::RepoError;
use crate::secret_cipher::SecretError;

/// How many test sends one channel takes in [`TEST_SEND_WINDOW`].
pub const TEST_SEND_MAX_PER_WINDOW: u32 = 5;

/// The window of the test-send rate limits.
pub const TEST_SEND_WINDOW: Duration = Duration::from_secs(60);

/// How many test sends ALL the channels of one cluster take in [`TEST_SEND_WINDOW`] (S7b-1 QA F-7: the per-channel limit alone is 250 a
/// minute over the 50 channels of a cluster, and creating and deleting channels gave every new id a fresh five; this one counts the
/// cluster, and the delivery log counts the rows of deleted channels too).
pub const TEST_SEND_MAX_PER_CLUSTER_PER_WINDOW: u32 = 20;

/// A channel as the use cases show it: no secret value in it (a secret that is set shows [`REDACTED_SECRET`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelView {
    /// The channel.
    pub id: Uuid,
    /// The cluster it belongs to (`None` for a legacy personal channel).
    pub cluster_id: Option<Uuid>,
    /// The kind.
    pub kind: String,
    /// The name shown to the user.
    pub display_name: Option<String>,
    /// The config: the non-secret fields as they are, every secret field that is set as [`REDACTED_SECRET`].
    pub config: BTreeMap<String, String>,
    /// Whether it takes notifications.
    pub enabled: bool,
    /// The lowest severity it takes.
    pub min_severity: MinSeverity,
    /// The retry policy.
    pub retry: RetryPolicy,
    /// Who created it.
    pub created_by: Option<Uuid>,
    /// Who changed it last.
    pub updated_by: Option<Uuid>,
    /// When it was stored.
    pub created_at: Timestamp,
    /// When it was last changed.
    pub updated_at: Option<Timestamp>,
    /// The version to send back with an update.
    pub version: i64,
}

impl ChannelView {
    /// The view of a stored channel: its non-secret fields, and the placeholder for each secret that is set.
    pub fn of(stored: &StoredChannel) -> Self {
        let mut config: BTreeMap<String, String> = stored
            .config
            .names()
            .map(|n| {
                (
                    n.to_string(),
                    stored.config.get(n).unwrap_or_default().to_string(),
                )
            })
            .collect();
        for name in &stored.secrets_set {
            config.insert(name.clone(), REDACTED_SECRET.to_string());
        }
        ChannelView {
            id: stored.id,
            cluster_id: match stored.scope {
                ChannelScope::Cluster(cluster) => Some(cluster),
                ChannelScope::Personal(_) => None,
            },
            kind: stored.kind.clone(),
            display_name: stored.display_name.clone(),
            config,
            enabled: stored.enabled,
            min_severity: stored.min_severity,
            retry: stored.retry,
            created_by: stored.created_by,
            updated_by: stored.updated_by,
            created_at: stored.created_at,
            updated_at: stored.updated_at,
            version: stored.version,
        }
    }
}

/// What a channel list shows of a channel's newest attempt (VEZHA-208 S7d-1). Fixed words and numbers only: no error text, no dedupe key,
/// no actor, no notification id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastDelivery {
    /// When the attempt was made.
    pub at: Timestamp,
    /// The outcome word ([`OUTCOME_DELIVERED`], a [`ChannelErrorKind::as_str`] word or a `skipped_*` word).
    pub outcome: String,
    /// How serious the message was.
    pub severity: Severity,
    /// Whether it was an alert or a test send.
    pub origin: DeliveryOrigin,
    /// How long the attempt took, in milliseconds.
    pub latency_ms: u32,
    /// The first digit of the HTTP status of a failure, when there was one.
    pub http_status_class: Option<u8>,
}

impl LastDelivery {
    /// The summary of a stored row.
    pub fn of(record: &DeliveryRecord) -> Self {
        LastDelivery {
            at: record.entry.at,
            outcome: record.entry.outcome.clone(),
            severity: record.entry.severity,
            origin: record.entry.origin,
            latency_ms: record.entry.latency_ms,
            http_status_class: record.entry.http_status_class,
        }
    }
}

/// A channel as a list shows it: the view and its last delivery (`None`: nothing was ever sent through it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelWithLastDelivery {
    /// The channel, every secret redacted.
    pub channel: ChannelView,
    /// Its newest attempt.
    pub last_delivery: Option<LastDelivery>,
}

/// Why a use case refused or failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelServiceError {
    /// The kind is not one the registry has.
    UnknownKind,
    /// The channel is not acceptable as given (`detail` names the field, never the value).
    Invalid(ChannelError),
    /// No such channel in this cluster.
    NotFound,
    /// The channel changed since the caller read it.
    VersionConflict {
        /// The version it is at now.
        current: i64,
    },
    /// The cluster has [`crate::channel_repo::MAX_CHANNELS_PER_CLUSTER`] channels.
    LimitReached,
    /// Too many test sends for this channel in the window.
    RateLimited {
        /// How long until one is allowed.
        retry_after: Duration,
    },
    /// The store failed (a database error, a secret that could not be sealed or opened).
    Store(ChannelStoreError),
}

impl From<ChannelStoreError> for ChannelServiceError {
    fn from(error: ChannelStoreError) -> Self {
        match error {
            ChannelStoreError::UnknownKind => ChannelServiceError::UnknownKind,
            other => ChannelServiceError::Store(other),
        }
    }
}

impl From<RepoError> for ChannelServiceError {
    fn from(error: RepoError) -> Self {
        ChannelServiceError::Store(error.into())
    }
}

impl fmt::Display for ChannelServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChannelServiceError::UnknownKind => f.write_str("unknown notification channel kind"),
            ChannelServiceError::Invalid(e) => fmt::Display::fmt(e, f),
            ChannelServiceError::NotFound => f.write_str("no such notification channel"),
            ChannelServiceError::VersionConflict { current } => {
                write!(f, "the channel changed (now at version {current})")
            }
            ChannelServiceError::LimitReached => {
                f.write_str("the cluster has the most notification channels it may have")
            }
            ChannelServiceError::RateLimited { retry_after } => write!(
                f,
                "too many test sends, try again in {} s",
                retry_after.as_secs()
            ),
            ChannelServiceError::Store(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for ChannelServiceError {}

/// A channel to create.
#[derive(Clone, Debug)]
pub struct CreateChannel {
    /// The id of the new channel (the caller's: the application has no random source).
    pub id: Uuid,
    /// The cluster (of the route).
    pub cluster_id: Uuid,
    /// The creating user.
    pub actor: Uuid,
    /// The client address, for the audit row.
    pub client_ip: Option<String>,
    /// The registry kind.
    pub kind: String,
    /// The name shown to the user.
    pub display_name: Option<String>,
    /// The whole config, secrets in clear.
    pub config: ChannelConfig,
    /// Whether it takes notifications.
    pub enabled: bool,
    /// The lowest severity it takes.
    pub min_severity: MinSeverity,
    /// The retry policy.
    pub retry: RetryPolicy,
}

/// A channel to update (a full replacement of its settings; the kind never changes). A secret field that is left out or sent as
/// [`REDACTED_SECRET`] keeps its stored value, an empty one clears it, any other replaces it.
#[derive(Clone, Debug)]
pub struct UpdateChannel {
    /// The cluster (of the route).
    pub cluster_id: Uuid,
    /// The channel.
    pub id: Uuid,
    /// The updating user.
    pub actor: Uuid,
    /// The client address, for the audit row.
    pub client_ip: Option<String>,
    /// The version the caller read.
    pub expected_version: i64,
    /// The name shown to the user.
    pub display_name: Option<String>,
    /// The config as the caller sends it back.
    pub config: ChannelConfig,
    /// Whether it takes notifications.
    pub enabled: bool,
    /// The lowest severity it takes.
    pub min_severity: MinSeverity,
    /// The retry policy.
    pub retry: RetryPolicy,
}

/// A test send to ask for.
#[derive(Clone, Copy, Debug)]
pub struct TestSend {
    /// The cluster (of the route).
    pub cluster_id: Uuid,
    /// The channel.
    pub id: Uuid,
    /// The user who asked.
    pub actor: Uuid,
    /// The id of the synthetic message (the caller's).
    pub message_id: Uuid,
}

/// What a test send did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestSendReport {
    /// Whether the destination accepted the message.
    pub delivered: bool,
    /// The outcome word ([`OUTCOME_DELIVERED`] or a [`ChannelErrorKind::as_str`] word).
    pub outcome: String,
    /// The scrubbed error text of a failure.
    pub error_text: Option<String>,
    /// The first digit of the HTTP status of a failure, when there was one.
    pub http_status_class: Option<u8>,
    /// How long the attempt took.
    pub latency_ms: u32,
    /// The destination's own id for what it accepted, when it gave one.
    pub remote_id: Option<String>,
    /// Whether the attempt was written to the delivery log.
    pub logged: bool,
}

/// A message to deliver through a channel (what the worker calls with).
#[derive(Clone, Debug)]
pub struct SendThrough {
    /// The cluster the notification belongs to (S7b-1 QA F-8): a channel of another cluster is never sent through, it is
    /// [`SkipReason::Missing`] and the attempt is logged in THIS cluster's log.
    pub cluster_id: Uuid,
    /// The channel.
    pub channel_id: Uuid,
    /// The message (its id is the notification's: stable across the retries).
    pub message: NotificationMessage,
    /// Which attempt this is (1 for the first).
    pub attempt: u32,
}

/// Why a delivery was not attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// The channel is gone.
    Missing,
    /// The channel is switched off.
    Disabled,
    /// The message is below the channel's minimum severity.
    BelowMinSeverity,
}

impl SkipReason {
    /// The word of the delivery log.
    pub fn outcome(self) -> &'static str {
        match self {
            SkipReason::Missing => OUTCOME_SKIPPED_MISSING,
            SkipReason::Disabled => OUTCOME_SKIPPED_DISABLED,
            SkipReason::BelowMinSeverity => OUTCOME_SKIPPED_SEVERITY,
        }
    }
}

/// What the worker does after a failed attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryDecision {
    /// Try again after this long.
    RetryIn(Duration),
    /// Stop: a later attempt cannot succeed.
    GiveUp(GiveUp),
}

/// Why a delivery is given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GiveUp {
    /// The failure is one no later attempt can fix (a bad config, a refused destination, bad credentials).
    NotRetryable,
    /// The channel's attempts are used up.
    Exhausted,
}

/// What a delivery through a channel came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    /// The destination accepted the message.
    Delivered {
        /// The destination's own id for it, when it gave one.
        remote_id: Option<String>,
    },
    /// No attempt was made, for a reason that is the channel's state (nothing to retry).
    Skipped(SkipReason),
    /// The attempt failed.
    Failed {
        /// What kind of failure (the one table says whether it is retryable and what the destination advised).
        kind: ChannelErrorKind,
        /// The scrubbed error text.
        detail: String,
        /// What to do next.
        retry: RetryDecision,
    },
}

/// The answer of [`ChannelService::send`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendReport {
    /// What came of it.
    pub outcome: SendOutcome,
    /// Whether the attempt was written to the delivery log (a failing log does not hide the outcome of a send that happened).
    pub logged: bool,
}

/// What an attempt to deliver was (the row of the delivery log is made from it and from what the destination answered).
#[derive(Clone, Copy)]
struct Attempt<'a> {
    channel: &'a StoredChannel,
    message: &'a NotificationMessage,
    origin: DeliveryOrigin,
    actor: Option<Uuid>,
    /// Which attempt of the delivery (1 for the first).
    number: u32,
    started: Timestamp,
}

/// The use cases over the channels of the clusters.
pub struct ChannelService {
    repo: Arc<dyn ChannelRepo>,
    log: Arc<dyn DeliveryLog>,
    registry: Arc<ChannelRegistry>,
    clock: Arc<dyn Clock>,
    limits: SendLimits,
    /// The instants of the test sends this process made, by channel and by cluster (the part of the rate limits that holds between the
    /// check and the log row: concurrent callers of one process cannot both pass). Empty entries are swept at every take, so the maps
    /// hold only what the last window made.
    test_sends: Mutex<TestSends>,
}

/// What the process remembers of the test sends of the last window.
#[derive(Default)]
struct TestSends {
    by_channel: BTreeMap<(Uuid, Uuid), Vec<Timestamp>>,
    by_cluster: BTreeMap<Uuid, Vec<Timestamp>>,
}

fn invalid(detail: impl Into<String>) -> ChannelServiceError {
    ChannelServiceError::Invalid(ChannelError::invalid_config(detail))
}

/// The display name as stored: trimmed, `None` when empty, at most [`MAX_DISPLAY_NAME_CHARACTERS`] characters, no control character.
fn clean_name(name: Option<String>) -> Result<Option<String>, ChannelServiceError> {
    let Some(name) = name else { return Ok(None) };
    let name = name.trim();
    if name.is_empty() {
        return Ok(None);
    }
    if name.chars().count() > MAX_DISPLAY_NAME_CHARACTERS {
        return Err(invalid("name: too long"));
    }
    if name.chars().any(char::is_control) {
        return Err(invalid("name: has a control character"));
    }
    Ok(Some(name.to_string()))
}

/// The shape of a config, whatever the kind: a bounded number of plainly named fields of bounded size.
fn check_shape(config: &ChannelConfig) -> Result<(), ChannelServiceError> {
    if config.len() > MAX_CONFIG_FIELDS {
        return Err(invalid("config: too many fields"));
    }
    let mut bytes = 0usize;
    for name in config.names() {
        if name.is_empty()
            || name.len() > 64
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(invalid("config: a field name is not a plain word"));
        }
        bytes += name.len() + config.get(name).unwrap_or_default().len();
    }
    if bytes > MAX_CONFIG_BYTES {
        return Err(invalid("config: too large"));
    }
    Ok(())
}

/// QA (S7b-2, F-1, the mass-assignment hole): every name of `config` is one the KIND declares, secret or plain
/// ([`NotificationChannel::secret_fields`], [`NotificationChannel::plain_fields`]). A name the kind does not know used to be kept as
/// plain config, stored unsealed and shown back by GET: a token sent under a misspelt name (`api_key` for a kind whose secret is
/// `access_token`) would have been stored in clear. Called after [`check_shape`], so the name is a plain word of at most 64 characters:
/// the refusal names it (never a value).
fn check_known_fields(
    channel: &dyn NotificationChannel,
    config: &ChannelConfig,
) -> Result<(), ChannelServiceError> {
    let (secret, plain) = (channel.secret_fields(), channel.plain_fields());
    match config
        .names()
        .find(|name| !secret.contains(name) && !plain.contains(name))
    {
        Some(name) => Err(invalid(format!("config.{name}: unknown field"))),
        None => Ok(()),
    }
}

fn check_retry(retry: RetryPolicy) -> Result<(), ChannelServiceError> {
    if retry.is_valid() {
        Ok(())
    } else {
        Err(invalid("retry: out of range"))
    }
}

fn secret_values(channel: &dyn NotificationChannel, config: &ChannelConfig) -> Vec<String> {
    channel
        .secret_fields()
        .iter()
        .filter_map(|name| config.get(name))
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether any field whose old or new value is an address (holds `://`) has another value in `new` than in `old`.
fn destination_changed(old: &ChannelConfig, new: &ChannelConfig) -> bool {
    let is_address = |value: Option<&str>| value.is_some_and(|v| v.contains("://"));
    old.names().chain(new.names()).any(|name| {
        let (before, after) = (old.get(name), new.get(name));
        before != after && (is_address(before) || is_address(after))
    })
}

/// What to do after a failed attempt (see the module doc).
pub fn decide_retry(policy: RetryPolicy, attempt: u32, kind: ChannelErrorKind) -> RetryDecision {
    if !kind.is_retryable() {
        return RetryDecision::GiveUp(GiveUp::NotRetryable);
    }
    if attempt >= policy.max_attempts {
        return RetryDecision::GiveUp(GiveUp::Exhausted);
    }
    let advised = kind.retry_after().unwrap_or(Duration::ZERO);
    RetryDecision::RetryIn(
        backoff_after(policy, attempt)
            .max(advised)
            .min(RETRY_DELAY_CAP),
    )
}

impl ChannelService {
    /// The use cases over `repo`, `log`, `registry` and `clock`; `limits` bounds every send.
    pub fn new(
        repo: Arc<dyn ChannelRepo>,
        log: Arc<dyn DeliveryLog>,
        registry: Arc<ChannelRegistry>,
        clock: Arc<dyn Clock>,
        limits: SendLimits,
    ) -> Self {
        ChannelService {
            repo,
            log,
            registry,
            clock,
            limits,
            test_sends: Mutex::new(TestSends::default()),
        }
    }

    /// How many channels and how many clusters the process still remembers test sends of (what the rate limits keep in memory).
    #[cfg(test)]
    pub(crate) fn tracked_test_sends(&self) -> (usize, usize) {
        let taken = self
            .test_sends
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (taken.by_channel.len(), taken.by_cluster.len())
    }

    /// The kinds a channel can be created with, in registration order.
    pub fn kinds(&self) -> Vec<&'static str> {
        self.registry.kinds()
    }

    /// The channel of the cluster, as stored, opened: `NotFound` for an unknown id, a channel of another cluster, or a legacy one.
    async fn open_in_cluster(
        &self,
        cluster: Uuid,
        id: Uuid,
    ) -> Result<crate::channel_repo::OpenChannel, ChannelServiceError> {
        // QA (S7b-1, F-1): the cluster boundary is decided on the row WITHOUT its secrets, BEFORE anything is unsealed. `open` of a
        // channel of another cluster whose secrets cannot be opened (no cipher configured, a removed key, damage) used to answer a
        // store failure, and an unknown id NotFound: an existence oracle across clusters.
        match self.repo.get(id).await? {
            Some(stored) if stored.scope == ChannelScope::Cluster(cluster) && !stored.legacy => {}
            _ => return Err(ChannelServiceError::NotFound),
        }
        match self.repo.open(id).await? {
            Some(open)
                if open.channel.scope == ChannelScope::Cluster(cluster) && !open.channel.legacy =>
            {
                Ok(open)
            }
            _ => Err(ChannelServiceError::NotFound),
        }
    }

    /// Creates a channel: the kind, the name, the retry policy, the shape of the config and `validate_config` of the kind are checked
    /// first; nothing is stored for a channel that fails them.
    pub async fn create(&self, cmd: CreateChannel) -> Result<ChannelView, ChannelServiceError> {
        let channel = self
            .registry
            .get(&cmd.kind)
            .ok_or(ChannelServiceError::UnknownKind)?;
        let display_name = clean_name(cmd.display_name)?;
        check_retry(cmd.retry)?;
        check_shape(&cmd.config)?;
        check_known_fields(channel.as_ref(), &cmd.config)?;
        let mut config = ChannelConfig::new();
        for name in cmd.config.names() {
            let value = cmd.config.get(name).unwrap_or_default();
            if channel.secret_fields().contains(&name) {
                if value == REDACTED_SECRET {
                    return Err(invalid(format!(
                        "{name}: a value is required, not the placeholder"
                    )));
                }
                if value.is_empty() {
                    continue;
                }
            }
            config = config.with(name, value);
        }
        channel
            .validate_config(&config)
            .map_err(ChannelServiceError::Invalid)?;
        let new = NewChannel {
            id: cmd.id,
            cluster_id: cmd.cluster_id,
            kind: cmd.kind,
            display_name,
            config,
            enabled: cmd.enabled,
            min_severity: cmd.min_severity,
            retry: cmd.retry,
            created_by: cmd.actor,
        };
        match self.repo.create(new, cmd.client_ip.as_deref()).await? {
            ChannelCreateOutcome::Created(stored) => Ok(ChannelView::of(&stored)),
            ChannelCreateOutcome::LimitReached => Err(ChannelServiceError::LimitReached),
        }
    }

    /// Updates a channel at the version the caller read (see [`UpdateChannel`] for the secrets).
    pub async fn update(&self, cmd: UpdateChannel) -> Result<ChannelView, ChannelServiceError> {
        let open = self.open_in_cluster(cmd.cluster_id, cmd.id).await?;
        let channel = self
            .registry
            .get(&open.channel.kind)
            .ok_or(ChannelServiceError::UnknownKind)?;
        let display_name = clean_name(cmd.display_name)?;
        check_retry(cmd.retry)?;
        check_shape(&cmd.config)?;
        check_known_fields(channel.as_ref(), &cmd.config)?;
        let secrets = channel.secret_fields();
        let mut config = ChannelConfig::new();
        // the secrets this update keeps (placeholder or left out) and does not replace
        let mut kept: Vec<&str> = Vec::new();
        for name in cmd.config.names() {
            let value = cmd.config.get(name).unwrap_or_default();
            if secrets.contains(&name) {
                if value == REDACTED_SECRET {
                    // unchanged: the stored value (a placeholder for a secret that was never set is nothing)
                    if let Some(stored) = open.config.get(name) {
                        config = config.with(name, stored);
                        kept.push(name);
                    }
                } else if !value.is_empty() {
                    config = config.with(name, value);
                }
            } else {
                config = config.with(name, value);
            }
        }
        // a secret the caller left out keeps its stored value
        for name in secrets {
            if cmd.config.get(name).is_none()
                && let Some(stored) = open.config.get(name)
            {
                config = config.with(name, stored);
                kept.push(name);
            }
        }
        // QA (S7b-1, F-2): a kept secret is sent to whatever destination the merged config names. An update that moves the DESTINATION
        // (a field whose old or new value is an address: a Matrix homeserver, an ntfy or Gotify server, a webhook URL) while it keeps a
        // secret would send that secret to an address the caller chose, and the caller never has to know the secret: it is refused, the
        // secrets must be entered again (the caller who knows them loses nothing; the one who does not cannot read them out).
        if !kept.is_empty() && destination_changed(&open.config, &config) {
            return Err(invalid(format!(
                "config: the destination changed, enter again: {}",
                kept.join(", ")
            )));
        }
        channel
            .validate_config(&config)
            .map_err(ChannelServiceError::Invalid)?;
        let update = ChannelUpdate {
            expected_version: cmd.expected_version,
            display_name,
            config,
            enabled: cmd.enabled,
            min_severity: cmd.min_severity,
            retry: cmd.retry,
            updated_by: cmd.actor,
        };
        match self
            .repo
            .update(cmd.id, update, cmd.client_ip.as_deref())
            .await?
        {
            ChannelUpdateOutcome::Updated(stored) => Ok(ChannelView::of(&stored)),
            ChannelUpdateOutcome::VersionConflict { current } => {
                Err(ChannelServiceError::VersionConflict { current })
            }
            ChannelUpdateOutcome::NotFound => Err(ChannelServiceError::NotFound),
        }
    }

    /// Deletes a channel of the cluster. It reads no secret and reads no row first (S7b-1 QA F-10): the repository's delete is scoped by
    /// the cluster itself, so a channel whose sealed column is damaged, or sealed under a key that is gone, can be deleted.
    pub async fn delete(
        &self,
        cluster: Uuid,
        id: Uuid,
        actor: Uuid,
        client_ip: Option<&str>,
    ) -> Result<(), ChannelServiceError> {
        if self.repo.delete(cluster, id, actor, client_ip).await? {
            Ok(())
        } else {
            Err(ChannelServiceError::NotFound)
        }
    }

    /// The channels of the cluster, oldest first, every secret redacted.
    pub async fn list(&self, cluster: Uuid) -> Result<Vec<ChannelView>, ChannelServiceError> {
        Ok(self
            .repo
            .list_for_cluster(cluster)
            .await?
            .iter()
            .map(ChannelView::of)
            .collect())
    }

    /// One channel of the cluster, every secret redacted.
    pub async fn get(&self, cluster: Uuid, id: Uuid) -> Result<ChannelView, ChannelServiceError> {
        match self.repo.get(id).await? {
            Some(stored) if stored.scope == ChannelScope::Cluster(cluster) && !stored.legacy => {
                Ok(ChannelView::of(&stored))
            }
            _ => Err(ChannelServiceError::NotFound),
        }
    }

    /// The channels of the cluster, oldest first, every secret redacted, each with a summary of its LAST delivery (VEZHA-208 S7d-1): two
    /// reads in all, the channels and ONE `last_per_channel` of the log, so a page of fifty channels costs what a page of one does. The
    /// summary holds no error text, no dedupe key and no actor: what the redaction rules of the delivery log keep out of a list stays out.
    pub async fn list_with_last_delivery(
        &self,
        cluster: Uuid,
    ) -> Result<Vec<ChannelWithLastDelivery>, ChannelServiceError> {
        let channels = self.repo.list_for_cluster(cluster).await?;
        let last = self.log.last_per_channel(cluster).await?;
        Ok(channels
            .iter()
            .map(|stored| ChannelWithLastDelivery {
                channel: ChannelView::of(stored),
                last_delivery: last
                    .iter()
                    // the cluster is checked again on the row: a log that answered a row of another cluster must not show it here
                    .find(|row| {
                        row.entry.channel_id == stored.id && row.entry.cluster_id == Some(cluster)
                    })
                    .map(LastDelivery::of),
            })
            .collect())
    }

    /// The delivery history of the WHOLE cluster, or of one of its channels, newest first, a page from `cursor` (VEZHA-208 S7d-1). A
    /// `channel` that is not this cluster's channel (another cluster's, a legacy one, an unknown id, a deleted one) is `NotFound`, the
    /// answer of the per-channel history: no oracle across clusters. Only rows written for this cluster are ever in it.
    pub async fn deliveries_of_cluster(
        &self,
        cluster: Uuid,
        channel: Option<Uuid>,
        cursor: LogCursor,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, ChannelServiceError> {
        if let Some(channel) = channel {
            self.get(cluster, channel).await?;
        }
        Ok(self
            .log
            .list_cluster(cluster, channel, cursor, limit)
            .await?)
    }

    /// The catalog of the kinds this process offers (VEZHA-208 S7d-1): generated from the registry, with whether a secret can be stored
    /// now and the limits the use cases enforce. Reads nothing: a fact about the process.
    pub fn catalog(&self) -> ChannelCatalog {
        ChannelCatalog {
            version: CHANNEL_CATALOG_VERSION,
            kinds: self.registry.specs(),
            secret_storage: self.repo.secrets_storable(),
            limits: CatalogLimits::current(),
        }
    }

    /// The delivery history of a channel of the cluster, newest first (see [`DeliveryLog::list`]).
    pub async fn deliveries(
        &self,
        cluster: Uuid,
        id: Uuid,
        before_id: Option<i64>,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, ChannelServiceError> {
        self.get(cluster, id).await?;
        Ok(self.log.list(cluster, id, before_id, limit).await?)
    }

    /// The rate limit of the test send: at most [`TEST_SEND_MAX_PER_WINDOW`] in [`TEST_SEND_WINDOW`] per channel, counted from this
    /// process's own sends (taken at once, so concurrent callers cannot both pass) and from the delivery log (the other replicas'
    /// and the earlier runs').
    async fn take_test_slot(
        &self,
        cluster: Uuid,
        channel: Uuid,
        now: Timestamp,
    ) -> Result<(), ChannelServiceError> {
        let window = i64::try_from(TEST_SEND_WINDOW.as_secs()).unwrap_or(i64::MAX);
        let since = datetime::minus_seconds(now, window);
        let refuse = |oldest: Timestamp| {
            let wait =
                datetime::seconds_between(datetime::plus_seconds(oldest, window), now).max(1);
            ChannelServiceError::RateLimited {
                retry_after: Duration::from_secs(u64::try_from(wait).unwrap_or(1)),
            }
        };
        {
            let mut taken = self
                .test_sends
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // a send counts until the window has passed it by (inclusive, like the log's `count_since`); an entry with nothing left is
            // dropped, so a channel that was tested once and deleted leaves nothing behind
            let TestSends {
                by_channel,
                by_cluster,
            } = &mut *taken;
            for list in by_channel.values_mut().chain(by_cluster.values_mut()) {
                list.retain(|at| *at >= since);
            }
            by_channel.retain(|_, list| !list.is_empty());
            by_cluster.retain(|_, list| !list.is_empty());
            // both limits are checked BEFORE either slot is taken: a refused call takes none
            for (list, cap) in [
                (
                    taken.by_channel.get(&(cluster, channel)),
                    TEST_SEND_MAX_PER_WINDOW,
                ),
                (
                    taken.by_cluster.get(&cluster),
                    TEST_SEND_MAX_PER_CLUSTER_PER_WINDOW,
                ),
            ] {
                if let Some(mine) = list
                    && mine.len() >= cap as usize
                {
                    let oldest = mine.iter().min().copied().unwrap_or(now);
                    return Err(refuse(oldest));
                }
            }
            taken
                .by_channel
                .entry((cluster, channel))
                .or_default()
                .push(now);
            taken.by_cluster.entry(cluster).or_default().push(now);
        }
        // the slots taken above are given back when the log says the limit was reached before this process's own sends (other replicas,
        // earlier runs, a channel that was deleted and made again) or cannot be read: nothing was sent
        let give_back = || {
            let mut taken = self
                .test_sends
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(mine) = taken.by_channel.get_mut(&(cluster, channel)) {
                mine.pop();
            }
            if let Some(mine) = taken.by_cluster.get_mut(&cluster) {
                mine.pop();
            }
        };
        let in_channel = self
            .log
            .count_since(cluster, channel, DeliveryOrigin::Test, since)
            .await;
        let in_cluster = self
            .log
            .count_cluster_since(cluster, DeliveryOrigin::Test, since)
            .await;
        match (in_channel, in_cluster) {
            (Ok(count), _) if count >= TEST_SEND_MAX_PER_WINDOW => {
                give_back();
                Err(refuse(now))
            }
            (_, Ok(count)) if count >= TEST_SEND_MAX_PER_CLUSTER_PER_WINDOW => {
                give_back();
                Err(refuse(now))
            }
            (Ok(_), Ok(_)) => Ok(()),
            (Err(error), _) | (_, Err(error)) => {
                give_back();
                Err(error.into())
            }
        }
    }

    /// Sends a synthetic message through the channel and records the attempt (origin `test`, with the asking user). The destination's
    /// refusal is DATA in the report, not an error; an error is a store failure or the rate limit. Never retried.
    pub async fn test_send(&self, cmd: TestSend) -> Result<TestSendReport, ChannelServiceError> {
        let open = self.open_in_cluster(cmd.cluster_id, cmd.id).await?;
        let channel = self
            .registry
            .get(&open.channel.kind)
            .ok_or(ChannelServiceError::UnknownKind)?
            .clone();
        let started = self.clock.now();
        self.take_test_slot(cmd.cluster_id, cmd.id, started).await?;
        let message = NotificationMessage {
            id: cmd.message_id,
            severity: Severity::Warning,
            title: "Vezha test notification".to_string(),
            body: "This is a test message sent from Vezha to check this notification channel. No action is needed."
                .to_string(),
            labels: BTreeMap::from([
                ("source".to_string(), "vezha".to_string()),
                ("kind".to_string(), open.channel.kind.clone()),
            ]),
            dedupe_key: format!("vezha-test-{}", cmd.id),
            links: Vec::new(),
        };
        let result = channel.send(&open.config, &message, self.limits).await;
        let secrets = secret_values(channel.as_ref(), &open.config);
        let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let attempt = self.attempt_row(
            &Attempt {
                channel: &open.channel,
                message: &message,
                origin: DeliveryOrigin::Test,
                actor: Some(cmd.actor),
                number: 1,
                started,
            },
            &result,
            &secrets,
        );
        let latency_ms = attempt.latency_ms;
        let report = |delivered, outcome: &str, error_text, status, remote_id| TestSendReport {
            delivered,
            outcome: outcome.to_string(),
            error_text,
            http_status_class: status,
            latency_ms,
            remote_id,
            logged: false,
        };
        let mut report = match &result {
            Ok(delivery) => report(
                true,
                OUTCOME_DELIVERED,
                None,
                None,
                delivery.remote_id.clone(),
            ),
            Err(error) => report(
                false,
                error.kind.as_str(),
                attempt.error_text.clone(),
                attempt.http_status_class,
                None,
            ),
        };
        report.logged = self.log.append(attempt).await.is_ok();
        Ok(report)
    }

    /// The delivery row of an attempt that went to the destination.
    fn attempt_row(
        &self,
        attempt: &Attempt<'_>,
        result: &Result<crate::notification::Delivery, ChannelError>,
        secrets: &[&str],
    ) -> NewDelivery {
        let Attempt {
            channel,
            message,
            origin,
            actor,
            number,
            started,
        } = *attempt;
        let finished = self.clock.now();
        let latency = datetime::millis_between(finished, started).clamp(0, i64::from(u32::MAX));
        let (outcome, retryable, retry_after, status, text) = match result {
            Ok(_) => (OUTCOME_DELIVERED.to_string(), false, None, None, None),
            Err(error) => (
                error.kind.as_str().to_string(),
                error.kind.is_retryable(),
                error
                    .kind
                    .retry_after()
                    .map(|d| Duration::from_secs(d.as_secs())),
                status_class_of(&error.detail),
                safe_error_text(&error.detail, secrets),
            ),
        };
        NewDelivery {
            channel_id: channel.id,
            cluster_id: match channel.scope {
                ChannelScope::Cluster(cluster) => Some(cluster),
                ChannelScope::Personal(_) => None,
            },
            message_id: message.id,
            dedupe_key: clip_dedupe_key(&message.dedupe_key),
            severity: message.severity,
            origin,
            actor_id: actor,
            attempt: number,
            outcome,
            retryable,
            retry_after,
            http_status_class: status,
            latency_ms: u32::try_from(latency).unwrap_or(u32::MAX),
            error_text: text,
            at: started,
        }
    }

    /// A row for a notification that was not attempted.
    fn skip_row(
        &self,
        channel_id: Uuid,
        stored: Option<&StoredChannel>,
        message: &NotificationMessage,
        attempt: u32,
        reason: SkipReason,
    ) -> NewDelivery {
        NewDelivery {
            channel_id,
            cluster_id: stored.and_then(|c| match c.scope {
                ChannelScope::Cluster(cluster) => Some(cluster),
                ChannelScope::Personal(_) => None,
            }),
            message_id: message.id,
            dedupe_key: clip_dedupe_key(&message.dedupe_key),
            severity: message.severity,
            origin: DeliveryOrigin::Alert,
            actor_id: None,
            attempt,
            outcome: reason.outcome().to_string(),
            retryable: false,
            retry_after: None,
            http_status_class: None,
            latency_ms: 0,
            error_text: None,
            at: self.clock.now(),
        }
    }

    /// Delivers `cmd.message` through the channel and answers what to do next (the entry the notification worker calls). The attempt is
    /// written to the delivery log. A channel that is gone, switched off or above the message's severity is
    /// [`SendOutcome::Skipped`] (nothing to retry); a failed attempt carries its [`RetryDecision`]. An error is a failure of the
    /// STORE (the channel could not be read): no attempt was made and the worker keeps the job to try again.
    pub async fn send(&self, cmd: SendThrough) -> Result<SendReport, ChannelServiceError> {
        let attempt = cmd.attempt.max(1);
        let message = &cmd.message;
        // S7b-1 QA F-8: a notification of one cluster is never sent through the channel of another. The boundary is decided on the row
        // WITHOUT its secrets (F-1), BEFORE anything is unsealed; a channel that is not this cluster's (another cluster's, a legacy
        // personal one, a stale id) is `Missing`, and the attempt is logged in THIS cluster's log, never in the channel's own.
        match self.repo.get(cmd.channel_id).await? {
            Some(stored)
                if stored.scope == ChannelScope::Cluster(cmd.cluster_id) && !stored.legacy => {}
            _ => {
                let mut row =
                    self.skip_row(cmd.channel_id, None, message, attempt, SkipReason::Missing);
                row.cluster_id = Some(cmd.cluster_id);
                return Ok(self.skipped(row, SkipReason::Missing).await);
            }
        }
        let open = match self.repo.open(cmd.channel_id).await {
            Ok(open) => open,
            // QA (S7b-1, F-5): only a secret that is DAMAGED or sealed under another key is a fault of the channel's config. A process
            // that has no cipher (`NotConfigured`: the key is not injected yet, a rollback to a build without it) or whose cipher failed
            // (`Failed`) is a fault of the STORE: the error below, no attempt made, the worker keeps the job. Giving up for good here
            // dropped every notification of every channel with a secret for as long as the key was missing.
            Err(ChannelStoreError::Secret(
                error @ (SecretError::Unreadable | SecretError::TooLong),
            )) => {
                // the channel exists but its secret no longer opens: a failure of the channel's config, nothing to retry
                let stored = self.repo.get(cmd.channel_id).await?;
                return Ok(self
                    .fail_before_send(
                        cmd.channel_id,
                        stored.as_ref(),
                        message,
                        attempt,
                        ChannelError::new(ChannelErrorKind::InvalidConfig, error.as_str()),
                    )
                    .await);
            }
            Err(error) => return Err(error.into()),
        };
        let Some(open) = open else {
            // deleted between the read above and this one
            let mut row =
                self.skip_row(cmd.channel_id, None, message, attempt, SkipReason::Missing);
            row.cluster_id = Some(cmd.cluster_id);
            return Ok(self.skipped(row, SkipReason::Missing).await);
        };
        let stored = &open.channel;
        if !stored.enabled {
            let row = self.skip_row(
                stored.id,
                Some(stored),
                message,
                attempt,
                SkipReason::Disabled,
            );
            return Ok(self.skipped(row, SkipReason::Disabled).await);
        }
        if message.severity == Severity::Warning && stored.min_severity == MinSeverity::Critical {
            let row = self.skip_row(
                stored.id,
                Some(stored),
                message,
                attempt,
                SkipReason::BelowMinSeverity,
            );
            return Ok(self.skipped(row, SkipReason::BelowMinSeverity).await);
        }
        let Some(channel) = self.registry.get(&stored.kind).cloned() else {
            return Ok(self
                .fail_before_send(
                    stored.id,
                    Some(stored),
                    message,
                    attempt,
                    ChannelError::new(ChannelErrorKind::InvalidConfig, "kind has no adapter"),
                )
                .await);
        };
        let started = self.clock.now();
        let result = channel.send(&open.config, message, self.limits).await;
        let secrets = secret_values(channel.as_ref(), &open.config);
        let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let row = self.attempt_row(
            &Attempt {
                channel: stored,
                message,
                origin: DeliveryOrigin::Alert,
                actor: None,
                number: attempt,
                started,
            },
            &result,
            &secrets,
        );
        let text = row.error_text.clone();
        let logged = self.log.append(row).await.is_ok();
        let outcome = match result {
            Ok(delivery) => SendOutcome::Delivered {
                remote_id: delivery.remote_id,
            },
            Err(error) => SendOutcome::Failed {
                kind: error.kind,
                detail: text.unwrap_or_default(),
                retry: decide_retry(stored.retry, attempt, error.kind),
            },
        };
        Ok(SendReport { outcome, logged })
    }

    async fn skipped(&self, row: NewDelivery, reason: SkipReason) -> SendReport {
        SendReport {
            outcome: SendOutcome::Skipped(reason),
            logged: self.log.append(row).await.is_ok(),
        }
    }

    /// A failure that happened before any request was made (the kind has no adapter, a secret that no longer opens): logged as an
    /// attempt, never retried.
    async fn fail_before_send(
        &self,
        channel_id: Uuid,
        stored: Option<&StoredChannel>,
        message: &NotificationMessage,
        attempt: u32,
        error: ChannelError,
    ) -> SendReport {
        let mut row = self.skip_row(channel_id, stored, message, attempt, SkipReason::Missing);
        row.outcome = error.kind.as_str().to_string();
        row.error_text = safe_error_text(&error.detail, &[]);
        let text = row.error_text.clone().unwrap_or_default();
        SendReport {
            outcome: SendOutcome::Failed {
                kind: error.kind,
                detail: text,
                retry: RetryDecision::GiveUp(GiveUp::NotRetryable),
            },
            logged: self.log.append(row).await.is_ok(),
        }
    }

    /// Deletes one batch ([`PRUNE_BATCH`]) of the delivery rows older than [`DELIVERY_LOG_RETENTION_DAYS`] days; how many. A scheduler
    /// calls it until it answers less than [`PRUNE_BATCH`].
    pub async fn prune_delivery_log(&self) -> Result<u64, RepoError> {
        let cutoff = datetime::minus_seconds(
            self.clock.now(),
            DELIVERY_LOG_RETENTION_DAYS.saturating_mul(86_400),
        );
        self.log.prune(cutoff, PRUNE_BATCH).await
    }
}

/// A [`SecretError`] on its own is a store failure to a caller.
impl From<SecretError> for ChannelServiceError {
    fn from(error: SecretError) -> Self {
        ChannelServiceError::Store(ChannelStoreError::Secret(error))
    }
}
