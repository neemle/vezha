//! The delivery log port (VEZHA-208 S7b-1): one row per ATTEMPT to deliver a notification through a channel (an alert's attempt, or a
//! test send), appended by the channel use cases ([`crate::channels::ChannelService`]), read by the history of a channel, and pruned
//! after [`DELIVERY_LOG_RETENTION_DAYS`]. The adapter is `vezha-adapter-postgres` (`PgChannels`, table `notification_deliveries`).
//!
//! Classification (rulebook 201.1): Persistence, an append-only log (rulebook 402 / 202.8): no row is ever changed, a row leaves only by
//! the retention prune.
//!
//! # What a row holds, and what it never does
//!
//! The attempt (channel, notification id, dedupe key, severity, the attempt number, who started a test), the OUTCOME as a fixed word
//! ([`OUTCOME_DELIVERED`], a [`crate::ChannelErrorKind::as_str`] word, or a `skipped_*` word), whether a later attempt can succeed and
//! the destination's advice on when, the CLASS of the HTTP status (its first digit, never the status itself: 2, 3, 4, 5), the latency in
//! milliseconds, and a short scrubbed error text. It holds NO destination URL, NO secret value, NO reply body: the error text is the
//! channel's fixed-vocabulary detail ([`crate::ChannelError::detail`]) put through [`safe_error_text`] (control characters out, a text
//! with a scheme separator or with a secret of the channel dropped, at most [`MAX_ERROR_TEXT_BYTES`] bytes); the adapter applies the
//! same bound again at the boundary, so no caller can write a long or unsafe text.
//!
//! # Rules every implementation keeps (the contract suite `port_contract_delivery_log` pins them)
//!
//! * `append` ALWAYS adds a row and never replaces one: two attempts with the same notification id and attempt number are two rows
//!   with two ids (ids grow);
//! * `list` is newest first (by id), holds one channel's rows OF ONE CLUSTER, pages with `before_id`, and answers at most
//!   [`MAX_LIST_LIMIT`];
//! * `count_since` counts the rows of one channel of one cluster and one origin stamped at or after the instant, and
//!   `count_cluster_since` those of every channel of the cluster (the rate limits of the test send read them);
//! * `prune(before, limit)` deletes the rows stamped STRICTLY before `before`, oldest first, at most `limit`, and answers how many; a
//!   row stamped at `before` stays;
//! * (S7d-1) `last_per_channel(cluster)` answers the newest row of each channel the cluster has, in one read (the suite
//!   `port_contract_last_delivery`: it needs the channels, so it runs over the repository and the log together);
//! * (S7d-1) `list_cluster(cluster, channel, cursor, limit)` is the cluster-wide history, newest first, keyset-paged by id in both
//!   directions (`port_contract_delivery_log_cluster`).

use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::notification::Severity;
use crate::repo::RepoError;

/// How long a delivery row is kept, in days.
pub const DELIVERY_LOG_RETENTION_DAYS: i64 = 30;

/// The most rows one prune call deletes.
pub const PRUNE_BATCH: u32 = 5000;

/// The longest error text of a row, in bytes.
pub const MAX_ERROR_TEXT_BYTES: usize = 200;

/// The longest dedupe key of a row, in characters.
pub const MAX_DEDUPE_KEY_CHARACTERS: usize = 200;

/// The most rows one `list` answers.
pub const MAX_LIST_LIMIT: u32 = 200;

/// The outcome word of a delivered notification.
pub const OUTCOME_DELIVERED: &str = "delivered";
/// The outcome word of a notification a disabled channel did not take.
pub const OUTCOME_SKIPPED_DISABLED: &str = "skipped_disabled";
/// The outcome word of a notification below the channel's minimum severity.
pub const OUTCOME_SKIPPED_SEVERITY: &str = "skipped_severity";
/// The outcome word of a notification for a channel that is gone.
pub const OUTCOME_SKIPPED_MISSING: &str = "skipped_missing";

/// What the text of an error becomes when it is not safe to keep.
pub const REDACTED_TEXT: &str = "[redacted]";

/// Where an attempt came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryOrigin {
    /// A notification of the alert pipeline.
    Alert,
    /// A test send a user asked for.
    Test,
}

impl DeliveryOrigin {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryOrigin::Alert => "alert",
            DeliveryOrigin::Test => "test",
        }
    }

    /// The value of a stored word.
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "alert" => Some(DeliveryOrigin::Alert),
            "test" => Some(DeliveryOrigin::Test),
            _ => None,
        }
    }
}

/// An attempt to append.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDelivery {
    /// The channel the attempt went through.
    pub channel_id: Uuid,
    /// The channel's cluster (`None` for a channel that is gone or a legacy one).
    pub cluster_id: Option<Uuid>,
    /// The notification (stable across the retries of one delivery).
    pub message_id: Uuid,
    /// The dedupe key of the message (cut to [`MAX_DEDUPE_KEY_CHARACTERS`] by the adapter).
    pub dedupe_key: String,
    /// How serious the message was.
    pub severity: Severity,
    /// Where the attempt came from.
    pub origin: DeliveryOrigin,
    /// The user who started a test send (`None` for an alert's attempt).
    pub actor_id: Option<Uuid>,
    /// Which attempt of the delivery (1 for the first).
    pub attempt: u32,
    /// The outcome word.
    pub outcome: String,
    /// Whether a later attempt can succeed.
    pub retryable: bool,
    /// How long the destination asked to wait (whole seconds), when it said.
    pub retry_after: Option<Duration>,
    /// The first digit of the HTTP status (1 to 5), when there was one.
    pub http_status_class: Option<u8>,
    /// How long the attempt took, in milliseconds.
    pub latency_ms: u32,
    /// A short scrubbed error text (at most [`MAX_ERROR_TEXT_BYTES`] bytes).
    pub error_text: Option<String>,
    /// When the attempt was made (the clock port's instant).
    pub at: Timestamp,
}

/// A stored attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    /// The row's id (grows with every append).
    pub id: i64,
    /// What was appended, as stored (bounds applied).
    pub entry: NewDelivery,
}

/// The delivery log.
#[async_trait]
pub trait DeliveryLog: Send + Sync {
    /// Appends `entry` (always a new row); the id of the row.
    async fn append(&self, entry: NewDelivery) -> Result<i64, RepoError>;

    /// The rows of `channel` of `cluster` (a row is in the cluster it was written for, whatever channel id it names: S7b-1 QA F-9), newest
    /// first, those with an id below `before_id` when given, at most `limit` (clamped to `1..=`[`MAX_LIST_LIMIT`]).
    async fn list(
        &self,
        cluster: Uuid,
        channel: Uuid,
        before_id: Option<i64>,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError>;

    /// How many rows of `channel` of `cluster` with this `origin` are stamped at or after `since`.
    async fn count_since(
        &self,
        cluster: Uuid,
        channel: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError>;

    /// How many rows of ALL the channels of `cluster` (the deleted ones too: a row outlives its channel) with this `origin` are stamped at
    /// or after `since` (S7b-2: the per-cluster limit of the test send, which a create-and-delete cycle cannot reset).
    async fn count_cluster_since(
        &self,
        cluster: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError>;

    /// Deletes the rows stamped strictly before `before`, oldest first, at most `limit`; how many were deleted.
    async fn prune(&self, before: Timestamp, limit: u32) -> Result<u64, RepoError>;

    /// The NEWEST row of each cluster channel `cluster` HAS now (the channels of the repository both ports belong to), in ONE read: the
    /// "last delivery" of a channel list without a read per channel (VEZHA-208 S7d-1). A channel with no row of this cluster is absent from
    /// the answer; at most one row per channel and at most [`crate::channel_repo::MAX_CHANNELS_PER_CLUSTER`] rows; a row of a channel the
    /// cluster no longer has, and a row written for another cluster whatever channel id it names (S7b-1 QA F-9), is never in it. The order
    /// of the rows is unspecified (the caller matches them by `entry.channel_id`).
    async fn last_per_channel(&self, cluster: Uuid) -> Result<Vec<DeliveryRecord>, RepoError>;

    /// The rows of ALL the channels of `cluster` (a row outlives its channel, so a deleted channel's rows are in it), optionally of one
    /// `channel`, newest first, a page of at most `limit` (clamped to `1..=`[`MAX_LIST_LIMIT`]) from `cursor` (VEZHA-208 S7d-1, the
    /// cluster-wide history the page reads Older and Newer). Only the rows written for this cluster, whatever channel id they name.
    async fn list_cluster(
        &self,
        cluster: Uuid,
        channel: Option<Uuid>,
        cursor: LogCursor,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError>;
}

/// Where a page of the cluster-wide history starts (keyset paging by the row's id: a row appended while the user pages never shifts a page).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogCursor {
    /// The newest rows.
    Newest,
    /// The rows OLDER than this id (strictly below it): the next page of `Older`.
    Before(i64),
    /// The rows NEWER than this id (strictly above it): the `limit` of them that follow it, still answered newest first.
    After(i64),
}

/// `text` without control characters (each becomes a space) and cut to at most `max_bytes` bytes on a character boundary.
pub fn clip_text(text: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

/// The dedupe key of a row: control characters out, at most [`MAX_DEDUPE_KEY_CHARACTERS`] characters.
pub fn clip_dedupe_key(key: &str) -> String {
    key.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_DEDUPE_KEY_CHARACTERS)
        .collect()
}

/// The error text a row may keep: `detail` with control characters out; the whole text is replaced by [`REDACTED_TEXT`] when it holds a
/// scheme separator (`://`: an address) or one of the `secrets` (values of the channel's secret fields at least 4 bytes long: a shorter
/// one would blank every text); at most [`MAX_ERROR_TEXT_BYTES`] bytes; `None` when nothing is left.
pub fn safe_error_text(detail: &str, secrets: &[&str]) -> Option<String> {
    let text = clip_text(detail, usize::MAX);
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if text.contains("://") || secrets.iter().any(|s| s.len() >= 4 && text.contains(s)) {
        return Some(REDACTED_TEXT.to_string());
    }
    let clipped = clip_text(text, MAX_ERROR_TEXT_BYTES);
    let clipped = clipped.trim();
    (!clipped.is_empty()).then(|| clipped.to_string())
}

/// The class of the HTTP status a channel's detail names (`http 503` is 5; `http 400: invalid_payload` is 4): `None` when it names none.
pub fn status_class_of(detail: &str) -> Option<u8> {
    let digits: String = detail
        .strip_prefix("http ")?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let status: u16 = digits.parse().ok()?;
    (100..=599)
        .contains(&status)
        .then(|| u8::try_from(status / 100).ok())
        .flatten()
}
