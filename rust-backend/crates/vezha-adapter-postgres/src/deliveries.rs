//! The Postgres implementation of the delivery log port (VEZHA-208 S7b-1): the table `notification_deliveries`, one row per attempt to
//! deliver a notification through a channel, append-only, pruned by age. The struct is [`crate::PgChannels`] (one repository, two ports,
//! one pool: the writes of the log are the ones that can wait for a lock, so the whole repository has a pool of its own).
//!
//! | method | what it runs |
//! |---|---|
//! | `append` | `INSERT INTO notification_deliveries (..) VALUES (..) RETURNING id`: always a new row (BIGSERIAL), `created_at` is the instant the use case stamped |
//! | `list` | `.. WHERE cluster_id = $1 AND channel_id = $2 [AND id < $3] ORDER BY id DESC LIMIT $4` (the limit clamped to 1..=200) |
//! | `count_since` | `SELECT count(*) .. WHERE cluster_id = $1 AND channel_id = $2 AND origin = $3 AND created_at >= $4` |
//! | `count_cluster_since` | `SELECT count(*) .. WHERE cluster_id = $1 AND origin = $2 AND created_at >= $3` (every channel of the cluster, the deleted ones included: `idx_notification_deliveries_cluster_origin_time`) |
//! | `prune` | `DELETE .. WHERE id IN (SELECT id .. WHERE created_at < $1 ORDER BY created_at, id LIMIT $2)`: strictly before, oldest first, at most the limit |
//!
//! The bounds are applied AGAIN here, at the boundary, whatever the caller did: the dedupe key is cut to 200 characters, the error text
//! goes through [`vezha_application::delivery_log::safe_error_text`] (control characters out, an address replaced, 200 bytes), the status
//! class is a single digit 1 to 5, the numbers are clamped to their columns. The table's CHECK constraints are the second line.

use async_trait::async_trait;
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::delivery_log::{MAX_LIST_LIMIT, clip_dedupe_key, safe_error_text};
use vezha_application::{
    DeliveryLog, DeliveryOrigin, DeliveryRecord, NewDelivery, RepoError as PortError, Severity,
};
use vezha_domain::datetime::{self, Timestamp};

use crate::call::{checkout, finish};
use crate::channels::PgChannels;
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::pool::Conn;
use crate::schema::notification_deliveries;
use crate::tx::{TxOptions, set_local_timeouts};

/// A stored row as the database returns it.
#[derive(Queryable, Selectable)]
#[diesel(table_name = notification_deliveries)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct DeliveryRow {
    id: i64,
    channel_id: Uuid,
    cluster_id: Option<Uuid>,
    message_id: Uuid,
    dedupe_key: String,
    severity: String,
    origin: String,
    actor_id: Option<Uuid>,
    attempt: i32,
    outcome: String,
    retryable: bool,
    retry_after_seconds: Option<i32>,
    http_status_class: Option<i16>,
    latency_ms: i32,
    error_text: Option<String>,
    created_at: OffsetDateTime,
}

/// A row to insert.
#[derive(Insertable)]
#[diesel(table_name = notification_deliveries)]
struct NewDeliveryRow<'a> {
    channel_id: Uuid,
    cluster_id: Option<Uuid>,
    message_id: Uuid,
    dedupe_key: &'a str,
    severity: &'a str,
    origin: &'a str,
    actor_id: Option<Uuid>,
    attempt: i32,
    outcome: &'a str,
    retryable: bool,
    retry_after_seconds: Option<i32>,
    http_status_class: Option<i16>,
    latency_ms: i32,
    error_text: Option<&'a str>,
    created_at: OffsetDateTime,
}

fn severity_of(word: &str) -> Result<Severity, RepoError> {
    match word {
        "warning" => Ok(Severity::Warning),
        "critical" => Ok(Severity::Critical),
        "clear" => Ok(Severity::Clear),
        _ => Err(RepoError::Internal(
            "an unknown severity in the delivery log".into(),
        )),
    }
}

/// The database's instant for the domain's (microseconds survive; the domain's range is inside `timestamptz`'s).
fn instant(at: Timestamp) -> Result<OffsetDateTime, RepoError> {
    OffsetDateTime::from_unix_timestamp(datetime::unix_secs(at))
        .ok()
        .and_then(|t| t.replace_nanosecond(datetime::subsec_nanos(at)).ok())
        .ok_or_else(|| RepoError::Internal("a timestamp outside the supported range".into()))
}

fn clamp_i32(value: u64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

impl DeliveryRow {
    fn into_port(self) -> Result<DeliveryRecord, RepoError> {
        Ok(DeliveryRecord {
            id: self.id,
            entry: NewDelivery {
                channel_id: self.channel_id,
                cluster_id: self.cluster_id,
                message_id: self.message_id,
                dedupe_key: self.dedupe_key,
                severity: severity_of(&self.severity)?,
                origin: DeliveryOrigin::parse(&self.origin).ok_or_else(|| {
                    RepoError::Internal("an unknown origin in the delivery log".into())
                })?,
                actor_id: self.actor_id,
                attempt: u32::try_from(self.attempt).unwrap_or(1),
                outcome: self.outcome,
                retryable: self.retryable,
                retry_after: self
                    .retry_after_seconds
                    .and_then(|s| u64::try_from(s).ok())
                    .map(std::time::Duration::from_secs),
                http_status_class: self.http_status_class.and_then(|c| u8::try_from(c).ok()),
                latency_ms: u32::try_from(self.latency_ms).unwrap_or(0),
                error_text: self.error_text,
                at: to_timestamp(self.created_at)?,
            },
        })
    }
}

#[async_trait]
impl DeliveryLog for PgChannels {
    async fn append(&self, entry: NewDelivery) -> Result<i64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = append_row(&mut conn, &entry).await;
        finish(conn, result)
    }

    async fn list(
        &self,
        cluster: Uuid,
        channel: Uuid,
        before_id: Option<i64>,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = list_rows(&mut conn, cluster, channel, before_id, limit).await;
        finish(conn, result)
    }

    async fn count_since(
        &self,
        cluster: Uuid,
        channel: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = count_rows(&mut conn, cluster, Some(channel), origin, since).await;
        finish(conn, result)
    }

    async fn count_cluster_since(
        &self,
        cluster: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = count_rows(&mut conn, cluster, None, origin, since).await;
        finish(conn, result)
    }

    async fn prune(&self, before: Timestamp, limit: u32) -> Result<u64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = prune_rows(&mut conn, before, limit).await;
        finish(conn, result)
    }
}

async fn append_row(conn: &mut Conn, entry: &NewDelivery) -> Result<i64, RepoError> {
    let dedupe_key = clip_dedupe_key(&entry.dedupe_key);
    let error_text = entry
        .error_text
        .as_deref()
        .and_then(|text| safe_error_text(text, &[]));
    let row = NewDeliveryRow {
        channel_id: entry.channel_id,
        cluster_id: entry.cluster_id,
        message_id: entry.message_id,
        dedupe_key: &dedupe_key,
        severity: entry.severity.as_str(),
        origin: entry.origin.as_str(),
        actor_id: entry.actor_id,
        attempt: clamp_i32(u64::from(entry.attempt.max(1))),
        outcome: &entry.outcome,
        retryable: entry.retryable,
        retry_after_seconds: entry.retry_after.map(|d| clamp_i32(d.as_secs())),
        http_status_class: entry
            .http_status_class
            .filter(|c| (1..=5).contains(c))
            .map(i16::from),
        latency_ms: clamp_i32(u64::from(entry.latency_ms)),
        error_text: error_text.as_deref(),
        created_at: instant(entry.at)?,
    };
    // QA (S7b-1, F-3): every statement of the log runs in a transaction that sets the server-side lock, statement and idle limits
    // (the way the channel writes do), so a lock another session holds on the table (a start-up schema transaction takes SHARE on it,
    // `CREATE INDEX IF NOT EXISTS`; a `VACUUM FULL` or an `ALTER` takes ACCESS EXCLUSIVE) is a bounded error and not a connection of the
    // two the notification pool has held for as long as the lock lasts.
    conn.transaction::<i64, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        Ok(diesel::insert_into(notification_deliveries::table)
            .values(&row)
            .returning(notification_deliveries::id)
            .get_result::<i64>(tx)
            .await?)
    })
    .await
}

async fn list_rows(
    conn: &mut Conn,
    cluster: Uuid,
    channel: Uuid,
    before_id: Option<i64>,
    limit: u32,
) -> Result<Vec<DeliveryRecord>, RepoError> {
    let rows = conn
        .transaction::<Vec<DeliveryRow>, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            set_local_timeouts(tx, TxOptions::default()).await?;
            let mut query = notification_deliveries::table
                .filter(notification_deliveries::cluster_id.eq(cluster))
                .filter(notification_deliveries::channel_id.eq(channel))
                .into_boxed();
            if let Some(before) = before_id {
                query = query.filter(notification_deliveries::id.lt(before));
            }
            Ok(query
                .order(notification_deliveries::id.desc())
                .limit(i64::from(limit.clamp(1, MAX_LIST_LIMIT)))
                .select(DeliveryRow::as_select())
                .load(tx)
                .await?)
        })
        .await?;
    rows.into_iter().map(DeliveryRow::into_port).collect()
}

/// The rows of `cluster` (and of `channel` when given) with this origin from `since` on.
async fn count_rows(
    conn: &mut Conn,
    cluster: Uuid,
    channel: Option<Uuid>,
    origin: DeliveryOrigin,
    since: Timestamp,
) -> Result<u32, RepoError> {
    let since = instant(since)?;
    let count: i64 = conn
        .transaction::<i64, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            set_local_timeouts(tx, TxOptions::default()).await?;
            let mut query = notification_deliveries::table
                .filter(notification_deliveries::cluster_id.eq(cluster))
                .filter(notification_deliveries::origin.eq(origin.as_str()))
                .filter(notification_deliveries::created_at.ge(since))
                .into_boxed();
            if let Some(channel) = channel {
                query = query.filter(notification_deliveries::channel_id.eq(channel));
            }
            Ok(query.count().get_result(tx).await?)
        })
        .await?;
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

async fn prune_rows(conn: &mut Conn, before: Timestamp, limit: u32) -> Result<u64, RepoError> {
    // the oldest rows first (by time, then id), at most `limit`; diesel has no form for a subselect of the table being deleted from
    // (the table would appear twice), so the ids are read and then deleted by id (two pruners may read the same ids: the second one
    // deletes fewer rows, which is harmless). One array parameter, however many ids.
    let before = instant(before)?;
    // QA (S7b-1, F-3): one transaction with the server-side limits (see `append_row`), the read of the ids and the delete together
    conn.transaction::<u64, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        let doomed: Vec<i64> = notification_deliveries::table
            .filter(notification_deliveries::created_at.lt(before))
            .order((
                notification_deliveries::created_at.asc(),
                notification_deliveries::id.asc(),
            ))
            .limit(i64::from(limit))
            .select(notification_deliveries::id)
            .load(tx)
            .await?;
        if doomed.is_empty() {
            return Ok(0);
        }
        let deleted = diesel::delete(
            notification_deliveries::table.filter(notification_deliveries::id.eq_any(&doomed)),
        )
        .execute(tx)
        .await?;
        Ok(deleted as u64)
    })
    .await
}
