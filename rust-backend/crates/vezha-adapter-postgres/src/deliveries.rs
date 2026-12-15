//! The Postgres implementation of the delivery log port (VEZHA-208 S7b-1): the table `notification_deliveries`, one row per attempt to
//! deliver a notification through a channel, append-only, pruned by age. The struct is [`crate::PgChannels`] (one repository, two ports,
//! one pool: the writes of the log are the ones that can wait for a lock, so the whole repository has a pool of its own).
//!
//! | method | what it runs |
//! |---|---|
//! | `append` | `INSERT INTO notification_deliveries (..) VALUES (..) RETURNING id`: always a new row (BIGSERIAL), `created_at` is the instant the use case stamped |
//! | `list` | `.. WHERE cluster_id = $1 AND channel_id = $2 [AND id < $3] ORDER BY id DESC LIMIT $4` (the limit clamped to 1..=200; since the S7d-1 QA both equalities are ranges and the order is `channel_id, cluster_id, id`, see `channel_page_query`) |
//! | `count_since` | `SELECT count(*) .. WHERE cluster_id = $1 AND channel_id = $2 AND origin = $3 AND created_at >= $4` |
//! | `count_cluster_since` | `SELECT count(*) .. WHERE cluster_id = $1 AND origin = $2 AND created_at >= $3` (every channel of the cluster, the deleted ones included: `idx_notification_deliveries_cluster_origin_time`) |
//! | `prune` | `DELETE .. WHERE id IN (SELECT id .. WHERE created_at < $1 ORDER BY created_at, id LIMIT $2)`: strictly before, oldest first, at most the limit |
//! | `last_per_channel` | ONE statement: `.. WHERE id IN (SELECT (SELECT max(n.id) .. WHERE n.channel_id = c.id AND n.cluster_id = $1) FROM notification_channels c WHERE c.cluster_id = $1 AND c.kind IS NOT NULL)` (VEZHA-208 S7d-1; the query builder, an alias for the inner read): one index probe per channel of the cluster, at most 50 |
//! | `list_cluster` | `.. WHERE cluster_id = $1 [AND channel_id = $2] [AND id < $3 \| id > $3] ORDER BY id DESC (ASC after a cursor, turned over) LIMIT $4` by `idx_notification_deliveries_cluster_id`, or `idx_notification_deliveries_channel_cluster` for one channel (S7d-1; QA F-2: both as ranges, ORDER BY channel_id, cluster_id, id) |
//!
//! The bounds are applied AGAIN here, at the boundary, whatever the caller did: the dedupe key is cut to 200 characters, the error text
//! goes through [`vezha_application::delivery_log::safe_error_text`] (control characters out, an address replaced, 200 bytes), the status
//! class is a single digit 1 to 5, the numbers are clamped to their columns. The table's CHECK constraints are the second line.

use async_trait::async_trait;
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::channel_repo::MAX_CHANNELS_PER_CLUSTER;
use vezha_application::delivery_log::{MAX_LIST_LIMIT, clip_dedupe_key, safe_error_text};
use vezha_application::{
    DeliveryLog, DeliveryOrigin, DeliveryRecord, LogCursor, NewDelivery, RepoError as PortError,
    Severity,
};
use vezha_domain::datetime::{self, Timestamp};

use crate::call::{FirstRow, checkout, finish};
use crate::channels::PgChannels;
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::pool::Conn;
use crate::schema::{notification_channels, notification_deliveries};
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

    async fn last_per_channel(&self, cluster: Uuid) -> Result<Vec<DeliveryRecord>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = last_rows(&mut conn, cluster).await;
        finish(conn, result)
    }

    async fn list_cluster(
        &self,
        cluster: Uuid,
        channel: Option<Uuid>,
        cursor: LogCursor,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = list_cluster_rows(&mut conn, cluster, channel, cursor, limit).await;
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
            .first_row::<i64>(tx)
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
            // QA (S7d-1, F-2): the page of one channel is the same page as the cluster history's `channel=` one, with the same form (two
            // equalities let the planner walk the primary key through the whole table for a channel id that is hot elsewhere)
            let cursor = before_id.map_or(LogCursor::Newest, LogCursor::Before);
            Ok(channel_page_query(cluster, channel, cursor)
                .limit(i64::from(limit.clamp(1, MAX_LIST_LIMIT)))
                .select(DeliveryRow::as_select())
                .load(tx)
                .await?)
        })
        .await?;
    rows.into_iter().map(DeliveryRow::into_port).collect()
}

diesel::alias!(notification_deliveries as newest_delivery: NewestDelivery);

/// The query of `last_per_channel` (a macro: its type, with the alias and the subselects, cannot be named, and the statement text for the
/// plan tests must come from the very same builder as the repository's call).
macro_rules! last_per_channel_query {
    ($cluster:expr) => {{
        let cluster: Uuid = $cluster;
        let newest_id = newest_delivery
            .filter(
                newest_delivery
                    .field(notification_deliveries::channel_id)
                    .eq(notification_channels::id),
            )
            .filter(
                newest_delivery
                    .field(notification_deliveries::cluster_id)
                    .eq(cluster),
            )
            .select(diesel::dsl::max(
                newest_delivery.field(notification_deliveries::id),
            ))
            .single_value();
        let newest_of_each_channel = notification_channels::table
            .filter(notification_channels::cluster_id.eq(cluster))
            .filter(notification_channels::kind.is_not_null())
            .select(newest_id);
        notification_deliveries::table
            .filter(
                notification_deliveries::id
                    .nullable()
                    .eq_any(newest_of_each_channel),
            )
            // belt and braces: whatever the subselect did, only this cluster's rows
            .filter(notification_deliveries::cluster_id.eq(cluster))
            .limit(i64::try_from(MAX_CHANNELS_PER_CLUSTER).unwrap_or(50))
            .select(DeliveryRow::as_select())
    }};
}

/// The newest row of each cluster channel of `cluster`, in ONE statement (VEZHA-208 S7d-1):
///
/// ```sql
/// SELECT d.* FROM notification_deliveries d
///  WHERE d.id IN (SELECT (SELECT max(n.id) FROM notification_deliveries n
///                          WHERE n.channel_id = c.id AND n.cluster_id = $1)
///                   FROM notification_channels c WHERE c.cluster_id = $1 AND c.kind IS NOT NULL)
/// ```
///
/// The driver is the cluster's channels (at most 50 rows); for each, `max(id)` over its rows is one backward probe of
/// `idx_notification_deliveries_channel_cluster (channel_id, cluster_id, id DESC)` (the planner's min/max rewrite: the first entry of the
/// channel and the cluster, whatever other clusters wrote under the channel's id), and the outer `IN` is at most fifty primary-key lookups. The cost does not grow with the size of the table. Written with
/// the query builder (an alias of the table for the inner read), not as text: no raw SQL.
async fn last_rows(conn: &mut Conn, cluster: Uuid) -> Result<Vec<DeliveryRecord>, RepoError> {
    let rows = conn
        .transaction::<Vec<DeliveryRow>, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            set_local_timeouts(tx, TxOptions::default()).await?;
            Ok(last_per_channel_query!(cluster).load(tx).await?)
        })
        .await?;
    rows.into_iter().map(DeliveryRow::into_port).collect()
}

/// The statement of `last_per_channel` for `cluster`, as text with its bound values (`SELECT .. -- binds: [..]`), for the query-plan tests
/// of the database tier (they run `EXPLAIN` on exactly what the repository runs). Nothing in production calls it.
#[doc(hidden)]
pub fn last_per_channel_statement(cluster: Uuid) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&last_per_channel_query!(cluster)).to_string()
}

/// The statement of one page of the cluster-wide history, as text with its bound values (see [`last_per_channel_statement`]).
#[doc(hidden)]
pub fn cluster_page_statement(
    cluster: Uuid,
    channel: Option<Uuid>,
    cursor: LogCursor,
    limit: u32,
) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&cluster_page_query(cluster, channel, cursor, limit))
        .to_string()
}

/// The page of the cluster-wide history: one cluster, optionally one channel, a keyset cursor, newest first (a page after a cursor is read
/// in ascending order and the caller turns it over).
///
/// **Why the cluster is a range and the order starts with it.** The table is shared by every cluster. For `WHERE cluster_id = $1 ORDER BY
/// id DESC LIMIT n` the planner can walk the PRIMARY KEY backwards and filter, and it does when the cluster's rows are a fair share of the
/// table, because it assumes they are spread evenly; for a cluster whose rows are all OLD (it stopped alerting) that walk crosses every
/// newer row of every other cluster (8 630 blocks and 199 ms at 510 000 rows in the plan test, growing with the table). Written as
/// `cluster_id >= $1 AND cluster_id <= $1 ORDER BY cluster_id ASC, id DESC` (the same rows: the range is one value), no index but
/// `idx_notification_deliveries_cluster_id (cluster_id, id DESC)` gives that order without a sort, so the page is a range scan of `n`
/// entries of that index whatever the table holds (a page after a cursor orders by `cluster_id DESC, id ASC`: the same index read
/// backwards). With a channel, [`channel_page_query`] does the same with `idx_notification_deliveries_channel_cluster` (QA F-2).
fn cluster_page_query(
    cluster: Uuid,
    channel: Option<Uuid>,
    cursor: LogCursor,
    limit: u32,
) -> notification_deliveries::BoxedQuery<'static, diesel::pg::Pg> {
    let limit = i64::from(limit.clamp(1, MAX_LIST_LIMIT));
    if let Some(channel) = channel {
        // QA (S7d-1, F-2): the same two lines of reasoning as for the cluster, for the channel. With two EQUALITIES the planner drops them
        // from the order and may walk the PRIMARY KEY backwards and filter; it does so for a channel id that the statistics list as hot
        // and whose rows in THIS cluster are few or none (rows other clusters wrote under it, S7b-1 QA F-9; a channel that was hot and went
        // quiet before the next ANALYZE): 106 641 blocks and 4.3 s at 5.1 million rows for a page with no row to return. Both as ranges
        // and the order `channel_id, cluster_id, id`, only `idx_notification_deliveries_channel_cluster` gives that order: 4 blocks.
        return channel_page_query(cluster, channel, cursor).limit(limit);
    }
    let query = notification_deliveries::table
        .filter(notification_deliveries::cluster_id.ge(cluster))
        .filter(notification_deliveries::cluster_id.le(cluster))
        .into_boxed();
    match cursor {
        LogCursor::Newest => query.order((
            notification_deliveries::cluster_id.asc(),
            notification_deliveries::id.desc(),
        )),
        LogCursor::Before(id) => query.filter(notification_deliveries::id.lt(id)).order((
            notification_deliveries::cluster_id.asc(),
            notification_deliveries::id.desc(),
        )),
        LogCursor::After(id) => query.filter(notification_deliveries::id.gt(id)).order((
            notification_deliveries::cluster_id.desc(),
            notification_deliveries::id.asc(),
        )),
    }
    .limit(limit)
}

/// The rows of ONE channel of one cluster from a keyset cursor, newest first (a page after a cursor ascending: the caller turns it over),
/// without a limit. `channel_id` and `cluster_id` are RANGES of one value and the order is `channel_id, cluster_id, id`: the statistics of
/// the table can make the planner believe a channel id is hot in the cluster when it is not (QA F-2: it then walks the primary key through
/// the whole table), and with this form no index but `idx_notification_deliveries_channel_cluster (channel_id, cluster_id, id DESC)` can
/// give the order, so the page is a range scan of at most `limit` entries whatever the statistics say.
fn channel_page_query(
    cluster: Uuid,
    channel: Uuid,
    cursor: LogCursor,
) -> notification_deliveries::BoxedQuery<'static, diesel::pg::Pg> {
    let query = notification_deliveries::table
        .filter(notification_deliveries::channel_id.ge(channel))
        .filter(notification_deliveries::channel_id.le(channel))
        .filter(notification_deliveries::cluster_id.ge(cluster))
        .filter(notification_deliveries::cluster_id.le(cluster))
        .into_boxed();
    match cursor {
        LogCursor::Newest => query.order((
            notification_deliveries::channel_id.asc(),
            notification_deliveries::cluster_id.asc(),
            notification_deliveries::id.desc(),
        )),
        LogCursor::Before(id) => query.filter(notification_deliveries::id.lt(id)).order((
            notification_deliveries::channel_id.asc(),
            notification_deliveries::cluster_id.asc(),
            notification_deliveries::id.desc(),
        )),
        LogCursor::After(id) => query.filter(notification_deliveries::id.gt(id)).order((
            notification_deliveries::channel_id.desc(),
            notification_deliveries::cluster_id.desc(),
            notification_deliveries::id.asc(),
        )),
    }
}

/// A page of the cluster-wide history: `WHERE cluster_id = $1 [AND channel_id = $2] [AND id < $3 | id > $3] ORDER BY id DESC (ASC for a
/// page after a cursor, answered newest first) LIMIT $4`, by `idx_notification_deliveries_cluster_id` (the cluster's rows, newest first)
/// or, for one channel, `idx_notification_deliveries_channel_cluster` (QA F-2).
async fn list_cluster_rows(
    conn: &mut Conn,
    cluster: Uuid,
    channel: Option<Uuid>,
    cursor: LogCursor,
    limit: u32,
) -> Result<Vec<DeliveryRecord>, RepoError> {
    let rows = conn
        .transaction::<Vec<DeliveryRow>, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            set_local_timeouts(tx, TxOptions::default()).await?;
            let newer_page = matches!(cursor, LogCursor::After(_));
            let mut rows: Vec<DeliveryRow> = cluster_page_query(cluster, channel, cursor, limit)
                .load(tx)
                .await?;
            if newer_page {
                // the rows right after the cursor, answered newest first like every other page
                rows.reverse();
            }
            Ok(rows)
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
            Ok(query.count().first_row(tx).await?)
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
