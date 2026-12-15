//! The Postgres implementation of the notification policy store port (VEZHA-208 S9b): the policy of a cluster, the
//! state of its alerts as ROWS, the outbox and the decision log, on four tables (`schema.rs`, the migration in the
//! backend's `bootstrap/schema.rs`, the down script `migrations/business/00000000000006_notification_policy_s9b/down.sql`). Every statement is
//! diesel's DSL: no raw SQL (rulebook 202.10). One connection per port call (`call::checkout`), and no raw
//! `diesel::result::Error` outlives a method.
//!
//! What each method runs:
//!
//! * `load_policy`: one `SELECT` of the cluster's row (policy envelope and version).
//! * `save_policy`: ONE transaction: `INSERT .. ON CONFLICT DO NOTHING` of the cluster's row (the existence check: a
//!   missing cluster is the foreign key's refusal), then `UPDATE .. WHERE policy_version = $expected` that bumps both
//!   versions and sets the full tick to `now`; no row updated: the stored version is read and answered as `Stale`.
//! * `load_slice`: ONE read-only `REPEATABLE READ` transaction: the cluster's row FIRST (its version and, when asked
//!   for, its policy: ONE statement, so the policy is the one of the version), then the rows named, the groups, the
//!   due rows, the members of the groups that are due and the flap histories; or every row when the full tick is due.
//! * `commit`: ONE transaction: the cluster's row as above, then the COMPARE-AND-SET `UPDATE .. SET state_version =
//!   state_version + 1 WHERE state_version = $expected` (no row updated: a conflict and nothing else ran), the deletes,
//!   the upserts (`ON CONFLICT DO UPDATE`) per family, the cluster's `next_wakeup` as the `min(wake_at)` of its rows,
//!   the outbox rows and the log rows.
//! * `due_clusters`: the clusters whose `next_wakeup` is at or before `now` and those whose `full_tick_at` is, merged,
//!   earliest first.
//! * `pending_outbox`: `.. WHERE cluster_id = $1 AND sent_at IS NULL ORDER BY state_version, ordinal LIMIT $2`.
//! * `mark_outbox_sent`: `UPDATE .. SET sent_at = $now WHERE cluster_id = $1 AND id = ANY($2) AND sent_at IS NULL`.
//! * `decision_log`: `.. WHERE cluster_id = $1 ORDER BY id DESC LIMIT $2`.
//! * `prune`: ONE transaction: the oldest `limit` log rows older than the bound and the oldest `limit` SENT outbox
//!   rows older than the bound, of one cluster, selected `FOR UPDATE SKIP LOCKED` (a row a concurrent prune holds is
//!   skipped, not waited for, so two evaluators take different rows: S9b-2 QA F-12) and then deleted by id; it says
//!   whether either selection was a full batch (`PruneBatch::more`), not how many rows it deleted.
//!
//! # Why the version is read first
//!
//! `load_slice` reads the cluster's version before the rows, inside one snapshot, and `commit` compares it. A commit
//! that lands between two calls of one evaluation bumps the version, so the later `commit` answers a conflict and the
//! caller reads again: the evaluation never applies a decision made on rows another writer changed. There is no lock.
//! The policy is read with the version (S9b QA F-3): `save_policy` bumps the state version, so a decision made under
//! a policy that was replaced after the slice was read cannot be committed either. (A policy read by a SEPARATE
//! `load_policy` call before the slice has no such guarantee; the evaluator does not make that read.)
//!
//! A conflict may leave the cluster's EMPTY bookkeeping row behind (version 0, no rows): the existence check and the
//! compare-and-set are two statements of one transaction that commits with the answer.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use diesel::dsl::min;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Jsonb, Nullable, Text};
use diesel::upsert::excluded;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use serde_json::Value;
use uuid::Uuid;
use vezha_application::policy_repo::{FULL_TICK_PERIOD_SECS, retention_retry_secs};
use vezha_application::{
    CommitOutcome, LoggedDecision, NotificationPolicyRepo, OutboxEntry, PruneBatch, Pruned,
    RepoError as PortError, Row, SaveOutcome, SliceRequest, StateChange, StateSlice, StoredPolicy,
    Writes,
};
use vezha_domain::notification_policy::{
    AlertState, Decision, GroupState, HeldClear, LegacyIncident, Notice, PolicySet, Secs,
};

use crate::call::{FirstRow, checkout, finish};
use crate::error::RepoError;
use crate::policy_json::{decode, encode};
use crate::pool::{Conn, PgPool};
use crate::schema::{
    notification_policy_clusters as clusters, notification_policy_log as log,
    notification_policy_outbox as outbox, notification_policy_rows as rows,
};
use crate::tx::{TxOptions, set_local_timeouts};

const ALERT: &str = "alert";
const GROUP: &str = "group";
const FLAP: &str = "flap";
const LEGACY: &str = "legacy";
const HELD_CLEAR: &str = "held_clear";

/// How many rows one statement writes or reads by key (the driver's bind limit is far above it).
const BATCH: usize = 1_000;

type RawRow = (String, String, Value, Option<i64>);

/// A row to write.
#[derive(Insertable)]
#[diesel(table_name = rows)]
struct NewRow<'a> {
    cluster_id: Uuid,
    family: &'a str,
    row_key: &'a str,
    body: Value,
    wake_at: Option<i64>,
}

/// An outbox row to write.
#[derive(Insertable)]
#[diesel(table_name = outbox)]
struct NewOutboxRow<'a> {
    cluster_id: Uuid,
    state_version: i64,
    ordinal: i32,
    identity: &'a str,
    notice: Value,
    created_at: i64,
}

/// A log row to write.
#[derive(Insertable)]
#[diesel(table_name = log)]
struct NewLogRow<'a> {
    cluster_id: Uuid,
    logged_at: i64,
    word: &'a str,
    alert: &'a str,
    decision: Value,
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = outbox)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct OutboxRow {
    id: i64,
    cluster_id: Uuid,
    identity: String,
    notice: Value,
    created_at: i64,
    sent_at: Option<i64>,
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = log)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct LogRow {
    id: i64,
    logged_at: i64,
    word: String,
    alert: String,
    decision: Value,
}

/// The notification policy store on Postgres.
#[derive(Clone)]
pub struct PgNotificationPolicy {
    pool: PgPool,
}

impl PgNotificationPolicy {
    /// The store over `pool` (the notification pool: see `repositories.rs`).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn limit_of(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

#[async_trait]
impl NotificationPolicyRepo for PgNotificationPolicy {
    async fn load_policy(&self, cluster: Uuid) -> Result<StoredPolicy, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = read_policy(&mut conn, cluster).await;
        finish(conn, result)
    }

    async fn save_policy(
        &self,
        cluster: Uuid,
        policy: &PolicySet,
        expected_version: i64,
        now: Secs,
    ) -> Result<SaveOutcome, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = store_policy(&mut conn, cluster, policy, expected_version, now).await;
        finish(conn, result)
    }

    async fn load_slice(
        &self,
        cluster: Uuid,
        request: &SliceRequest,
    ) -> Result<StateSlice, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = slice_in_snapshot(&mut conn, cluster, request).await;
        finish(conn, result)
    }

    async fn commit(&self, cluster: Uuid, change: StateChange) -> Result<CommitOutcome, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = commit_change(&mut conn, cluster, &change).await;
        finish(conn, result)
    }

    async fn due_clusters(&self, now: Secs, limit: usize) -> Result<Vec<Uuid>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = clusters_due(&mut conn, now, limit).await;
        finish(conn, result)
    }

    async fn pending_outbox(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = outbox_pending(&mut conn, cluster, limit).await;
        finish(conn, result)
    }

    async fn mark_outbox_sent(
        &self,
        cluster: Uuid,
        ids: &[i64],
        now: Secs,
    ) -> Result<u64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = outbox_mark_sent(&mut conn, cluster, ids, now).await;
        finish(conn, result)
    }

    async fn decision_log(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<LoggedDecision>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = log_newest(&mut conn, cluster, limit).await;
        finish(conn, result)
    }

    async fn prune(
        &self,
        cluster: Uuid,
        decisions_before: Secs,
        sent_before: Secs,
        limit: usize,
    ) -> Result<PruneBatch, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result =
            prune_in_transaction(&mut conn, cluster, (decisions_before, sent_before), limit).await;
        finish(conn, result)
    }
}

/// The slice, read in ONE read-only snapshot (the version first).
async fn slice_in_snapshot(
    conn: &mut Conn,
    cluster: Uuid,
    request: &SliceRequest,
) -> Result<StateSlice, RepoError> {
    conn.build_transaction()
        .read_only()
        .repeatable_read()
        .run::<StateSlice, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            set_local_timeouts(tx, TxOptions::default()).await?;
            read_slice(tx, cluster, request).await
        })
        .await
}

async fn commit_change(
    conn: &mut Conn,
    cluster: Uuid,
    change: &StateChange,
) -> Result<CommitOutcome, RepoError> {
    conn.transaction::<CommitOutcome, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        apply_change(tx, cluster, change).await
    })
    .await
}

async fn prune_in_transaction(
    conn: &mut Conn,
    cluster: Uuid,
    before: (Secs, Secs),
    limit: usize,
) -> Result<PruneBatch, RepoError> {
    conn.transaction::<PruneBatch, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        prune_rows(tx, cluster, before, limit).await
    })
    .await
}

async fn read_policy(conn: &mut Conn, cluster: Uuid) -> Result<StoredPolicy, RepoError> {
    let stored = clusters::table
        .find(cluster)
        .select((clusters::policy_json, clusters::policy_version))
        .first::<(Option<Value>, i64)>(conn)
        .await
        .optional()?;
    match stored {
        Some((json, version)) => stored_policy(json, version),
        None => Ok(StoredPolicy::default()),
    }
}

/// The policy of a cluster's row: the envelope decoded (the empty routed policy when none was ever saved) and its
/// version.
fn stored_policy(json: Option<Value>, version: i64) -> Result<StoredPolicy, RepoError> {
    let policy = match json {
        Some(envelope) => decode!(PolicySet, envelope),
        None => PolicySet::routed(Vec::new()),
    };
    Ok(StoredPolicy { policy, version })
}

async fn store_policy(
    conn: &mut Conn,
    cluster: Uuid,
    policy: &PolicySet,
    expected_version: i64,
    now: Secs,
) -> Result<SaveOutcome, RepoError> {
    let envelope = encode!(policy);
    conn.transaction::<SaveOutcome, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        ensure_cluster(tx, cluster, now).await?;
        let saved = bump_policy(tx, cluster, envelope, expected_version, now).await?;
        if let Some(version) = saved {
            return Ok(SaveOutcome::Saved { version });
        }
        let current = clusters::table
            .find(cluster)
            .select(clusters::policy_version)
            .first::<i64>(tx)
            .await?;
        Ok(SaveOutcome::Stale { current })
    })
    .await
}

/// Stores the policy if its version is `expected`: the new policy version, or `None` for a stale one.
async fn bump_policy(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    envelope: Value,
    expected: i64,
    now: Secs,
) -> Result<Option<i64>, RepoError> {
    let target = clusters::table
        .filter(clusters::cluster_id.eq(cluster))
        .filter(clusters::policy_version.eq(expected));
    let saved = diesel::update(target)
        .set((
            clusters::policy_json.eq(Some(envelope)),
            clusters::policy_version.eq(clusters::policy_version + 1),
            clusters::state_version.eq(clusters::state_version + 1),
            clusters::full_tick_at.eq(now),
        ))
        .returning(clusters::policy_version)
        .first_row::<i64>(tx)
        .await;
    Ok(saved.optional()?)
}

/// Makes sure the cluster has its bookkeeping row (a cluster that does not exist is the foreign key's refusal).
async fn ensure_cluster(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    at: Secs,
) -> Result<(), RepoError> {
    diesel::insert_into(clusters::table)
        .values((
            clusters::cluster_id.eq(cluster),
            clusters::full_tick_at.eq(at),
        ))
        .on_conflict_do_nothing()
        .execute(tx)
        .await?;
    Ok(())
}

async fn read_slice(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    request: &SliceRequest,
) -> Result<StateSlice, RepoError> {
    let Some(head) = read_head(tx, cluster, request.policy).await? else {
        return Ok(StateSlice::default());
    };
    let full = request.allow_full && head.full_tick_at <= request.now;
    let mut slice = StateSlice {
        version: head.version,
        policy: head.policy,
        retention_failures: head.retention_failures,
        wakeup: head.wakeup,
        full,
        ..StateSlice::default()
    };
    if full {
        load_into(tx, &mut slice, select_rows(cluster)).await?;
    } else {
        load_targeted(tx, cluster, request, &mut slice).await?;
    }
    Ok(slice)
}

/// What the cluster's own row says: the state version, the earliest wake-up, the next full tick, the retention failure
/// streak and, when asked for, the policy and its version (the SAME row as the state version: one statement, one
/// snapshot).
struct Head {
    version: i64,
    wakeup: Option<i64>,
    full_tick_at: i64,
    retention_failures: u32,
    policy: StoredPolicy,
}

/// The streak as the port counts it: the column holds a non-negative `INTEGER` (a `CHECK`).
fn streak_of(column: i32) -> u32 {
    u32::try_from(column).unwrap_or(0)
}

/// The streak as the column stores it, saturating at the largest `INTEGER`.
fn streak_column(streak: u32) -> i32 {
    i32::try_from(streak).unwrap_or(i32::MAX)
}

/// The cluster's row; `None` for a cluster with no state. The policy is read only when `with_policy`.
async fn read_head(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    with_policy: bool,
) -> Result<Option<Head>, RepoError> {
    if with_policy {
        read_head_with_policy(tx, cluster).await
    } else {
        read_head_alone(tx, cluster).await
    }
}

/// The cluster's row without its policy (a legacy evaluation has no use for it).
async fn read_head_alone(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
) -> Result<Option<Head>, RepoError> {
    let found = clusters::table
        .find(cluster)
        .select((
            clusters::state_version,
            clusters::next_wakeup,
            clusters::full_tick_at,
            clusters::retention_failures,
        ))
        .first::<(i64, Option<i64>, i64, i32)>(tx)
        .await
        .optional()?;
    Ok(found.map(|(version, wakeup, full_tick_at, failures)| Head {
        version,
        wakeup,
        full_tick_at,
        retention_failures: streak_of(failures),
        policy: StoredPolicy::default(),
    }))
}

/// The cluster's row with its policy: ONE statement, so the policy is the one of the state version.
async fn read_head_with_policy(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
) -> Result<Option<Head>, RepoError> {
    let found = clusters::table
        .find(cluster)
        .select((
            clusters::state_version,
            clusters::next_wakeup,
            clusters::full_tick_at,
            clusters::retention_failures,
            clusters::policy_json,
            clusters::policy_version,
        ))
        .first::<HeadWithPolicy>(tx)
        .await
        .optional()?;
    found.map(head_with_policy).transpose()
}

/// (state version, wake-up, next full tick, retention failures, policy envelope, policy version).
type HeadWithPolicy = (i64, Option<i64>, i64, i32, Option<Value>, i64);

fn head_with_policy(row: HeadWithPolicy) -> Result<Head, RepoError> {
    let (version, wakeup, full_tick_at, failures, json, policy_version) = row;
    Ok(Head {
        version,
        wakeup,
        full_tick_at,
        retention_failures: streak_of(failures),
        policy: stored_policy(json, policy_version)?,
    })
}

/// Runs `query` and puts the rows it finds in `slice`.
async fn load_into(
    tx: &mut AsyncPgConnection,
    slice: &mut StateSlice,
    query: RowsQuery<'_>,
) -> Result<(), RepoError> {
    let found: Vec<RawRow> = query.load(tx).await?;
    place_all(slice, found)
}

type RowsQuery<'a> = rows::BoxedQuery<'a, diesel::pg::Pg, (Text, Text, Jsonb, Nullable<BigInt>)>;

/// The rows of a cluster, as (family, key, body, wake-up), ready to be filtered.
fn select_rows<'a>(cluster: Uuid) -> RowsQuery<'a> {
    rows::table
        .filter(rows::cluster_id.eq(cluster))
        .select((rows::family, rows::row_key, rows::body, rows::wake_at))
        .into_boxed()
}

fn place_all(slice: &mut StateSlice, raw: Vec<RawRow>) -> Result<(), RepoError> {
    for row in raw {
        place(slice, row)?;
    }
    Ok(())
}

/// Decodes the body of a stored row and puts it, with its wake-up, in the map of its family.
macro_rules! put {
    ($map:expr, $key:expr, $ty:ty, $body:expr, $wake_at:expr) => {{
        let value = decode!($ty, $body);
        $map.insert(
            $key,
            Row {
                value,
                wake_at: $wake_at,
            },
        );
    }};
}

fn place(slice: &mut StateSlice, raw: RawRow) -> Result<(), RepoError> {
    let (family, key, body, wake_at) = raw;
    match family.as_str() {
        ALERT => put!(slice.alerts, key, AlertState, body, wake_at),
        GROUP => put!(slice.groups, key, GroupState, body, wake_at),
        FLAP => put!(slice.flaps, key, Vec<Secs>, body, wake_at),
        LEGACY => put!(slice.legacy, key, Vec<LegacyIncident>, body, wake_at),
        HELD_CLEAR => put!(slice.held_clears, key, HeldClear, body, wake_at),
        _ => {
            return Err(RepoError::Internal(
                "a stored policy row of an unknown family".into(),
            ));
        }
    }
    Ok(())
}

async fn load_targeted(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    request: &SliceRequest,
    slice: &mut StateSlice,
) -> Result<(), RepoError> {
    let names: Vec<String> = request.keys.iter().map(|key| key.dedupe_key()).collect();
    if !names.is_empty() {
        let families = [ALERT, LEGACY, HELD_CLEAR];
        let named = select_rows(cluster)
            .filter(rows::family.eq_any(families))
            .filter(rows::row_key.eq_any(&names));
        load_into(tx, slice, named).await?;
    }
    let groups = select_rows(cluster).filter(rows::family.eq(GROUP));
    load_into(tx, slice, groups).await?;
    if request.due {
        load_due(tx, cluster, request, &names, slice).await?;
    }
    load_flaps(tx, cluster, names, slice).await
}

/// The flap histories of the named keys and of the alerts the slice holds.
async fn load_flaps(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    names: Vec<String>,
    slice: &mut StateSlice,
) -> Result<(), RepoError> {
    let mut keys: BTreeSet<String> = names.into_iter().collect();
    keys.extend(slice.alerts.keys().cloned());
    let keys: Vec<String> = keys.into_iter().collect();
    for chunk in keys.chunks(BATCH) {
        let flaps = select_rows(cluster)
            .filter(rows::family.eq(FLAP))
            .filter(rows::row_key.eq_any(chunk));
        load_into(tx, slice, flaps).await?;
    }
    Ok(())
}

/// The rows that are due at `request.now`: alerts (at most `due_limit`, earliest first), held clears, and the members
/// of the groups that are due, whatever the limit.
async fn load_due(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    request: &SliceRequest,
    names: &[String],
    slice: &mut StateSlice,
) -> Result<(), RepoError> {
    let due = select_rows(cluster)
        .filter(rows::family.eq(ALERT))
        .filter(rows::wake_at.le(request.now))
        .filter(rows::row_key.ne_all(names))
        .order((rows::wake_at.asc(), rows::row_key.asc()))
        .limit(limit_of(request.due_limit).saturating_add(1));
    let mut found: Vec<RawRow> = due.load(tx).await?;
    if found.len() > request.due_limit {
        slice.more_due = true;
        found.truncate(request.due_limit);
    }
    place_all(slice, found)?;
    let clears = select_rows(cluster)
        .filter(rows::family.eq(HELD_CLEAR))
        .filter(rows::wake_at.le(request.now))
        .filter(rows::row_key.ne_all(names));
    load_into(tx, slice, clears).await?;
    load_group_members(tx, cluster, request.now, slice).await
}

/// The alerts that wait in a group that is due: the flush needs all of them.
async fn load_group_members(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    now: Secs,
    slice: &mut StateSlice,
) -> Result<(), RepoError> {
    let members: Vec<String> = slice
        .groups
        .values()
        .filter(|group| group.wake_at.is_some_and(|wake| wake <= now))
        .flat_map(|group| group.value.members.iter().cloned())
        .filter(|member| !slice.alerts.contains_key(member))
        .collect();
    for chunk in members.chunks(BATCH) {
        let found = select_rows(cluster)
            .filter(rows::family.eq(ALERT))
            .filter(rows::row_key.eq_any(chunk));
        load_into(tx, slice, found).await?;
    }
    Ok(())
}

async fn apply_change(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    change: &StateChange,
) -> Result<CommitOutcome, RepoError> {
    let next_tick = next_full_tick(change);
    ensure_cluster(tx, cluster, next_tick).await?;
    let Some(version) = bump_version(tx, cluster, change, next_tick).await? else {
        return Ok(CommitOutcome::Conflict);
    };
    write_rows(tx, cluster, change).await?;
    if !(change.alerts.is_empty() && change.groups.is_empty() && change.held_clears.is_empty()) {
        refresh_wakeup(tx, cluster).await?;
    }
    write_outbox(tx, cluster, version, change).await?;
    write_log(tx, cluster, change).await?;
    Ok(CommitOutcome::Committed { version })
}

/// When the next full tick is after a commit that says it ran one: a day away, or sooner
/// ([`retention_retry_secs`] of the failure streak) when its retention pass left rows behind.
fn next_full_tick(change: &StateChange) -> Secs {
    let after = if change.retention_unfinished {
        retention_retry_secs(change.retention_failures)
    } else {
        FULL_TICK_PERIOD_SECS
    };
    change.now.saturating_add(after)
}

/// The deletes and the upserts of every family of rows.
async fn write_rows(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    change: &StateChange,
) -> Result<(), RepoError> {
    write_family(tx, cluster, ALERT, &change.alerts, |v| Ok(encode!(v))).await?;
    write_family(tx, cluster, GROUP, &change.groups, |v| Ok(encode!(v))).await?;
    write_family(tx, cluster, FLAP, &change.flaps, |v| Ok(encode!(v))).await?;
    write_family(tx, cluster, LEGACY, &change.legacy, |v| Ok(encode!(v))).await?;
    write_family(tx, cluster, HELD_CLEAR, &change.held_clears, |v| {
        Ok(encode!(v))
    })
    .await
}

/// The compare-and-set: the new version, or `None` when the cluster is not at the expected one.
async fn bump_version(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    change: &StateChange,
    next_tick: i64,
) -> Result<Option<i64>, RepoError> {
    let target = clusters::table
        .filter(clusters::cluster_id.eq(cluster))
        .filter(clusters::state_version.eq(change.expected_version));
    let bumped = if change.full_tick_done {
        diesel::update(target)
            .set((
                clusters::state_version.eq(clusters::state_version + 1),
                clusters::full_tick_at.eq(next_tick),
                clusters::retention_failures.eq(streak_column(change.retention_failures)),
            ))
            .returning(clusters::state_version)
            .first_row::<i64>(tx)
            .await
    } else {
        diesel::update(target)
            .set(clusters::state_version.eq(clusters::state_version + 1))
            .returning(clusters::state_version)
            .first_row::<i64>(tx)
            .await
    };
    Ok(bumped.optional()?)
}

async fn write_family<T>(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    family: &str,
    writes: &Writes<T>,
    body: impl Fn(&T) -> Result<Value, RepoError>,
) -> Result<(), RepoError> {
    for chunk in writes.delete.chunks(BATCH) {
        diesel::delete(
            rows::table
                .filter(rows::cluster_id.eq(cluster))
                .filter(rows::family.eq(family))
                .filter(rows::row_key.eq_any(chunk)),
        )
        .execute(tx)
        .await?;
    }
    let mut new_rows = Vec::with_capacity(writes.upsert.len());
    for write in &writes.upsert {
        new_rows.push(NewRow {
            cluster_id: cluster,
            family,
            row_key: &write.key,
            body: body(&write.value)?,
            wake_at: write.wake_at,
        });
    }
    upsert_rows(tx, &new_rows).await
}

/// Inserts the rows, replacing the body and the wake-up of the ones that exist.
async fn upsert_rows(tx: &mut AsyncPgConnection, new_rows: &[NewRow<'_>]) -> Result<(), RepoError> {
    for chunk in new_rows.chunks(BATCH) {
        diesel::insert_into(rows::table)
            .values(chunk)
            .on_conflict((rows::cluster_id, rows::family, rows::row_key))
            .do_update()
            .set((
                rows::body.eq(excluded(rows::body)),
                rows::wake_at.eq(excluded(rows::wake_at)),
            ))
            .execute(tx)
            .await?;
    }
    Ok(())
}

/// The cluster's `next_wakeup`: the earliest `wake_at` of its rows.
async fn refresh_wakeup(tx: &mut AsyncPgConnection, cluster: Uuid) -> Result<(), RepoError> {
    let earliest = rows::table
        .filter(rows::cluster_id.eq(cluster))
        .select(min(rows::wake_at))
        .first::<Option<i64>>(tx)
        .await?;
    diesel::update(clusters::table.filter(clusters::cluster_id.eq(cluster)))
        .set(clusters::next_wakeup.eq(earliest))
        .execute(tx)
        .await?;
    Ok(())
}

async fn write_outbox(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    version: i64,
    change: &StateChange,
) -> Result<(), RepoError> {
    let mut new_rows = Vec::with_capacity(change.outbox.len());
    for (ordinal, new) in change.outbox.iter().enumerate() {
        new_rows.push(NewOutboxRow {
            cluster_id: cluster,
            state_version: version,
            ordinal: i32::try_from(ordinal).unwrap_or(i32::MAX),
            identity: &new.identity,
            notice: encode!(&new.notice),
            created_at: change.now,
        });
    }
    for chunk in new_rows.chunks(BATCH) {
        diesel::insert_into(outbox::table)
            .values(chunk)
            .execute(tx)
            .await?;
    }
    Ok(())
}

async fn write_log(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    change: &StateChange,
) -> Result<(), RepoError> {
    let mut new_rows = Vec::with_capacity(change.log.len());
    for entry in &change.log {
        new_rows.push(NewLogRow {
            cluster_id: cluster,
            logged_at: entry.at,
            word: &entry.word,
            alert: &entry.alert,
            decision: encode!(&entry.decision),
        });
    }
    for chunk in new_rows.chunks(BATCH) {
        diesel::insert_into(log::table)
            .values(chunk)
            .execute(tx)
            .await?;
    }
    Ok(())
}

async fn clusters_due(conn: &mut Conn, now: Secs, limit: usize) -> Result<Vec<Uuid>, RepoError> {
    let by_wakeup: Vec<(Uuid, Option<i64>)> = clusters::table
        .filter(clusters::next_wakeup.le(now))
        .order((clusters::next_wakeup.asc(), clusters::cluster_id.asc()))
        .limit(limit_of(limit))
        .select((clusters::cluster_id, clusters::next_wakeup))
        .load(conn)
        .await?;
    let by_tick: Vec<(Uuid, i64)> = clusters::table
        .filter(clusters::full_tick_at.le(now))
        .order((clusters::full_tick_at.asc(), clusters::cluster_id.asc()))
        .limit(limit_of(limit))
        .select((clusters::cluster_id, clusters::full_tick_at))
        .load(conn)
        .await?;
    let wakes = by_wakeup
        .into_iter()
        .filter_map(|(cluster, wake)| Some((cluster, wake?)));
    Ok(earliest_first(wakes.chain(by_tick), limit))
}

/// The clusters of `wakes` (a cluster may be named twice: its earliest time counts), earliest first, at most `limit`.
fn earliest_first(wakes: impl Iterator<Item = (Uuid, i64)>, limit: usize) -> Vec<Uuid> {
    let mut earliest: BTreeMap<Uuid, i64> = BTreeMap::new();
    for (cluster, wake) in wakes {
        let held = earliest.entry(cluster).or_insert(wake);
        *held = (*held).min(wake);
    }
    let mut due: Vec<(i64, Uuid)> = earliest
        .into_iter()
        .map(|(cluster, wake)| (wake, cluster))
        .collect();
    due.sort_unstable();
    let due = due.into_iter().take(limit);
    due.map(|(_, cluster)| cluster).collect()
}

async fn outbox_pending(
    conn: &mut Conn,
    cluster: Uuid,
    limit: usize,
) -> Result<Vec<OutboxEntry>, RepoError> {
    let found: Vec<OutboxRow> = outbox::table
        .filter(outbox::cluster_id.eq(cluster))
        .filter(outbox::sent_at.is_null())
        .order((outbox::state_version.asc(), outbox::ordinal.asc()))
        .limit(limit_of(limit))
        .select(OutboxRow::as_select())
        .load(conn)
        .await?;
    found
        .into_iter()
        .map(|row| {
            Ok(OutboxEntry {
                id: row.id,
                cluster: row.cluster_id,
                identity: row.identity,
                notice: decode!(Notice, row.notice),
                created_at: row.created_at,
                sent_at: row.sent_at,
            })
        })
        .collect()
}

async fn outbox_mark_sent(
    conn: &mut Conn,
    cluster: Uuid,
    ids: &[i64],
    now: Secs,
) -> Result<u64, RepoError> {
    let mut marked = 0u64;
    for chunk in ids.chunks(BATCH) {
        let changed = diesel::update(
            outbox::table
                .filter(outbox::cluster_id.eq(cluster))
                .filter(outbox::id.eq_any(chunk))
                .filter(outbox::sent_at.is_null()),
        )
        .set(outbox::sent_at.eq(Some(now)))
        .execute(conn)
        .await?;
        marked = marked.saturating_add(changed as u64);
    }
    Ok(marked)
}

async fn log_newest(
    conn: &mut Conn,
    cluster: Uuid,
    limit: usize,
) -> Result<Vec<LoggedDecision>, RepoError> {
    let found: Vec<LogRow> = log::table
        .filter(log::cluster_id.eq(cluster))
        .order(log::id.desc())
        .limit(limit_of(limit))
        .select(LogRow::as_select())
        .load(conn)
        .await?;
    found
        .into_iter()
        .map(|row| {
            Ok(LoggedDecision {
                id: row.id,
                at: row.logged_at,
                word: row.word,
                alert: row.alert,
                decision: decode!(Decision, row.decision),
            })
        })
        .collect()
}

/// One prune call: the rows of each kind are TAKEN (selected `FOR UPDATE SKIP LOCKED`) and then deleted by id, inside
/// the one transaction. A row a concurrent call has taken is skipped, so two evaluators that prune one cluster at once
/// take different rows and neither deletes nothing for having been second (S9b-2 QA F-12); `more` is whether either
/// selection was a full batch, whatever was deleted.
async fn prune_rows(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    before: (Secs, Secs),
    limit: usize,
) -> Result<PruneBatch, RepoError> {
    let (taken_log, decisions) = prune_log(tx, cluster, before.0, limit).await?;
    let (taken_sent, sent) = prune_sent(tx, cluster, before.1, limit).await?;
    let full = |taken: usize| limit > 0 && taken >= limit;
    Ok(PruneBatch {
        removed: Pruned {
            decisions: decisions as u64,
            outbox: sent as u64,
        },
        more: full(taken_log) || full(taken_sent),
    })
}

/// Takes and deletes the oldest `limit` log rows of the cluster logged before `before` that no other call holds;
/// (how many were taken, how many were deleted).
async fn prune_log(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    before: Secs,
    limit: usize,
) -> Result<(usize, usize), RepoError> {
    let old: Vec<i64> = log::table
        .filter(log::cluster_id.eq(cluster))
        .filter(log::logged_at.lt(before))
        .order((log::logged_at.asc(), log::id.asc()))
        .limit(limit_of(limit))
        .for_update()
        .skip_locked()
        .select(log::id)
        .load(tx)
        .await?;
    let gone = diesel::delete(log::table.filter(log::id.eq_any(&old)));
    Ok((old.len(), gone.execute(tx).await?))
}

/// Takes and deletes the oldest `limit` SENT notices of the cluster marked sent before `before` that no other call
/// holds; (how many were taken, how many were deleted).
async fn prune_sent(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    before: Secs,
    limit: usize,
) -> Result<(usize, usize), RepoError> {
    let old: Vec<i64> = outbox::table
        .filter(outbox::cluster_id.eq(cluster))
        .filter(outbox::sent_at.lt(before))
        .order((outbox::sent_at.asc(), outbox::id.asc()))
        .limit(limit_of(limit))
        .for_update()
        .skip_locked()
        .select(outbox::id)
        .load(tx)
        .await?;
    let gone = diesel::delete(outbox::table.filter(outbox::id.eq_any(&old)));
    Ok((old.len(), gone.execute(tx).await?))
}
