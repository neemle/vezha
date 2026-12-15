//! The Postgres implementation of the mail-guard port (VEZHA-29 S-RAW-12): the six statements of the verification-mail limiters
//! (`verification_mail_guard.rs` the global day ceiling, `http/notifications.rs` the per-address and per-user send logs), moved here in the
//! typed diesel DSL: no SQL string, no `sql_query`, no `diesel::dsl::sql`, no `format!`-built table name, and **no migration-defined
//! function**: the plan (section 3) expected `vezha_mail_send_attempt(..)` and `vezha_mail_send_prune(..)` for the two send-log
//! statements (an `unnest .. WITH ORDINALITY` pipeline and an `ARRAY(subquery)` upsert). Both are expressible without one, and the
//! guarantee that made them single statements is kept by a ROW LOCK instead.
//!
//! | method | before | here |
//! |---|---|---|
//! | `take_day_slot` | `INSERT INTO email_verification_daily_total AS d (day_start, sent) VALUES ($1, 1) ON CONFLICT (day_start) DO UPDATE SET sent = d.sent + 1 WHERE d.sent < $2::bigint RETURNING 1` | the same statement: `on_conflict(day_start).do_update().set(sent + 1).filter(sent < ceiling)`; a row came back = taken |
//! | `purge_day_slots` | `DELETE FROM email_verification_daily_total WHERE day_start < $1` | the same |
//! | `release_day_slot` | `UPDATE email_verification_daily_total SET sent = GREATEST(sent - 1, 0) WHERE day_start = $1` | the same, `greatest` of the library |
//! | `reserve_send` | `WITH prior AS (SELECT count(*) FILTER (..), min(t) FILTER (..) FROM <table> CROSS JOIN LATERAL unnest(sent_at) ..), attempt AS (INSERT INTO <table> .. ON CONFLICT (<key>) DO UPDATE SET sent_at = array_append(ARRAY(SELECT t FROM unnest(s.sent_at) AS t WHERE t > $4), $2), last_sent_at = GREATEST(s.last_sent_at, $2) WHERE (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > $3) < $5 AND (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > $4) < $6 RETURNING 1) SELECT EXISTS (SELECT 1 FROM attempt), prior.*` with the table and the key column spliced by `format!` | ONE transaction: `INSERT .. ON CONFLICT DO NOTHING` (a key with no row is admitted, as before); on a conflict the row is read `FOR UPDATE` (the lock is what serialises concurrent senders of one key, and under READ COMMITTED the read after the wait is the latest committed row: the `WHERE` of the old `DO UPDATE` was evaluated on that same version), the two counts are taken in Rust over the array, and the row is written back (`sent_at` slid, `last_sent_at` the greater) or left alone (refused; the counts and the oldest sends are what the same locked read saw). The two tables are two typed functions over one generic body |
//! | `purge_sends` | `DELETE FROM <table> WHERE last_sent_at < $1` | the same, per table |
//! | `refund_user_send` | `UPDATE email_verification_user_sends SET sent_at = ARRAY(SELECT t FROM unnest(sent_at) WITH ORDINALITY AS u(t, n) WHERE n IS DISTINCT FROM (SELECT min(v.n) .. WHERE v.t = $2) ORDER BY n) WHERE user_id = $1` | ONE transaction: the row `FOR UPDATE`, the FIRST entry equal to the instant taken out in Rust, written back; no row, or no equal entry, is a no-op |
//!
//! **Limits**: `reserve_send` makes up to five round trips where the old statement made one (the verification mail is a human action that
//! costs an SMTP delivery: the difference is not measurable beside it, and the hot path of the process is untouched). A row deleted by the
//! housekeeping between the `ON CONFLICT DO NOTHING` and the locked read starts again at the insert (at most three times, then the call
//! fails): the old upsert did the same inside the server.
//!
//! Instants are compared in Rust at the MICROSECOND (what the server stores and compares): `now` and the two cut-offs are truncated first.

use async_trait::async_trait;
use diesel::prelude::*;
use diesel::sql_types::Timestamptz;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::mail_guard::{MailGuard, SendDecision, SendKey};
use vezha_domain::datetime::Timestamp;

use crate::call::{checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::greatest;
use crate::personal_channels::instant;
use crate::pool::{Conn, PgPool};
use crate::schema::{
    email_verification_daily_total as daily, email_verification_sends as address_log,
    email_verification_user_sends as user_log,
};
use crate::tx::{TxOptions, set_local_timeouts};

/// The windows of the two caps.
const HOUR: Duration = Duration::hours(1);
const DAY: Duration = Duration::days(1);
/// How often a vanished row is tried again before the call fails.
const ATTEMPTS: usize = 3;

/// The mail guard's store on Postgres.
#[derive(Clone)]
pub struct PgMailGuard {
    pool: PgPool,
}

impl PgMailGuard {
    /// The repository over `pool` (see [`crate::PgRepositories`]; there is no constructor that builds a pool of its own).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

macro_rules! send_log_unit {
    ($name:ident, $table:ident, $key_column:ident, $key_type:ty) => {
        /// The reserve unit of one send log (the same body for both tables).
        async fn $name(
            conn: &mut Conn,
            key: &$key_type,
            now: OffsetDateTime,
            per_hour: i64,
            per_day: i64,
        ) -> Result<SendDecision, RepoError> {
            let hour_ago = now - HOUR;
            let day_ago = now - DAY;
            conn.transaction::<SendDecision, RepoError, _>(async |tx: &mut AsyncPgConnection| {
                set_local_timeouts(tx, TxOptions::default()).await?;
                for _ in 0..ATTEMPTS {
                    // a key with no row is admitted without a check, as the old upsert's insert branch was
                    let inserted = diesel::insert_into($table::table)
                        .values((
                            $table::$key_column.eq(key),
                            $table::sent_at.eq(vec![now]),
                            $table::last_sent_at.eq(now),
                        ))
                        .on_conflict_do_nothing()
                        .execute(tx)
                        .await?;
                    if inserted == 1 {
                        return Ok(SendDecision::Reserved);
                    }
                    let row = $table::table
                        .filter($table::$key_column.eq(key))
                        .select(($table::sent_at, $table::last_sent_at))
                        .for_update()
                        .first::<(Vec<OffsetDateTime>, OffsetDateTime)>(tx)
                        .await
                        .optional()?;
                    let Some((sent_at, last_sent_at)) = row else {
                        continue;
                    };
                    let in_hour: Vec<OffsetDateTime> =
                        sent_at.iter().copied().filter(|t| *t > hour_ago).collect();
                    let in_day: Vec<OffsetDateTime> =
                        sent_at.iter().copied().filter(|t| *t > day_ago).collect();
                    if (in_hour.len() as i64) < per_hour && (in_day.len() as i64) < per_day {
                        let mut slid = in_day;
                        slid.push(now);
                        diesel::update($table::table.filter($table::$key_column.eq(key)))
                            .set((
                                $table::sent_at.eq(slid),
                                $table::last_sent_at.eq(greatest(
                                    last_sent_at.into_sql::<Timestamptz>(),
                                    now.into_sql::<Timestamptz>(),
                                )),
                            ))
                            .execute(tx)
                            .await?;
                        return Ok(SendDecision::Reserved);
                    }
                    let oldest = |sends: &[OffsetDateTime]| {
                        sends.iter().copied().min().map(to_timestamp).transpose()
                    };
                    return Ok(SendDecision::Refused {
                        hour_count: in_hour.len() as i64,
                        hour_oldest: oldest(&in_hour)?,
                        day_count: in_day.len() as i64,
                        day_oldest: oldest(&in_day)?,
                    });
                }
                Err(RepoError::Internal(
                    "the send log row of the key kept vanishing under the reservation".into(),
                ))
            })
            .await
        }
    };
}

send_log_unit!(reserve_in_address_log, address_log, address_hash, String);
send_log_unit!(reserve_in_user_log, user_log, user_id, Uuid);

/// Takes exactly one entry equal to `at` out of the user's log (the first one), under the row's lock.
async fn refund(conn: &mut Conn, user: Uuid, at: OffsetDateTime) -> Result<(), RepoError> {
    conn.transaction::<(), RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        let sent_at = user_log::table
            .filter(user_log::user_id.eq(user))
            .select(user_log::sent_at)
            .for_update()
            .first::<Vec<OffsetDateTime>>(tx)
            .await
            .optional()?;
        let Some(mut sent_at) = sent_at else {
            return Ok(());
        };
        let Some(first) = sent_at.iter().position(|t| *t == at) else {
            return Ok(());
        };
        sent_at.remove(first);
        diesel::update(user_log::table.filter(user_log::user_id.eq(user)))
            .set(user_log::sent_at.eq(sent_at))
            .execute(tx)
            .await?;
        Ok(())
    })
    .await
}

#[async_trait]
impl MailGuard for PgMailGuard {
    async fn take_day_slot(&self, day_start: Timestamp, ceiling: i64) -> Result<bool, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let day_start = instant(day_start)?;
            // (the WHERE of the DO UPDATE is `FilterDsl::filter` of the insert statement: the trait is imported here alone, because next to the
            // prelude's `QueryDsl::filter` it would make every `.filter` of the file ambiguous)
            use diesel::query_dsl::methods::FilterDsl;
            let upsert = diesel::insert_into(daily::table)
                .values((daily::day_start.eq(day_start), daily::sent.eq(1_i64)))
                .on_conflict(daily::day_start)
                .do_update()
                .set(daily::sent.eq(daily::sent + 1_i64));
            // `execute`, not `get_result` of a RETURNING: `get_result` takes the first row and drops the stream, so a connection killed after
            // that row and before the COMMIT would answer "taken" for a slot that was never stored (the killer test found it: 11 answered,
            // 10 stored). `execute` reads the statement to its end; the row count is the answer, and an error is an error.
            let taken = FilterDsl::filter(upsert, daily::sent.lt(ceiling))
                .execute(&mut conn)
                .await?;
            Ok::<_, RepoError>(taken == 1)
        }
        .await;
        finish(conn, result)
    }

    async fn purge_day_slots(&self, before: Timestamp) -> Result<u64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let before = instant(before)?;
            let gone = diesel::delete(daily::table.filter(daily::day_start.lt(before)))
                .execute(&mut conn)
                .await?;
            Ok::<_, RepoError>(gone as u64)
        }
        .await;
        finish(conn, result)
    }

    async fn release_day_slot(&self, day_start: Timestamp) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let day_start = instant(day_start)?;
            diesel::update(daily::table.filter(daily::day_start.eq(day_start)))
                .set(daily::sent.eq(greatest(daily::sent - 1_i64, 0_i64)))
                .execute(&mut conn)
                .await?;
            Ok::<_, RepoError>(())
        }
        .await;
        finish(conn, result)
    }

    async fn reserve_send(
        &self,
        key: &SendKey,
        now: Timestamp,
        per_hour: i64,
        per_day: i64,
    ) -> Result<SendDecision, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let now = instant(now)?;
            match key {
                SendKey::Address(hash) => {
                    reserve_in_address_log(&mut conn, hash, now, per_hour, per_day).await
                }
                SendKey::User(user) => {
                    reserve_in_user_log(&mut conn, user, now, per_hour, per_day).await
                }
            }
        }
        .await;
        finish(conn, result)
    }

    async fn purge_sends(&self, key: &SendKey, before: Timestamp) -> Result<u64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let before = instant(before)?;
            let gone = match key {
                SendKey::Address(_) => {
                    diesel::delete(address_log::table.filter(address_log::last_sent_at.lt(before)))
                        .execute(&mut conn)
                        .await?
                }
                SendKey::User(_) => {
                    diesel::delete(user_log::table.filter(user_log::last_sent_at.lt(before)))
                        .execute(&mut conn)
                        .await?
                }
            };
            Ok::<_, RepoError>(gone as u64)
        }
        .await;
        finish(conn, result)
    }

    async fn refund_user_send(&self, user: Uuid, at: Timestamp) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let at = instant(at)?;
            refund(&mut conn, user, at).await
        }
        .await;
        finish(conn, result)
    }
}
