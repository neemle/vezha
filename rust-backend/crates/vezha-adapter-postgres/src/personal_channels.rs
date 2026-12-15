//! The Postgres implementation of the personal-channel port (VEZHA-29 S-RAW-12): the 20 statements of the legacy per-user Email / Telegram
//! path (`http/notifications.rs`, `notify.rs`, `notify/retry.rs`) moved here with the same semantics and written in the typed diesel DSL: no
//! SQL string, no `sql_query`, no `diesel::dsl::sql`, no `format!`-built statement, no migration-defined function.
//!
//! | method | before (one literal each unless noted) | here |
//! |---|---|---|
//! | `create_channel` | `SELECT pg_advisory_xact_lock(hashtextextended('vezha:notification-channels:' \|\| $1::uuid::text, 0))` and a `format!`-built `INSERT INTO notification_channels (<columns the table really has>) SELECT <values> WHERE $3 <> 'Email' OR (SELECT count(*) .. WHERE user_id = $2 AND type = 'Email' AND verified = false) < $n`, in one transaction (`begin`, lock, insert, `commit`) | ONE transaction of this method: the lock (the SAME key text), the count, the insert. The two statements run under the lock a second creator of the same user waits for, so the count a creator reads is the count after every creator before it committed: exactly the old guarantee (the old statement took its snapshot after the lock too). The column set: the old code asked `information_schema` which of `created_at`, `verified`, `display_name`, `config_json` / `config` the table has and built the `INSERT` from that (sixteen table shapes); S-RAW-12b removed the fifteen shapes no start can reach (the migrator adds `verified`, `display_name` and `kind` before any route runs), so the insert is the typed `notification_channels` declaration only and the one question left is whether the table has `config_json` at all (a table without it answers the old 500, `0x00060004`) |
//! | `list_channels` | `SELECT * FROM notification_channels WHERE user_id = $1 AND kind IS NULL ORDER BY created_at ASC` | the same, the id a second sort key (ties had no order) |
//! | `find_channel`, `channel_owner` | `SELECT id, user_id, type, config_json, verified, verify_locked_until [, display_name, created_at] FROM notification_channels WHERE id = $1 AND kind IS NULL` (two texts), `SELECT user_id .. WHERE id = $1 AND kind IS NULL` | one typed read and one typed owner read |
//! | `rename_channel` | `UPDATE notification_channels SET display_name = $3 WHERE id = $1 AND user_id = $2 AND kind IS NULL RETURNING ..` | the same |
//! | `delete_channel` | `DELETE FROM notification_channels WHERE id = $1 AND kind IS NULL` and `DELETE FROM otps WHERE otp_type = 'email_verify' AND subject_id = $1` in a transaction | the same two, one transaction |
//! | `resend_guard_expiry`, `store_verification_code` | `SELECT expires_at FROM otps WHERE otp_type = 'email_verify' AND subject_id = $1`; `INSERT INTO otps .. ON CONFLICT (otp_type, subject_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0` | the same, `excluded(..)` |
//! | `take_verify_attempt` | `UPDATE otps SET attempts = attempts + 1 WHERE otp_type = 'email_verify' AND subject_id = $1 AND expires_at > $2 AND attempts < $3 RETURNING otp, attempts`, then (no row) `SELECT 1 FROM otps WHERE .. AND expires_at > $2 AND attempts >= $3` | the same two statements |
//! | `take_lifetime_attempt` | `UPDATE notification_channels SET verify_failures = CASE WHEN verify_locked_until IS NULL THEN verify_failures + 1 ELSE 1 END, verify_locked_until = CASE WHEN (<that CASE>) >= $3::int4 THEN $2::timestamptz ELSE NULL END WHERE id = $1 AND (verify_locked_until IS NULL OR verify_locked_until <= $4::timestamptz) RETURNING verify_failures` | the same, `case_when(..).otherwise(..)` (the nested CASE is one macro used twice); the row must be a personal channel (the old text had no `kind` filter: the route had loaded a personal row first) |
//! | `verify_channel` | `UPDATE notification_channels SET verified = true, verify_failures = 0, verify_locked_until = NULL WHERE id = $1` and `DELETE FROM otps WHERE otp_type = 'email_verify' AND subject_id = $1` in a transaction | the same, one transaction (personal channels only, as above) |
//! | `sweep_expired_telegram_links` | `DELETE FROM telegram_link_tokens WHERE id IN (SELECT id FROM telegram_link_tokens WHERE expires_at < NOW() - interval '1 day' LIMIT 100 FOR UPDATE SKIP LOCKED)` | the same statement: `delete(.. eq_any(select .. limit(..).for_update().skip_locked()))`, the interval a bound `PgInterval` |
//! | `store_telegram_link` | `INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) VALUES ($1, $2, $3, $4)` | the same |
//! | `redeem_telegram_link` | `WITH used AS (UPDATE telegram_link_tokens SET used_at = NOW() WHERE token = ANY($1::text[]) AND used_at IS NULL AND expires_at > NOW() RETURNING user_id) INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) SELECT $2::uuid, user_id, 'Telegram', $3::text, true, NOW() FROM used RETURNING user_id` | ONE transaction: the `UPDATE .. RETURNING user_id` (the row lock is what serialises two redemptions of one token: the second re-checks `used_at IS NULL` and finds nothing), then the insert per returned token; a failed insert rolls the update back (a consumed token always has its channel). `NOW()` is the transaction's start in both forms |
//! | `record_dead_letter` | `SELECT id FROM notification_channels WHERE user_id = $1 AND type = $2 AND config_json = $3 ORDER BY created_at, id LIMIT 1`; `INSERT INTO notification_dead_letters (channel_id, incident_id, kind, channel_type, attempts, error_class) VALUES (..)`; `DELETE FROM notification_dead_letters WHERE id <= (SELECT id FROM notification_dead_letters ORDER BY id DESC OFFSET $1 LIMIT 1)` | the same three statements (three autocommits, as before; the prune's subselect is `.single_value()`) |
//!
//! Timestamps: a `Timestamp` of the port is bound as `timestamptz` TRUNCATED to the microsecond (what the old text did: the driver sent the
//! microseconds). One connection per call, taken from the pool this repository is built on (the favourites pool: see `repositories.rs`).

use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::sql_types::{Nullable, Timestamptz};
use diesel::upsert::excluded;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::personal_channels::{
    ChannelInsert, CreateStep, DeadLetterRecord, DeleteStep, LifetimeAttempt, NewPersonalChannel,
    PersonalChannel, PersonalChannels, StepError, VerifyAttempt, VerifyStep,
};
use vezha_domain::datetime::{self, Timestamp};

use crate::call::{FirstRow, checkout, finish};
use crate::catalog::columns;
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::{hashtextextended, pg_advisory_xact_lock};
use crate::pool::{Conn, PgPool, PooledConn};
use crate::schema::{
    notification_channels as nc, notification_dead_letters as dead, otps,
    telegram_link_tokens as links,
};
use crate::tx::{TxOptions, set_local_timeouts};

/// The `otps.otp_type` of the e-mail verification codes.
const EMAIL_VERIFY: &str = "email_verify";

/// The database's clock as a `timestamptz` (see `mcp_store.rs`).
macro_rules! clock {
    () => {
        diesel::dsl::now.into_sql::<Timestamptz>()
    };
}

/// `secs` seconds as an interval, to the microsecond.
fn seconds(secs: i64) -> PgInterval {
    PgInterval::from_microseconds(secs.saturating_mul(1_000_000))
}

/// The database's instant for the port's: the microseconds the server stores (what a bound `timestamptz` carried before this move).
pub(crate) fn instant(at: Timestamp) -> Result<OffsetDateTime, RepoError> {
    OffsetDateTime::from_unix_timestamp(datetime::unix_secs(at))
        .ok()
        .and_then(|t| {
            t.replace_nanosecond(datetime::subsec_nanos(at) / 1_000 * 1_000)
                .ok()
        })
        .ok_or_else(|| RepoError::Internal("a timestamp outside the supported range".into()))
}

/// The personal channels on Postgres.
#[derive(Clone)]
pub struct PgPersonalChannels {
    pool: PgPool,
}

impl PgPersonalChannels {
    /// The repository over `pool` (shared with whatever else uses it: see [`crate::PgRepositories`]; there is no constructor here that
    /// builds a pool of its own).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = nc)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct ChannelRow {
    id: Uuid,
    user_id: Option<Uuid>,
    type_: String,
    config_json: String,
    display_name: Option<String>,
    verified: bool,
    created_at: OffsetDateTime,
    verify_locked_until: Option<OffsetDateTime>,
}

impl ChannelRow {
    /// `None` for a row with no owner (a cluster's: the personal routes never see one; the filters say `kind IS NULL`, and the table's
    /// check says a legacy row has a user).
    fn into_port(self) -> Result<Option<PersonalChannel>, RepoError> {
        let Some(user_id) = self.user_id else {
            return Ok(None);
        };
        Ok(Some(PersonalChannel {
            id: self.id,
            user_id,
            channel_type: self.type_,
            config_json: self.config_json,
            display_name: self.display_name,
            verified: self.verified,
            created_at: to_timestamp(self.created_at)?,
            verify_locked_until: self.verify_locked_until.map(to_timestamp).transpose()?,
        }))
    }
}

diesel::alias!(dead as newest_letter: NewestLetter);
diesel::alias!(links as swept_link: SweptLink);

/// The sweep of the link tokens as ONE statement (a macro: the type of the builder cannot be named, and the plan test renders the text of
/// the very same builder: [`sweep_statement`]).
macro_rules! sweep_query {
    ($older:expr, $limit:expr) => {{
        let old = swept_link
            .select(swept_link.field(links::id))
            .filter(
                swept_link
                    .field(links::expires_at)
                    .lt(clock!() - seconds($older)),
            )
            .limit($limit)
            .for_update()
            .skip_locked();
        diesel::delete(links::table.filter(links::id.eq_any(old)))
    }};
}

/// The text and the binds of the sweep statement, as `debug_query` renders them (the plan tests run `EXPLAIN` on exactly this builder).
#[doc(hidden)]
pub fn sweep_statement(older_than_secs: i64, limit: i64) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&sweep_query!(older_than_secs, limit)).to_string()
}

/// The nested `CASE` of the lifetime failure count (it is used twice in the statement, as in the old text).
macro_rules! next_failures {
    () => {
        diesel::dsl::case_when(
            nc::verify_locked_until.is_null(),
            nc::verify_failures + 1_i32,
        )
        .otherwise(1_i32)
    };
}

#[async_trait]
impl PersonalChannels for PgPersonalChannels {
    async fn create_channel(
        &self,
        channel: &NewPersonalChannel,
        unverified_email_cap: i64,
    ) -> Result<ChannelInsert, StepError<CreateStep>> {
        let mut conn = checkout(&self.pool)
            .await
            .map_err(|error| StepError::new(CreateStep::Probe, error))?;
        let result = create(&mut conn, channel, unverified_email_cap).await;
        finish_step(conn, result)
    }

    async fn list_channels(&self, user: Uuid) -> Result<Vec<PersonalChannel>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let rows = nc::table
                .filter(nc::user_id.eq(user))
                .filter(nc::kind.is_null())
                .order((nc::created_at.asc(), nc::id.asc()))
                .select(ChannelRow::as_select())
                .load(&mut conn)
                .await?;
            rows.into_iter()
                .map(ChannelRow::into_port)
                .filter_map(Result::transpose)
                .collect::<Result<Vec<_>, _>>()
        }
        .await;
        finish(conn, result)
    }

    async fn find_channel(&self, id: Uuid) -> Result<Option<PersonalChannel>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let row = nc::table
                .filter(nc::id.eq(id))
                .filter(nc::kind.is_null())
                .select(ChannelRow::as_select())
                .first(&mut conn)
                .await
                .optional()?;
            Ok(match row {
                Some(row) => row.into_port()?,
                None => None,
            })
        }
        .await;
        finish(conn, result)
    }

    async fn channel_owner(&self, id: Uuid) -> Result<Option<Uuid>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let owner = nc::table
                .filter(nc::id.eq(id))
                .filter(nc::kind.is_null())
                .select(nc::user_id)
                .first::<Option<Uuid>>(&mut conn)
                .await
                .optional()?;
            Ok::<_, RepoError>(owner.flatten())
        }
        .await;
        finish(conn, result)
    }

    async fn rename_channel(
        &self,
        id: Uuid,
        user: Uuid,
        display_name: Option<&str>,
    ) -> Result<Option<PersonalChannel>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let row = diesel::update(
                nc::table
                    .filter(nc::id.eq(id))
                    .filter(nc::user_id.eq(user))
                    .filter(nc::kind.is_null()),
            )
            .set(nc::display_name.eq(display_name))
            .returning(ChannelRow::as_returning())
            // (`get_results`, not `get_result`: see `take_verify_attempt`)
            .get_results(&mut conn)
            .await?
            .into_iter()
            .next();
            Ok(match row {
                Some(row) => row.into_port()?,
                None => None,
            })
        }
        .await;
        finish(conn, result)
    }

    async fn delete_channel(&self, id: Uuid) -> Result<(), StepError<DeleteStep>> {
        let mut conn = checkout(&self.pool)
            .await
            .map_err(|error| StepError::new(DeleteStep::Begin, error))?;
        let result = delete_unit(&mut conn, id).await;
        finish_step(conn, result)
    }

    async fn resend_guard_expiry(&self, channel: Uuid) -> Result<Option<Timestamp>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let expires = otps::table
                .filter(otps::otp_type.eq(EMAIL_VERIFY))
                .filter(otps::subject_id.eq(channel))
                .select(otps::expires_at)
                .first::<OffsetDateTime>(&mut conn)
                .await
                .optional()?;
            expires.map(to_timestamp).transpose()
        }
        .await;
        finish(conn, result)
    }

    async fn store_verification_code(
        &self,
        channel: Uuid,
        code: &str,
        expires_at: Timestamp,
    ) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let expires_at = instant(expires_at)?;
            diesel::insert_into(otps::table)
                .values((
                    otps::otp_type.eq(EMAIL_VERIFY),
                    otps::subject_id.eq(channel),
                    otps::otp.eq(code),
                    otps::expires_at.eq(expires_at),
                ))
                .on_conflict((otps::otp_type, otps::subject_id))
                .do_update()
                .set((
                    otps::otp.eq(excluded(otps::otp)),
                    otps::expires_at.eq(excluded(otps::expires_at)),
                    otps::attempts.eq(0),
                ))
                .execute(&mut conn)
                .await?;
            Ok::<_, RepoError>(())
        }
        .await;
        finish(conn, result)
    }

    async fn take_verify_attempt(
        &self,
        channel: Uuid,
        now: Timestamp,
        max_attempts: i32,
    ) -> Result<VerifyAttempt, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let now = instant(now)?;
            let taken = diesel::update(
                otps::table
                    .filter(otps::otp_type.eq(EMAIL_VERIFY))
                    .filter(otps::subject_id.eq(channel))
                    .filter(otps::expires_at.gt(now))
                    .filter(otps::attempts.lt(max_attempts)),
            )
            .set(otps::attempts.eq(otps::attempts + 1))
            .returning((otps::otp, otps::attempts))
            // `get_results` (the whole stream), never `get_result`: a guess may be handed out ONLY when its count is committed, and
            // `get_result` takes the first row and drops the stream, so a connection killed between that row and the COMMIT would hand
            // out a guess that was never counted (fail OPEN; the S-RAW-12 killer test found it on the day ceiling)
            .get_results::<(String, i32)>(&mut conn)
            .await?
            .into_iter()
            .next();
            if let Some((code, attempts)) = taken {
                return Ok(VerifyAttempt::Compare(code, attempts));
            }
            // nothing was taken: told apart only so the owner of the channel can be told to ask for a new code
            let used_up = otps::table
                .filter(otps::otp_type.eq(EMAIL_VERIFY))
                .filter(otps::subject_id.eq(channel))
                .filter(otps::expires_at.gt(now))
                .filter(otps::attempts.ge(max_attempts))
                .select(otps::subject_id)
                .first::<Uuid>(&mut conn)
                .await
                .optional()?;
            Ok::<_, RepoError>(if used_up.is_some() {
                VerifyAttempt::UsedUp
            } else {
                VerifyAttempt::NoCode
            })
        }
        .await;
        finish(conn, result)
    }

    async fn take_lifetime_attempt(
        &self,
        channel: Uuid,
        now: Timestamp,
        locked_until: Timestamp,
        failure_cap: i32,
    ) -> Result<LifetimeAttempt, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let now = instant(now)?;
            let locked_until = instant(locked_until)?;
            let row = diesel::update(
                nc::table
                    .filter(nc::id.eq(channel))
                    .filter(nc::kind.is_null())
                    .filter(
                        nc::verify_locked_until
                            .is_null()
                            .or(nc::verify_locked_until.le(now)),
                    ),
            )
            .set((
                nc::verify_failures.eq(next_failures!()),
                nc::verify_locked_until.eq(diesel::dsl::case_when(
                    next_failures!().ge(failure_cap),
                    Some(locked_until).into_sql::<Nullable<Timestamptz>>(),
                )
                .otherwise(None::<OffsetDateTime>.into_sql::<Nullable<Timestamptz>>())),
            ))
            .returning(nc::verify_failures)
            // (`get_results`, not `get_result`: see `take_verify_attempt`)
            .get_results::<i32>(&mut conn)
            .await?
            .into_iter()
            .next();
            Ok::<_, RepoError>(match row {
                Some(failures) => LifetimeAttempt::Taken(failures),
                None => LifetimeAttempt::Locked,
            })
        }
        .await;
        finish(conn, result)
    }

    async fn verify_channel(&self, channel: Uuid) -> Result<(), StepError<VerifyStep>> {
        let mut conn = checkout(&self.pool)
            .await
            .map_err(|error| StepError::new(VerifyStep::Begin, error))?;
        let result = verify_unit(&mut conn, channel).await;
        finish_step(conn, result)
    }

    async fn sweep_expired_telegram_links(
        &self,
        older_than_secs: i64,
        limit: i64,
    ) -> Result<u64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        // the old statement, as ONE statement: `DELETE .. WHERE id IN (SELECT id .. LIMIT n FOR UPDATE SKIP LOCKED)` (the subselect reads the
        // table the delete is on, so it names it by an alias)
        let result = sweep_query!(older_than_secs, limit)
            .execute(&mut conn)
            .await
            .map(|n| n as u64)
            .map_err(RepoError::from);
        finish(conn, result)
    }

    async fn store_telegram_link(
        &self,
        id: Uuid,
        user: Uuid,
        token_hash: &str,
        expires_at: Timestamp,
    ) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let expires_at = instant(expires_at)?;
            diesel::insert_into(links::table)
                .values((
                    links::id.eq(id),
                    links::user_id.eq(user),
                    links::token.eq(token_hash),
                    links::expires_at.eq(expires_at),
                ))
                .execute(&mut conn)
                .await?;
            Ok::<_, RepoError>(())
        }
        .await;
        finish(conn, result)
    }

    async fn redeem_telegram_link(
        &self,
        spellings: &[String],
        channel_id: Uuid,
        config_json: &str,
    ) -> Result<Option<Uuid>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = (*conn)
            .transaction::<Option<Uuid>, RepoError, _>(async |tx: &mut AsyncPgConnection| {
                set_local_timeouts(tx, TxOptions::default()).await?;
                // the row lock of the update is what serialises two redemptions of one token: the second waits, re-checks
                // `used_at IS NULL` on the committed row and finds nothing
                let users: Vec<Uuid> = diesel::update(
                    links::table
                        .filter(links::token.eq_any(spellings))
                        .filter(links::used_at.is_null())
                        .filter(links::expires_at.gt(clock!())),
                )
                .set(links::used_at.eq(clock!().nullable()))
                .returning(links::user_id)
                .get_results(tx)
                .await?;
                for user in &users {
                    // the channel is made FROM what the update returned, in the same unit: a failed insert (two matching rows would
                    // insert the one id twice) rolls the token back to unused, and a consumed token always has its channel
                    diesel::insert_into(nc::table)
                        .values((
                            nc::id.eq(channel_id),
                            nc::user_id.eq(*user),
                            nc::type_.eq("Telegram"),
                            nc::config_json.eq(config_json),
                            nc::verified.eq(true),
                            nc::created_at.eq(clock!()),
                        ))
                        .execute(tx)
                        .await?;
                }
                Ok(users.first().copied())
            })
            .await;
        finish(conn, result)
    }

    async fn record_dead_letter(
        &self,
        user: Uuid,
        config_json: &str,
        letter: &DeadLetterRecord,
        keep: i64,
    ) -> Result<Option<Uuid>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let channel_id = nc::table
                .filter(nc::user_id.eq(user))
                .filter(nc::type_.eq(&letter.channel_type))
                .filter(nc::config_json.eq(config_json))
                .order((nc::created_at.asc(), nc::id.asc()))
                .select(nc::id)
                .first::<Uuid>(&mut conn)
                .await
                .optional()?;
            diesel::insert_into(dead::table)
                .values((
                    dead::channel_id.eq(channel_id),
                    dead::incident_id.eq(letter.incident_id),
                    dead::kind.eq(&letter.kind),
                    dead::channel_type.eq(&letter.channel_type),
                    dead::attempts.eq(letter.attempts),
                    dead::error_class.eq(&letter.error_class),
                ))
                .execute(&mut conn)
                .await?;
            // (the subselect reads the table the delete is on, so it names it by an alias: `AppearsInFromClause`)
            let newest = newest_letter
                .select(newest_letter.field(dead::id))
                .order(newest_letter.field(dead::id).desc())
                .limit(1)
                .offset(keep)
                .single_value();
            diesel::delete(dead::table.filter(dead::id.nullable().le(newest)))
                .execute(&mut conn)
                .await?;
            Ok::<_, RepoError>(channel_id)
        }
        .await;
        finish(conn, result)
    }
}

/// The step a unit has reached (shared with the transaction's closure, which must be `Send`: a `Mutex`, not a `Cell`).
struct Step<S: Copy>(Mutex<S>);

impl<S: Copy> Step<S> {
    fn new(step: S) -> Self {
        Step(Mutex::new(step))
    }

    fn set(&self, step: S) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = step;
    }

    fn get(&self) -> S {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether `notification_channels` has the `config_json` column the insert writes the configuration into (`public` schema, as the old probe
/// asked). The old create accepted sixteen table shapes (a `config` JSONB column, no `verified`, ..) and built its `INSERT` from what
/// `information_schema` said; S-RAW-12b removed the fifteen shapes no start can reach, so this is the one question left.
async fn has_config_column(conn: &mut AsyncPgConnection) -> Result<bool, RepoError> {
    let present: Vec<String> = columns::table
        .filter(columns::table_schema.eq("public"))
        .filter(columns::table_name.eq("notification_channels"))
        .filter(columns::column_name.eq("config_json"))
        .select(columns::column_name)
        .load(conn)
        .await?;
    Ok(!present.is_empty())
}

/// The create unit: the user's lock (Email), the count, the insert, all over the typed `notification_channels` (the table of every start:
/// the baseline migration leaves it with every column the insert names). A table with no `config_json` column is answered before the
/// transaction (`CreateStep::ConfigColumn`). A failure names the step it was at (the route keeps the text it always had for each).
async fn create(
    conn: &mut Conn,
    channel: &NewPersonalChannel,
    cap: i64,
) -> Result<ChannelInsert, (CreateStep, RepoError)> {
    let at = |error: RepoError| (CreateStep::Probe, error);
    let created_at = instant(channel.created_at).map_err(at)?;
    if !has_config_column(conn).await.map_err(at)? {
        return Err((
            CreateStep::ConfigColumn,
            RepoError::Internal(
                "notification_channels table is missing config/config_json column".into(),
            ),
        ));
    }
    let step = Step::new(CreateStep::Begin);
    conn.transaction::<ChannelInsert, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        if channel.channel_type == "Email" {
            step.set(CreateStep::Lock);
            // the key text of the old statement: a replica still on the old code and one on this one exclude each other
            diesel::select(pg_advisory_xact_lock(hashtextextended(
                format!("vezha:notification-channels:{}", channel.user_id),
                0_i64,
            )))
            .execute(tx)
            .await?;
        }
        step.set(CreateStep::Insert);
        if channel.channel_type == "Email" {
            // (`kind IS NULL`: a channel of a cluster is the cluster's, never one of the user's unverified Email channels; since S7b-2
            // such a row has no `user_id` at all, so the filter changes no count of a real deployment)
            let unverified: i64 = nc::table
                .filter(nc::kind.is_null())
                .filter(nc::user_id.eq(channel.user_id))
                .filter(nc::type_.eq("Email"))
                .filter(nc::verified.eq(false))
                .count()
                .first_row(tx)
                .await?;
            if unverified >= cap {
                step.set(CreateStep::Commit);
                return Ok(ChannelInsert::CapReached);
            }
        }
        diesel::insert_into(nc::table)
            .values((
                nc::id.eq(channel.id),
                nc::user_id.eq(channel.user_id),
                nc::type_.eq(&channel.channel_type),
                nc::config_json.eq(&channel.config_json),
                nc::verified.eq(false),
                nc::created_at.eq(created_at),
                nc::display_name.eq(channel.display_name.as_deref()),
            ))
            .execute(tx)
            .await?;
        step.set(CreateStep::Commit);
        Ok(ChannelInsert::Created)
    })
    .await
    .map_err(|error| (step.get(), error))
}

/// The delete unit: the channel and its stored code, ONE transaction (never a channel deleted with its code left behind, nor kept when the
/// code cannot be removed).
async fn delete_unit(conn: &mut Conn, id: Uuid) -> Result<(), (DeleteStep, RepoError)> {
    let step = Step::new(DeleteStep::Begin);
    conn.transaction::<(), RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        step.set(DeleteStep::Channel);
        diesel::delete(nc::table.filter(nc::id.eq(id)).filter(nc::kind.is_null()))
            .execute(tx)
            .await?;
        step.set(DeleteStep::Code);
        diesel::delete(
            otps::table
                .filter(otps::otp_type.eq(EMAIL_VERIFY))
                .filter(otps::subject_id.eq(id)),
        )
        .execute(tx)
        .await?;
        step.set(DeleteStep::Commit);
        Ok(())
    })
    .await
    .map_err(|error| (step.get(), error))
}

/// The verification unit: verified, the failures and the lock cleared, the code consumed: ONE transaction (a code that cannot be consumed
/// leaves no verified channel behind it).
async fn verify_unit(conn: &mut Conn, channel: Uuid) -> Result<(), (VerifyStep, RepoError)> {
    let step = Step::new(VerifyStep::Begin);
    conn.transaction::<(), RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        step.set(VerifyStep::Channel);
        diesel::update(
            nc::table
                .filter(nc::id.eq(channel))
                .filter(nc::kind.is_null()),
        )
        .set((
            nc::verified.eq(true),
            nc::verify_failures.eq(0),
            nc::verify_locked_until.eq(None::<OffsetDateTime>),
        ))
        .execute(tx)
        .await?;
        step.set(VerifyStep::Code);
        diesel::delete(
            otps::table
                .filter(otps::otp_type.eq(EMAIL_VERIFY))
                .filter(otps::subject_id.eq(channel)),
        )
        .execute(tx)
        .await?;
        step.set(VerifyStep::Commit);
        Ok(())
    })
    .await
    .map_err(|error| (step.get(), error))
}

/// [`finish`] for a unit that names the step it failed at: a connection the error condemns is thrown away, any other is given back; the
/// error leaves as the port's, with its step.
fn finish_step<T, S>(
    mut conn: PooledConn,
    result: Result<T, (S, RepoError)>,
) -> Result<T, StepError<S>> {
    match result {
        Ok(value) => {
            conn.absolve();
            Ok(value)
        }
        Err((step, error)) => {
            if !error.condemns_the_connection() {
                conn.absolve();
            }
            Err(StepError::new(step, error.into()))
        }
    }
}
