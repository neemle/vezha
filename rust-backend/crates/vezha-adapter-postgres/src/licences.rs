//! The Postgres implementation of the licences port (VEZHA-29 S-RAW-11): the sixteen statements of the backend's `http/licences.rs` and the
//! four of the cancel route of `http/platform_admin_ops.rs`, moved here with the same semantics and written in the typed diesel DSL: no SQL
//! string, no `sql_query`, no `diesel::dsl::sql`.
//!
//! | method | before | here |
//! |---|---|---|
//! | `create` | `SELECT CURRENT_DATE + 1`; `INSERT INTO licenses (..)`; `SELECT .. FROM licenses WHERE id = $1` (three autocommit statements on one connection) | ONE transaction of the same three: the date read (the database's zone), the insert, the read back with the label |
//! | `pause`, `unpause` | the licence's advisory lock; `UPDATE licenses SET paused_at = NOW(), pause_reason = $2 WHERE id = $1 AND paused_at IS NULL AND deleted_at IS NULL AND cancelled_at IS NULL RETURNING ..`; a lookup of a cancelled one | the same, in the same transaction |
//! | `cancel` | the lock; `UPDATE licenses SET cancelled_at = NOW(), .. is_active = false WHERE .. RETURNING *, label`; `SELECT 1 FROM licenses WHERE id AND deleted_at IS NULL`; `UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE WHERE license_id = $1 AND deactivated_at IS NULL` | the same four |
//! | `delete` | the lock; ONE `WITH deleted AS (UPDATE licenses SET deleted_at = NOW() .. RETURNING id), released AS (UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE WHERE license_id IN (SELECT id FROM deleted) AND deactivated_at IS NULL) SELECT id FROM deleted` | the lock, the `UPDATE .. RETURNING id`, and, only when it returned the licence, the release |
//! | `issue` | the server's lock; ONE six-step CTE (`locked`, `released`, `new_license`, `new_assignment`, `audit`, the read) | the lock, then the SAME steps in the SAME order as statements of one transaction (below) |
//! | `assign` | the server's and the licence's locks; `SELECT 1 FROM servers WHERE id = $1 FOR KEY SHARE`; ONE CTE (`new_assignment`, `released`, `audit`, the read) | the same locks and row lock, then the same steps as statements (below) |
//! | `assignments` | `SELECT sla.id, .. , (sla.deactivated_at IS NULL AND sla.activates_at > CURRENT_DATE) AS is_pending_today, l.level, l.duration_months, l.end_date FROM server_license_assignments sla JOIN licenses l ON l.id = sla.license_id WHERE sla.server_id = $1 ORDER BY sla.activates_at DESC` | the same join; the order has a tie-break (below) |
//! | `log` | `SELECT to_regclass($1) IS NOT NULL`, then one of three `SELECT .. FROM daily_license_logs dll JOIN servers s ON s.id = dll.server_id WHERE dll.server_id = $1 [AND dll.date >= $2 [AND dll.date <= $3]] ORDER BY dll.date DESC [LIMIT 90]` | the same probe (the declared `to_regclass`), the same three shapes over a PRIVATE declaration of the legacy table |
//!
//! **A single statement became several: what the single statement guaranteed.** The two CTEs read ONE snapshot and wrote atomically. The
//! units here are transactions (an error at any step undoes the others) that take the advisory locks of the old handlers FIRST, so a
//! writer of the same server (or licence) waits at the lock and its statements start after the first one committed (READ COMMITTED gives
//! each statement of the unit a fresh snapshot, which is exactly what the locks make safe). What a statement's snapshot used to hide is made
//! explicit: `released` of an issue and of an attach ran BEFORE the new row existed in the statement's snapshot, so here the release runs
//! before the issue's insert and the attach's release EXCLUDES the new row by id.
//!
//! * **issue**: the start date is first bound in a statement of its own (a day before the first the database can store is SQLSTATE 22008
//!   at the bind, exactly as the old statement failed before it touched anything): [`IssueOutcome::StartOutOfRange`] writes nothing, even
//!   for a server that is not there (the old order: the bind fails before `locked` runs).
//! * **assign**: the new assignment is `INSERT .. SELECT FROM licenses WHERE id = $2 AND (NOT is_trial OR NOT EXISTS (held elsewhere))`:
//!   no row is "no such licence, or a trial another server holds". The release is `UPDATE .. WHERE server_id = $1 AND deactivated_at IS
//!   NULL AND id <> <the new one> AND EXISTS (the licence is in force today)`: the in-force test is on the database's day, in SQL, in the
//!   same transaction.
//! * **delete**: the release runs only when the licence was deleted now (an unknown or an already deleted one writes nothing).
//!
//! **Time.** Every unit starts with `set_config('TimeZone', NULL, true)`: diesel-async sets the zone of every session it opens to UTC, so a
//! session's `CURRENT_DATE` is the UTC date, and the labels and releases here are judged on the DATABASE's day (VEZHA-180: the agent
//! handshake compares with it). A NULL value resets the setting to what the database or the role gives it, for the transaction only: the
//! connection returns to the pool as it was. The instants are `now()`.
//!
//! **The assignments list has a tie-break** (`activates_at DESC, created_at DESC, id`): the old `ORDER BY sla.activates_at DESC` alone left
//! the rows of one day in the order of the heap, which an update of a row (a release) changes. Newest first among the rows of one day is the
//! reading of "the current one first".
//!
//! **The legacy log.** `daily_license_logs` belongs to the legacy `.NET` schema and is not in the baseline: it is declared PRIVATELY here
//! (five columns), and the route answers an empty list on a database without it (the old `to_regclass` probe, kept as a statement of the
//! port: a probe that FAILS is an error, never "no table").
//!
//! **Pool.** The licence writes are on the FAVOURITES pool (the class whose writes may wait for a lock: they take advisory locks and rows
//! that an attach, a cancel and a server delete also take); the reads share it (administrators' routes, a handful a minute).

use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use diesel::dsl::{exists, not, today};
use diesel::pg::sql_state;
use diesel::prelude::*;
use diesel::result::{DatabaseErrorKind, Error as DieselError};
use diesel::sql_types::{Date as SqlDate, Uuid as SqlUuid};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::{Date, OffsetDateTime};
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::licences::{
    AssignLicence, AssignOutcome, AssignmentRow, CancelOutcome, CreateOutcome, IssueLicence,
    IssueOutcome, LicenceRow, Licences, LogRow, NewLicence, PauseOutcome, Step, StepError,
};
use vezha_domain::datetime::Day;
use vezha_domain::license_duration;

use crate::call::{checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::{hashtextextended, pg_advisory_xact_lock, set_config, to_regclass};
use crate::pool::{Conn, PgPool, PooledConn};
use crate::schema::{audit_log, licenses, server_license_assignments, servers};
use crate::tx::{TxOptions, set_local_timeouts};

mod legacy {
    use crate::schema::servers;

    diesel::table! {
        /// The legacy per-day licence log of a server (not in the baseline: see the module comment), with the five columns the route
        /// reads.
        daily_license_logs (id) {
            id -> Uuid,
            server_id -> Uuid,
            license_id -> Nullable<Uuid>,
            date -> Date,
            level -> Text,
        }
    }

    diesel::joinable!(daily_license_logs -> servers (server_id));
    diesel::allow_tables_to_appear_in_same_query!(daily_license_logs, servers);
}

/// The licence lifecycle on Postgres.
#[derive(Clone)]
pub struct PgLicences {
    pool: PgPool,
}

impl PgLicences {
    /// The repository over `pool` (the favourites pool of [`crate::PgRepositories`]; there is no constructor here that builds a pool of
    /// its own).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// The database's clock as a `timestamptz` (`now()`; diesel's own `now` is a `timestamp`, which has no interval arithmetic against a
/// `timestamptz` column).
macro_rules! clock {
    () => {
        diesel::dsl::now.into_sql::<diesel::sql_types::Timestamptz>()
    };
}

/// "Not paused, cancelled or deleted, and today within its dates", on the database's day: the label of a licence in a response.
macro_rules! active_today {
    () => {
        licenses::paused_at
            .is_null()
            .and(licenses::cancelled_at.is_null())
            .and(licenses::deleted_at.is_null())
            .and(licenses::start_date.le(today))
            .and(licenses::end_date.ge(today))
    };
}

/// The licence-side conditions of the resolver on the database's day (`licence_in_force_today!`): what an attach needs before it releases
/// the server's other assignments.
macro_rules! in_force_today {
    () => {
        licenses::is_active
            .and(licenses::paused_at.is_null())
            .and(licenses::cancelled_at.is_null())
            .and(licenses::deleted_at.is_null())
            .and(licenses::start_date.le(today))
            .and(licenses::end_date.ge(today))
    };
}

/// The columns of a licence response, then its label.
macro_rules! licence_columns {
    () => {
        (
            licenses::id,
            licenses::customer_id,
            licenses::level,
            licenses::start_date,
            licenses::duration_months,
            licenses::end_date,
            licenses::paused_at,
            licenses::pause_reason,
            licenses::created_by_user_id,
            licenses::created_at,
            licenses::cancelled_at,
            licenses::cancel_reason,
            licenses::cancel_comment,
            licenses::deleted_at,
            active_today!(),
        )
    };
}

type LicenceDb = (
    Uuid,
    Uuid,
    String,
    Date,
    i32,
    Date,
    Option<OffsetDateTime>,
    Option<String>,
    Uuid,
    OffsetDateTime,
    Option<OffsetDateTime>,
    Option<String>,
    Option<String>,
    Option<OffsetDateTime>,
    bool,
);

fn day(date: Date) -> Result<Day, RepoError> {
    Day::from_date(date)
        .ok_or_else(|| RepoError::Internal("a date outside the supported range".into()))
}

fn licence_row(row: LicenceDb) -> Result<LicenceRow, RepoError> {
    let (
        id,
        customer_id,
        level,
        start_date,
        duration_months,
        end_date,
        paused_at,
        pause_reason,
        created_by_user_id,
        created_at,
        cancelled_at,
        cancel_reason,
        cancel_comment,
        deleted_at,
        active_today,
    ) = row;
    let stamp = |at: Option<OffsetDateTime>| at.map(to_timestamp).transpose();
    Ok(LicenceRow {
        id,
        customer_id,
        level,
        start_date: day(start_date)?,
        duration_months,
        end_date: day(end_date)?,
        paused_at: stamp(paused_at)?,
        pause_reason,
        created_by_user_id,
        created_at: to_timestamp(created_at)?,
        active_today,
        cancelled_at: stamp(cancelled_at)?,
        cancel_reason,
        cancel_comment,
        deleted_at: stamp(deleted_at)?,
    })
}

type AssignmentDb = (
    Uuid,
    Uuid,
    Uuid,
    Date,
    Option<Date>,
    bool,
    String,
    i32,
    Date,
);

fn assignment_row(row: AssignmentDb) -> Result<AssignmentRow, RepoError> {
    let (id, server_id, license_id, activates_at, deactivated_at, pending, level, months, end) =
        row;
    Ok(AssignmentRow {
        id,
        server_id,
        license_id,
        activates_at: day(activates_at)?,
        deactivated_at: deactivated_at.map(day).transpose()?,
        pending_today: pending,
        level,
        duration_months: months,
        end_date: day(end)?,
    })
}

/// The columns of an assignment response, then its label.
macro_rules! assignment_columns {
    () => {
        (
            server_license_assignments::id,
            server_license_assignments::server_id,
            server_license_assignments::license_id,
            server_license_assignments::activates_at,
            server_license_assignments::deactivated_at,
            server_license_assignments::deactivated_at
                .is_null()
                .and(server_license_assignments::activates_at.gt(today)),
            licenses::level,
            licenses::duration_months,
            licenses::end_date,
        )
    };
}

/// The list's statement (a macro: its type cannot be named; see [`assignments_statement`]).
macro_rules! assignments_query {
    ($server:expr) => {{
        let server: Uuid = $server;
        server_license_assignments::table
            .inner_join(licenses::table.on(licenses::id.eq(server_license_assignments::license_id)))
            .filter(server_license_assignments::server_id.eq(server))
            .order((
                server_license_assignments::activates_at.desc(),
                server_license_assignments::created_at.desc(),
                server_license_assignments::id.asc(),
            ))
            .select(assignment_columns!())
    }};
}

/// The statement of [`Licences::assignments`] as text with its bound values.
#[doc(hidden)]
pub fn assignments_statement(server: Uuid) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&assignments_query!(server)).to_string()
}

// ---------------------------------------------------------------------------------------------------------------------
// the units of work
// ---------------------------------------------------------------------------------------------------------------------

/// A step of a unit that failed.
struct Failure {
    step: Step,
    error: RepoError,
}

/// Why a transaction closure ended without a value.
enum Abort<R> {
    /// A statement failed at a step.
    Failed(Failure),
    /// The unit was refused: roll back and answer the refusal.
    Refused(R),
    /// The transaction manager failed (`BEGIN` or `COMMIT`; told apart by whether the closure had started).
    Manager(RepoError),
}

impl<R> From<DieselError> for Abort<R> {
    fn from(error: DieselError) -> Self {
        Abort::Manager(RepoError::from(error))
    }
}

impl<R> From<Failure> for Abort<R> {
    fn from(failure: Failure) -> Self {
        Abort::Failed(failure)
    }
}

/// `.map_err(at(Step::X))?` on a statement of a unit.
fn at(step: Step) -> impl Fn(DieselError) -> Failure {
    move |error| Failure {
        step,
        error: RepoError::from(error),
    }
}

fn failed(step: Step, error: RepoError) -> Failure {
    Failure { step, error }
}

/// The unit's end: a connection the error says is unusable is thrown away, any other is given back; the refusal is a value.
fn end_unit<R>(
    mut conn: PooledConn,
    started: &AtomicBool,
    result: Result<R, Abort<R>>,
) -> Result<R, StepError> {
    let outcome = match result {
        Ok(value) | Err(Abort::Refused(value)) => Ok(value),
        Err(Abort::Failed(Failure { step, error })) => Err((step, error)),
        Err(Abort::Manager(error)) => Err((
            if started.load(Ordering::SeqCst) {
                Step::Commit
            } else {
                Step::Begin
            },
            error,
        )),
    };
    match outcome {
        Ok(value) => {
            conn.absolve();
            Ok(value)
        }
        Err((step, error)) => {
            if !error.condemns_the_connection() {
                conn.absolve();
            }
            Err(StepError {
                step,
                error: error.into(),
            })
        }
    }
}

async fn unit_connection(pool: &PgPool) -> Result<PooledConn, StepError> {
    checkout(pool).await.map_err(|error| StepError {
        step: Step::Begin,
        error,
    })
}

/// The first statements of every unit: the three timeouts (the in-tree `begin()` set them: 5 s, 15 s, 30 s) and the database's time zone.
async fn open(tx: &mut AsyncPgConnection) -> Result<(), Failure> {
    set_local_timeouts(tx, TxOptions::default())
        .await
        .map_err(|e| failed(Step::Begin, e))?;
    diesel::select(set_config("TimeZone", None::<String>, true))
        .execute(tx)
        .await
        .map_err(at(Step::Begin))?;
    Ok(())
}

/// An advisory lock of the unit, the same key the old statement computed (`hashtextextended('vezha:license:' || $1::uuid::text, 0)`), so a
/// replica on the old code and one on this code exclude each other.
async fn lock(tx: &mut AsyncPgConnection, family: &str, id: Uuid) -> Result<(), Failure> {
    diesel::select(pg_advisory_xact_lock(hashtextextended(
        format!("vezha:{family}:{id}"),
        0_i64,
    )))
    .execute(tx)
    .await
    .map(|_| ())
    .map_err(at(Step::Lock))
}

async fn lock_licence(tx: &mut AsyncPgConnection, id: Uuid) -> Result<(), Failure> {
    lock(tx, "license", id).await
}

async fn lock_server(tx: &mut AsyncPgConnection, id: Uuid) -> Result<(), Failure> {
    lock(tx, "license-server", id).await
}

/// The release of the not yet deactivated assignments of a licence with the database's today.
async fn release_licence(tx: &mut AsyncPgConnection, licence: Uuid) -> Result<(), Failure> {
    diesel::update(
        server_license_assignments::table
            .filter(server_license_assignments::license_id.eq(licence))
            .filter(server_license_assignments::deactivated_at.is_null()),
    )
    .set(server_license_assignments::deactivated_at.eq(today.nullable()))
    .execute(tx)
    .await
    .map(|_| ())
    .map_err(at(Step::Release))
}

fn is_overflow(error: &DieselError) -> bool {
    matches!(error, DieselError::DatabaseError(_, info)
        if info.sqlstate() == Some(sql_state::DATETIME_FIELD_OVERFLOW))
}

/// The foreign key of `licenses.customer_id` (the name PostgreSQL gives the inline `REFERENCES app_users(id)` of the baseline). The table
/// has a second foreign key (`created_by_user_id`, the calling admin): only a violation of THIS one means the customer is unknown.
const LICENSES_CUSTOMER_FK: &str = "licenses_customer_id_fkey";

fn is_unknown_customer(error: &DieselError) -> bool {
    matches!(error, DieselError::DatabaseError(DatabaseErrorKind::ForeignKeyViolation, info)
        if info.constraint_name() == Some(LICENSES_CUSTOMER_FK))
}

async fn create(
    conn: &mut Conn,
    licence: &NewLicence,
    started: &AtomicBool,
) -> Result<CreateOutcome, Abort<CreateOutcome>> {
    conn.transaction::<CreateOutcome, Abort<CreateOutcome>, _>(
        async |tx: &mut AsyncPgConnection| {
            started.store(true, Ordering::SeqCst);
            open(tx).await?;
            // the day AFTER the database's today unless the caller gave one
            let start = match licence.start {
                Some(start) => start,
                None => {
                    let db_today = diesel::select(today)
                        .get_result::<Date>(tx)
                        .await
                        .map_err(at(Step::Date))?;
                    db_today
                        .next_day()
                        .and_then(Day::from_date)
                        .ok_or_else(|| {
                            failed(
                                Step::Date,
                                RepoError::Internal(
                                    "the day after the database's today is out of range".into(),
                                ),
                            )
                        })?
                }
            };
            let end = match license_duration::end_date(start, licence.duration_months) {
                Ok(end) => end,
                Err(refusal) => return Err(Abort::Refused(CreateOutcome::EndRefused(refusal))),
            };
            let inserted = diesel::insert_into(licenses::table)
                .values((
                    licenses::id.eq(licence.id),
                    licenses::customer_id.eq(licence.customer),
                    licenses::level.eq(&licence.level),
                    licenses::start_date.eq(start.as_date()),
                    licenses::duration_months.eq(licence.duration_months),
                    licenses::end_date.eq(end.as_date()),
                    licenses::created_by_user_id.eq(licence.created_by),
                ))
                .execute(tx)
                .await;
            match inserted {
                Ok(_) => {}
                Err(error) if is_unknown_customer(&error) => {
                    return Err(Abort::Refused(CreateOutcome::CustomerNotFound));
                }
                Err(error) if is_overflow(&error) => {
                    return Err(Abort::Refused(CreateOutcome::StartOutOfRange));
                }
                Err(error) => return Err(at(Step::Write)(error).into()),
            }
            let row = licenses::table
                .filter(licenses::id.eq(licence.id))
                .select(licence_columns!())
                .get_results::<LicenceDb>(tx)
                .await
                .map_err(at(Step::ReadBack))?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    failed(
                        Step::ReadBack,
                        RepoError::Internal("the licence just stored is not there".into()),
                    )
                })?;
            Ok(CreateOutcome::Created(Box::new(
                licence_row(row).map_err(|e| failed(Step::ReadBack, e))?,
            )))
        },
    )
    .await
}

async fn pause(
    conn: &mut Conn,
    id: Uuid,
    reason: &str,
    started: &AtomicBool,
) -> Result<PauseOutcome, Abort<PauseOutcome>> {
    conn.transaction::<PauseOutcome, Abort<PauseOutcome>, _>(async |tx: &mut AsyncPgConnection| {
        started.store(true, Ordering::SeqCst);
        open(tx).await?;
        // the licence's advisory lock first: the pause does not overtake an attach or a cancel of the same licence that is running
        lock_licence(tx, id).await?;
        let paused = diesel::update(
            licenses::table
                .filter(licenses::id.eq(id))
                .filter(licenses::paused_at.is_null())
                .filter(licenses::deleted_at.is_null())
                .filter(licenses::cancelled_at.is_null()),
        )
        .set((
            licenses::paused_at.eq(clock!().nullable()),
            licenses::pause_reason.eq(reason),
        ))
        .returning(licence_columns!())
        .get_results::<LicenceDb>(tx)
        .await
        .map_err(at(Step::Write))?
        .into_iter()
        .next();
        let Some(row) = paused else {
            // nothing was written: a licence that is cancelled and not deleted is a conflict; an unknown or deleted one, and one that is
            // already paused, are not found
            let cancelled = licenses::table
                .filter(licenses::id.eq(id))
                .filter(licenses::deleted_at.is_null())
                .filter(licenses::cancelled_at.is_not_null())
                .select(licenses::id)
                .get_results::<Uuid>(tx)
                .await
                .map_err(at(Step::Lookup))?;
            return Err(Abort::Refused(if cancelled.is_empty() {
                PauseOutcome::NotFound
            } else {
                PauseOutcome::Cancelled
            }));
        };
        Ok(PauseOutcome::Paused(Box::new(
            licence_row(row).map_err(|e| failed(Step::Write, e))?,
        )))
    })
    .await
}

async fn unpause(
    conn: &mut Conn,
    id: Uuid,
    started: &AtomicBool,
) -> Result<Option<Box<LicenceRow>>, Abort<Option<Box<LicenceRow>>>> {
    conn.transaction::<Option<Box<LicenceRow>>, Abort<Option<Box<LicenceRow>>>, _>(
        async |tx: &mut AsyncPgConnection| {
            started.store(true, Ordering::SeqCst);
            open(tx).await?;
            lock_licence(tx, id).await?;
            let row = diesel::update(
                licenses::table
                    .filter(licenses::id.eq(id))
                    .filter(licenses::paused_at.is_not_null())
                    .filter(licenses::deleted_at.is_null()),
            )
            .set((
                licenses::paused_at.eq(None::<OffsetDateTime>),
                licenses::pause_reason.eq(None::<String>),
            ))
            .returning(licence_columns!())
            .get_results::<LicenceDb>(tx)
            .await
            .map_err(at(Step::Write))?
            .into_iter()
            .next();
            let Some(row) = row else {
                return Err(Abort::Refused(None));
            };
            Ok(Some(Box::new(
                licence_row(row).map_err(|e| failed(Step::Write, e))?,
            )))
        },
    )
    .await
}

async fn cancel(
    conn: &mut Conn,
    id: Uuid,
    reason: &str,
    comment: Option<&str>,
    started: &AtomicBool,
) -> Result<CancelOutcome, Abort<CancelOutcome>> {
    conn.transaction::<CancelOutcome, Abort<CancelOutcome>, _>(
        async |tx: &mut AsyncPgConnection| {
            started.store(true, Ordering::SeqCst);
            open(tx).await?;
            // the cancel and the release of the licence's assignments are ONE unit under the licence's lock, the lock the attach takes
            lock_licence(tx, id).await?;
            // One conditional statement: the guard `cancelled_at IS NULL` is part of the UPDATE itself, so there is no gap between a read and
            // the write in which a second cancel could pass the same check; the time and the reason of the FIRST cancellation are never
            // overwritten.
            let cancelled = diesel::update(
                licenses::table
                    .filter(licenses::id.eq(id))
                    .filter(licenses::deleted_at.is_null())
                    .filter(licenses::cancelled_at.is_null()),
            )
            .set((
                licenses::cancelled_at.eq(clock!().nullable()),
                licenses::cancel_reason.eq(reason),
                licenses::cancel_comment.eq(comment),
                licenses::is_active.eq(false),
            ))
            .returning(licence_columns!())
            .get_results::<LicenceDb>(tx)
            .await
            .map_err(at(Step::Write))?
            .into_iter()
            .next();
            let Some(row) = cancelled else {
                // Nothing was written. Tell an unknown (or deleted) licence from one that is already cancelled; a licence is never
                // un-cancelled, so a row that is still there was cancelled.
                let known = licenses::table
                    .filter(licenses::id.eq(id))
                    .filter(licenses::deleted_at.is_null())
                    .select(licenses::id)
                    .get_results::<Uuid>(tx)
                    .await
                    .map_err(at(Step::Lookup))?;
                return Err(Abort::Refused(if known.is_empty() {
                    CancelOutcome::NotFound
                } else {
                    CancelOutcome::AlreadyCancelled
                }));
            };
            release_licence(tx, id).await?;
            Ok(CancelOutcome::Cancelled(Box::new(
                licence_row(row).map_err(|e| failed(Step::Write, e))?,
            )))
        },
    )
    .await
}

async fn delete(conn: &mut Conn, id: Uuid, started: &AtomicBool) -> Result<bool, Abort<bool>> {
    conn.transaction::<bool, Abort<bool>, _>(async |tx: &mut AsyncPgConnection| {
        started.store(true, Ordering::SeqCst);
        open(tx).await?;
        // The statement takes its snapshot when it starts and only then waits for the rows, so an attach that is running (it holds the
        // lock) would otherwise leave its new assignment active under a deleted licence.
        lock_licence(tx, id).await?;
        let deleted = diesel::update(
            licenses::table
                .filter(licenses::id.eq(id))
                .filter(licenses::deleted_at.is_null()),
        )
        .set(licenses::deleted_at.eq(clock!().nullable()))
        .returning(licenses::id)
        .get_results::<Uuid>(tx)
        .await
        .map_err(at(Step::Write))?;
        if deleted.is_empty() {
            return Err(Abort::Refused(false));
        }
        release_licence(tx, id).await?;
        Ok(true)
    })
    .await
}

/// The audit row of an issue or an attach, under the server's cluster.
async fn audit(
    tx: &mut AsyncPgConnection,
    cluster: Uuid,
    actor: Uuid,
    action: &str,
    server: Uuid,
    metadata: serde_json::Value,
    ip: Option<&str>,
) -> Result<(), Failure> {
    diesel::insert_into(audit_log::table)
        .values((
            audit_log::cluster_id.eq(cluster),
            audit_log::actor_id.eq(actor),
            audit_log::action.eq(action),
            audit_log::resource_type.eq("Server"),
            audit_log::resource_id.eq(Some(server)),
            audit_log::metadata.eq(Some(metadata)),
            audit_log::ip.eq(ip),
        ))
        .execute(tx)
        .await
        .map(|_| ())
        .map_err(at(Step::Audit))
}

async fn issue(
    conn: &mut Conn,
    request: &IssueLicence,
    started: &AtomicBool,
) -> Result<IssueOutcome, Abort<IssueOutcome>> {
    conn.transaction::<IssueOutcome, Abort<IssueOutcome>, _>(async |tx: &mut AsyncPgConnection| {
        started.store(true, Ordering::SeqCst);
        open(tx).await?;
        // two issues for one server on two pooled connections serialise here: the second one's statements start after the first
        // committed and see (and release) its assignment
        lock_server(tx, request.server_id).await?;
        // the start date is bound first: a date before the first one the database can store is SQLSTATE 22008 at the bind, which the old
        // statement raised before it touched anything (so also for a server that is gone)
        match diesel::select(request.start.as_date().into_sql::<SqlDate>())
            .execute(tx)
            .await
        {
            Ok(_) => {}
            Err(error) if is_overflow(&error) => {
                return Err(Abort::Refused(IssueOutcome::StartOutOfRange));
            }
            Err(error) => return Err(at(Step::Write)(error).into()),
        }
        // `locked`: the activation of ingestion (what the issue always did); being an UPDATE of the server's row it also takes that
        // row's lock and proves the server still exists: a server deleted since the lookup gets nothing written
        let cluster = servers::table.filter(servers::id.eq(request.server_id));
        let locked = diesel::update(cluster)
            .set(servers::ingest_mode.eq("Active"))
            .returning(servers::cluster_id)
            .get_results::<Uuid>(tx)
            .await
            .map_err(at(Step::Write))?
            .into_iter()
            .next();
        let Some(cluster) = locked else {
            return Err(Abort::Refused(IssueOutcome::ServerNotFound));
        };
        // `released`: UNCONDITIONAL (the VEZHA-85 owner decision): with a start in the future (or an already ended licence) every
        // not yet deactivated assignment, in force and pending, is replaced today
        diesel::update(
            server_license_assignments::table
                .filter(server_license_assignments::server_id.eq(request.server_id))
                .filter(server_license_assignments::deactivated_at.is_null()),
        )
        .set(server_license_assignments::deactivated_at.eq(today.nullable()))
        .execute(tx)
        .await
        .map_err(at(Step::Release))?;
        // `new_license` and `new_assignment`
        let row = diesel::insert_into(licenses::table)
            .values((
                licenses::id.eq(request.licence_id),
                licenses::customer_id.eq(request.customer),
                licenses::level.eq(&request.level),
                licenses::start_date.eq(request.start.as_date()),
                licenses::duration_months.eq(request.duration_months),
                licenses::end_date.eq(request.end.as_date()),
                licenses::created_by_user_id.eq(request.admin),
            ))
            .returning(licence_columns!())
            .get_results::<LicenceDb>(tx)
            .await
            .map_err(at(Step::Write))?
            .into_iter()
            .next()
            .ok_or_else(|| {
                failed(
                    Step::Write,
                    RepoError::Internal("the licence just stored is not there".into()),
                )
            })?;
        diesel::insert_into(server_license_assignments::table)
            .values((
                server_license_assignments::id.eq(request.assignment_id),
                server_license_assignments::server_id.eq(request.server_id),
                server_license_assignments::license_id.eq(request.licence_id),
                server_license_assignments::activates_at.eq(request.start.as_date()),
            ))
            .execute(tx)
            .await
            .map_err(at(Step::Write))?;
        // `audit` (VEZHA-82): the one `LicenseIssue` row, written if and only if the assignment was inserted
        audit(
            tx,
            cluster,
            request.admin,
            "LicenseIssue",
            request.server_id,
            serde_json::json!({
                "license_id": request.licence_id.to_string(),
                "level": &request.level,
                "assignment_id": request.assignment_id.to_string(),
            }),
            request.ip.as_deref(),
        )
        .await?;
        Ok(IssueOutcome::Issued(Box::new(
            licence_row(row).map_err(|e| failed(Step::Write, e))?,
        )))
    })
    .await
}

async fn assign(
    conn: &mut Conn,
    request: &AssignLicence,
    started: &AtomicBool,
) -> Result<AssignOutcome, Abort<AssignOutcome>> {
    conn.transaction::<AssignOutcome, Abort<AssignOutcome>, _>(
        async |tx: &mut AsyncPgConnection| {
            started.store(true, Ordering::SeqCst);
            open(tx).await?;
            // the server's lock, then the licence's (the order of the issue: there is no cycle): a trial is bound to one server, and two
            // attaches of it to two servers must not both pass its "held elsewhere" check
            lock_server(tx, request.server_id).await?;
            lock_licence(tx, request.licence_id).await?;
            // the server's row FOR KEY SHARE BEFORE the writes: the attach then takes its locks in the order of `delete_server` (the
            // server's row first, the assignments after), and a server that is being deleted is the not-found, not a deadlock
            let cluster = servers::table
                .filter(servers::id.eq(request.server_id))
                .select(servers::cluster_id)
                .for_key_share()
                .get_results::<Uuid>(tx)
                .await
                .map_err(at(Step::LockServerRow))?
                .into_iter()
                .next();
            let Some(cluster) = cluster else {
                return Err(Abort::Refused(AssignOutcome::ServerNotFound));
            };
            // `new_assignment`: inserted FROM the licence's row, so a licence id that does not exist inserts nothing; it activates on the
            // DATABASE's today. A trial held by ANOTHER server is refused like an unknown licence.
            let inserted = diesel::insert_into(server_license_assignments::table)
                .values(
                    licenses::table
                        .filter(licenses::id.eq(request.licence_id))
                        .filter(
                            licenses::is_trial.eq(false).or(not(exists(
                                server_license_assignments::table
                                    .filter(server_license_assignments::license_id.eq(licenses::id))
                                    .filter(server_license_assignments::deactivated_at.is_null())
                                    .filter(
                                        server_license_assignments::server_id.ne(request.server_id),
                                    ),
                            ))),
                        )
                        .select((
                            request.assignment_id.into_sql::<SqlUuid>(),
                            request.server_id.into_sql::<SqlUuid>(),
                            licenses::id,
                            today,
                        )),
                )
                .into_columns((
                    server_license_assignments::id,
                    server_license_assignments::server_id,
                    server_license_assignments::license_id,
                    server_license_assignments::activates_at,
                ))
                .returning(server_license_assignments::id)
                .get_results::<Uuid>(tx)
                .await
                .map_err(at(Step::Write))?;
            if inserted.is_empty() {
                return Err(Abort::Refused(AssignOutcome::LicenceNotFound));
            }
            // `released`: only when the new licence is in force today (a licence that does not license the server today would leave it
            // with no licence at all: the original VEZHA-76 bug), and never the row just inserted (the old statement's snapshot did not
            // see it)
            diesel::update(
                server_license_assignments::table
                    .filter(server_license_assignments::server_id.eq(request.server_id))
                    .filter(server_license_assignments::deactivated_at.is_null())
                    .filter(server_license_assignments::id.ne(request.assignment_id))
                    .filter(exists(
                        licenses::table
                            .filter(licenses::id.eq(request.licence_id))
                            .filter(in_force_today!()),
                    )),
            )
            .set(server_license_assignments::deactivated_at.eq(today.nullable()))
            .execute(tx)
            .await
            .map_err(at(Step::Release))?;
            // `audit` (VEZHA-82, VEZHA-194): the one `LicenseAssign` row of EVERY successful attach
            audit(
                tx,
                cluster,
                request.caller,
                "LicenseAssign",
                request.server_id,
                serde_json::json!({
                    "license_id": request.licence_id.to_string(),
                    "assignment_id": request.assignment_id.to_string(),
                }),
                request.ip.as_deref(),
            )
            .await?;
            let row = assignments_row(tx, request.assignment_id).await?;
            Ok(AssignOutcome::Assigned(Box::new(row)))
        },
    )
    .await
}

/// The assignment the attach just made, as the response shows it.
async fn assignments_row(tx: &mut AsyncPgConnection, id: Uuid) -> Result<AssignmentRow, Failure> {
    let row = server_license_assignments::table
        .inner_join(licenses::table.on(licenses::id.eq(server_license_assignments::license_id)))
        .filter(server_license_assignments::id.eq(id))
        .select(assignment_columns!())
        .get_results::<AssignmentDb>(tx)
        .await
        .map_err(at(Step::ReadBack))?
        .into_iter()
        .next()
        .ok_or_else(|| {
            failed(
                Step::ReadBack,
                RepoError::Internal("the assignment just stored is not there".into()),
            )
        })?;
    assignment_row(row).map_err(|e| failed(Step::ReadBack, e))
}

async fn assignments(conn: &mut Conn, server: Uuid) -> Result<Vec<AssignmentRow>, RepoError> {
    // the labels are judged on the database's day: a transaction whose first statement resets the zone
    let rows = conn
        .transaction::<Vec<AssignmentDb>, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            diesel::select(set_config("TimeZone", None::<String>, true))
                .execute(tx)
                .await?;
            Ok(assignments_query!(server).load::<AssignmentDb>(tx).await?)
        })
        .await?;
    rows.into_iter().map(assignment_row).collect()
}

async fn log_table_exists(conn: &mut Conn) -> Result<bool, RepoError> {
    Ok(
        diesel::select(to_regclass("public.daily_license_logs").is_not_null())
            .get_result::<bool>(conn)
            .await?,
    )
}

async fn log_rows(
    conn: &mut Conn,
    server: Uuid,
    from: Option<Day>,
    to: Option<Day>,
) -> Result<Vec<LogRow>, RepoError> {
    use legacy::daily_license_logs as log;
    let mut query = log::table
        .inner_join(servers::table)
        .filter(log::server_id.eq(server))
        .order(log::date.desc())
        .select((
            log::id,
            log::server_id,
            servers::name,
            log::license_id,
            log::date,
            log::level,
        ))
        .into_boxed();
    // `from` with `to` is the range, `from` alone is every day from it, anything else (a `to` alone included) the newest 90 days
    match (from, to) {
        (Some(from), Some(to)) => {
            query = query
                .filter(log::date.ge(from.as_date()))
                .filter(log::date.le(to.as_date()));
        }
        (Some(from), None) => {
            query = query.filter(log::date.ge(from.as_date()));
        }
        _ => {
            query = query.limit(90);
        }
    }
    let rows = query
        .load::<(Uuid, Uuid, String, Option<Uuid>, Date, String)>(conn)
        .await?;
    rows.into_iter()
        .map(|(id, server_id, server_name, license_id, date, level)| {
            Ok(LogRow {
                id,
                server_id,
                server_name,
                license_id,
                date: day(date)?,
                level,
            })
        })
        .collect()
}

#[async_trait]
impl Licences for PgLicences {
    async fn create(&self, licence: &NewLicence) -> Result<CreateOutcome, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = create(&mut conn, licence, &started).await;
        end_unit(conn, &started, result)
    }

    async fn pause(&self, id: Uuid, reason: &str) -> Result<PauseOutcome, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = pause(&mut conn, id, reason, &started).await;
        end_unit(conn, &started, result)
    }

    async fn unpause(&self, id: Uuid) -> Result<Option<LicenceRow>, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = unpause(&mut conn, id, &started).await;
        end_unit(conn, &started, result).map(|row| row.map(|boxed| *boxed))
    }

    async fn cancellation_state(&self, id: Uuid) -> Result<Option<bool>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result: Result<Option<bool>, RepoError> = async {
            Ok(licenses::table
                .filter(licenses::id.eq(id))
                .filter(licenses::deleted_at.is_null())
                .select(licenses::cancelled_at.is_not_null())
                .get_result::<bool>(&mut conn)
                .await
                .optional()?)
        }
        .await;
        finish(conn, result)
    }

    async fn cancel(
        &self,
        id: Uuid,
        reason: &str,
        comment: Option<&str>,
    ) -> Result<CancelOutcome, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = cancel(&mut conn, id, reason, comment, &started).await;
        end_unit(conn, &started, result)
    }

    async fn delete(&self, id: Uuid) -> Result<bool, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = delete(&mut conn, id, &started).await;
        end_unit(conn, &started, result)
    }

    async fn issue(&self, request: &IssueLicence) -> Result<IssueOutcome, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = issue(&mut conn, request, &started).await;
        end_unit(conn, &started, result)
    }

    async fn assign(&self, request: &AssignLicence) -> Result<AssignOutcome, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = assign(&mut conn, request, &started).await;
        end_unit(conn, &started, result)
    }

    async fn assignments(&self, server_id: Uuid) -> Result<Vec<AssignmentRow>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = assignments(&mut conn, server_id).await;
        finish(conn, result)
    }

    async fn log(
        &self,
        server_id: Uuid,
        from: Option<Day>,
        to: Option<Day>,
    ) -> Result<Vec<LogRow>, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let present = match log_table_exists(&mut conn).await {
            Ok(present) => present,
            Err(error) => {
                return finish::<Vec<LogRow>>(conn, Err(error)).map_err(|error| StepError {
                    step: Step::Probe,
                    error,
                });
            }
        };
        if !present {
            return finish(conn, Ok(Vec::new())).map_err(|error| StepError {
                step: Step::Probe,
                error,
            });
        }
        let result = log_rows(&mut conn, server_id, from, to).await;
        finish(conn, result).map_err(|error| StepError {
            step: Step::ReadBack,
            error,
        })
    }
}
