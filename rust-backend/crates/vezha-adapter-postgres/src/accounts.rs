//! The Postgres implementation of the accounts port (VEZHA-29 S-RAW-11): the six statements of the backend's `http/auth_support.rs`
//! (the user lookups of every authenticated request, the OIDC provisioning upsert, the admin-flag sync, the legacy `users` /
//! `customers` read and the acceptance of pending cluster invitations), moved here with the same semantics and written in the typed
//! diesel DSL: no SQL string, no `sql_query`, no `diesel::dsl::sql`.
//!
//! | method | before (`http/auth_support.rs`, one literal each) | here |
//! |---|---|---|
//! | `by_email` (HOT: the first statement of every authenticated request) | `SELECT id, email, password, name, is_admin, created_at, license_level, license_expires_at, platform_paused, ip_mismatch_policy, blocked_at, deleted_at FROM app_users WHERE email = $1` | the same twelve columns (`Selectable`), `LIMIT 1` over the unique index of `email` |
//! | `by_id` | the same list `WHERE id = $1` | the same, by the primary key |
//! | `legacy_by_email` | `SELECT u.id, LOWER(u.email), u.password_hash, u.name, u.is_platform_admin, u.created_at, c.license_level, c.license_expires_at, c.platform_paused, 'Allow'::TEXT FROM users u JOIN customers c ON c.id = u.customer_id WHERE LOWER(u.email) = LOWER($1)`, an undefined table answered as "no such user" | the same join over two PRIVATE declarations (the tables are not in the baseline: the legacy `.NET` schema), the declared `lower`; `'Allow'` is a Rust constant; SQLSTATE `42P01` is `None` and nothing else is; two rows are an error, as `query_opt` made them |
//! | `set_admin_flag` | `UPDATE app_users SET is_admin = $2 WHERE id = $1 AND deleted_at IS NULL` | the same, `execute` |
//! | `provision` | `INSERT INTO app_users (..) VALUES (..) ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name`, retried once on SQLSTATE 23505, then `load_user_by_email` | the same upsert (`on_conflict(email).do_update()`), the same single retry, then `by_email`, on ONE connection |
//! | `accept_invitations` | ONE data-modifying CTE: `me` (the account is not blocked or deleted), `pending` (`DISTINCT ON (cluster_id)` by role rank, creation, id), `granted` (the upsert of the membership that never lowers a role), `consumed` (the delete of every grantable invitation of the e-mail) | ONE read (the account's standing is an `EXISTS` of it) when there is nothing to accept, the common sign-in; otherwise ONE transaction of four statements, see below |
//!
//! **The acceptance as four statements.** The CTE ran on ONE snapshot, so it consumed exactly the invitations it granted from and a
//! person invited between its read and its delete lost nothing. Four statements in one transaction keep that by reading the
//! invitations once (statement 1: EVERY grantable one of the e-mail, with its id, for an account in good standing) and deleting by THOSE
//! ids (statement 4), never by the e-mail again: an invitation that arrives during the unit is not in the set and stays pending. The first
//! read of a sign-in that finds nothing ends the call (no transaction, one round trip: the cost of the one statement it replaces); a read
//! that finds something opens the transaction and reads again inside it, because the unit writes from ITS read. The pick of one role per
//! cluster (highest, then oldest, then lowest id: the `DISTINCT ON` and its `ORDER BY`) is made in Rust over what statement 1 read. The upsert
//! keeps the old `CASE` in SQL (`ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = CASE WHEN role <> ALL(<the roles at or above the
//! invited one>) THEN EXCLUDED.role ELSE role END`: the old `rank(EXCLUDED.role) < rank(role)` with the invited role, a value the unit
//! knows, folded into one bound array: the same truth table, a stored role of unknown text ranks last and is replaced): it is atomic
//! against a concurrent change of the member row, which a read in Rust would not be. The
//! members are written in the order of their cluster ids, so two accepts of one person (two sign-ins at once) take their row locks in the
//! same order: the second waits for the first and finds the invitations gone (a DELETE of a row another transaction deleted is a no-op),
//! and nothing deadlocks. Two accepts of one invitation leave one membership and no invitation.
//!
//! **Pools.** The lookups (`by_email`, `by_id`) and the first read of the acceptance are on the ACCOUNT pool (`app_users` alone, never behind
//! a lock the member rows take: the class of `account_standing`), the writes (provision, the flag, the acceptance) on the FAVOURITES pool,
//! the existing class whose writes may wait for a lock (the bulkhead rule of PG2b: no writer holds a connection of a pool the sign-in reads
//! on). **The legacy read is on the FAVOURITES pool too** (VEZHA-29 S-RAW-11b, F-1 of the S-RAW-11 QA): it is a sequential scan of the legacy
//! tables (no index on `lower(users.email)`), held for as long as it runs, and it sat on the pool every request's lookup and standing read
//! share: four first sign-ins in flight moved the lookup's p95 from 6.8 to 181 ms. It has a server-side bound of its own
//! ([`LEGACY_READ_STATEMENT_BOUND`]). No pool is added to a process.
//!
//! **Bounds.** Every call is held to the pool's client-side statement bound ([`within_statement_bound`], S-RAW-13c: a statement into a black
//! hole inside the 5 s verify window of its connection waited unboundedly, F-8 of the S-RAW-11 QA); a call that is not answered is
//! `Unavailable::Unanswered` and its connection is thrown away.
//!
//! **Fail closed.** No method turns a failure into an answer: the lookups return the error, `None` is a row that is not there. The one
//! absence-by-error is the legacy read's `42P01`, which the old code meant (a deployment that never had the legacy tables). A failed
//! acceptance is the caller's to log (the sign-in goes on), as the SQLSTATE only: it carries no value.

use async_trait::async_trait;
use diesel::dsl::{case_when, exists};
use diesel::pg::data_types::PgTimestamp;
use diesel::pg::sql_state;
use diesel::prelude::*;
use diesel::result::Error as DieselError;
use diesel::upsert::excluded;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time};
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::accounts::{
    AcceptFailure, Accounts, Granted, ProvisionError, ProvisionStep,
};
use vezha_domain::datetime::{self, Timestamp};
use vezha_domain::entities::User;

use crate::call::{FirstRow, checkout, finish, within_statement_bound};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::lower_text;
use crate::pool::{Conn, PgPool};
use crate::schema::{app_users, cluster_invitations, cluster_members};
use crate::tx::{TxOptions, set_local_timeouts};

mod legacy {
    diesel::table! {
        /// The legacy `users` table of the `.NET` application (not in the baseline: see the module comment), with the columns the
        /// sign-in reads.
        users (id) {
            id -> Uuid,
            customer_id -> Uuid,
            email -> Text,
            password_hash -> Text,
            name -> Text,
            is_platform_admin -> Bool,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        /// The legacy `customers` table: the licence level, its expiry and the pause of the platform.
        customers (id) {
            id -> Uuid,
            license_level -> Text,
            license_expires_at -> Nullable<Timestamptz>,
            platform_paused -> Bool,
        }
    }

    diesel::joinable!(users -> customers (customer_id));
    diesel::allow_tables_to_appear_in_same_query!(users, customers);
}

/// The accounts on Postgres.
#[derive(Clone)]
pub struct PgAccounts {
    /// The ACCOUNT pool: the lookups.
    read_pool: PgPool,
    /// The FAVOURITES pool: the writes and the legacy read.
    write_pool: PgPool,
    /// The server-side bound of the legacy read ([`LEGACY_READ_STATEMENT_BOUND`]).
    legacy_bound: std::time::Duration,
}

impl PgAccounts {
    /// The repository over its two pools (shared with whatever else uses them: a process builds its pools once, see
    /// [`crate::PgRepositories`]; there is no constructor here that builds a pool of its own).
    pub fn new(read_pool: PgPool, write_pool: PgPool) -> Self {
        Self {
            read_pool,
            write_pool,
            legacy_bound: LEGACY_READ_STATEMENT_BOUND,
        }
    }

    /// The legacy read with another server-side bound (the tests make a statement that outlasts it without waiting five seconds).
    #[doc(hidden)]
    #[must_use]
    pub fn with_legacy_read_bound(mut self, bound: std::time::Duration) -> Self {
        self.legacy_bound = bound;
        self
    }
}

/// An `app_users` row, the twelve columns in the order of the table.
#[derive(Queryable, Selectable)]
#[diesel(table_name = app_users)]
struct AccountRow {
    id: Uuid,
    email: String,
    password: String,
    name: String,
    is_admin: bool,
    created_at: OffsetDateTime,
    license_level: String,
    license_expires_at: Option<OffsetDateTime>,
    platform_paused: bool,
    ip_mismatch_policy: String,
    /// the two instants a sign-in reads as "set or not": read as the WIRE value (see [`lenient`])
    blocked_at: Option<PgTimestamp>,
    deleted_at: Option<PgTimestamp>,
}

fn opt_ts(at: Option<OffsetDateTime>) -> Result<Option<Timestamp>, RepoError> {
    at.map(to_timestamp).transpose()
}

impl AccountRow {
    fn into_user(self) -> Result<User, RepoError> {
        Ok(User {
            id: self.id,
            email: self.email,
            password: self.password,
            name: self.name,
            is_admin: self.is_admin,
            created_at: to_timestamp(self.created_at)?,
            license_level: self.license_level,
            license_expires_at: opt_ts(self.license_expires_at)?,
            platform_paused: self.platform_paused,
            ip_mismatch_policy: self.ip_mismatch_policy,
            blocked_at: lenient(self.blocked_at),
            deleted_at: lenient(self.deleted_at),
        })
    }
}

/// The instant of `blocked_at` / `deleted_at`, read the way the old `row.try_get(..).ok().flatten()` read it: a value that is not an instant
/// of the domain (`infinity`, `-infinity`, a year the types do not hold) is NOT an error and NOT a refusal of the row: it is `None`, "not
/// set". **This is the old code's behaviour, kept as it was by the move (a refactor changes no answer), and it is a finding, not a
/// decision**: a tombstone written as `deleted_at = 'infinity'` is read here as a live account, and only the standing read of the access
/// port (a separate, fail-closed statement that errors on it) refuses the cluster routes for it; the platform-admin routes do not ask it
/// (`rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-11`, for the owner).
fn lenient(at: Option<PgTimestamp>) -> Option<Timestamp> {
    let PgTimestamp(micros) = at?;
    if micros == i64::MAX || micros == i64::MIN {
        return None;
    }
    let epoch = PrimitiveDateTime::new(
        Date::from_calendar_date(2000, Month::January, 1).ok()?,
        Time::MIDNIGHT,
    );
    let instant = epoch.checked_add(Duration::microseconds(micros))?;
    to_timestamp(instant.assume_utc()).ok()
}

fn instant(at: Timestamp) -> Result<OffsetDateTime, RepoError> {
    OffsetDateTime::from_unix_timestamp(datetime::unix_secs(at))
        .ok()
        .and_then(|t| t.replace_nanosecond(datetime::subsec_nanos(at)).ok())
        .ok_or_else(|| RepoError::Internal("a timestamp outside the supported range".into()))
}

// ---------------------------------------------------------------------------------------------------------------------
// the statements
// ---------------------------------------------------------------------------------------------------------------------

/// The statement of [`Accounts::by_email`] (a macro, for the plan tests: see [`by_email_statement`]).
macro_rules! by_email_query {
    ($email:expr) => {{
        let email: &str = $email;
        app_users::table
            .filter(app_users::email.eq(email))
            .select(AccountRow::as_select())
            .limit(1)
    }};
}

/// The statement of [`Accounts::by_id`].
macro_rules! by_id_query {
    ($id:expr) => {{
        let id: Uuid = $id;
        app_users::table
            .filter(app_users::id.eq(id))
            .select(AccountRow::as_select())
            .limit(1)
    }};
}

/// The statement of [`Accounts::by_email`] as text with its bound values (for the plan comparison with the old text).
#[doc(hidden)]
pub fn by_email_statement(email: &str) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&by_email_query!(email)).to_string()
}

/// The statement of [`Accounts::by_id`] as text with its bound values.
#[doc(hidden)]
pub fn by_id_statement(id: Uuid) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&by_id_query!(id)).to_string()
}

async fn by_email(conn: &mut Conn, email: &str) -> Result<Option<User>, RepoError> {
    by_email_query!(email)
        .first_row::<AccountRow>(conn)
        .await
        .optional()?
        .map(AccountRow::into_user)
        .transpose()
}

async fn by_id(conn: &mut Conn, id: Uuid) -> Result<Option<User>, RepoError> {
    by_id_query!(id)
        .first_row::<AccountRow>(conn)
        .await
        .optional()?
        .map(AccountRow::into_user)
        .transpose()
}

type LegacyRow = (
    Uuid,
    Option<String>,
    String,
    String,
    bool,
    OffsetDateTime,
    String,
    Option<OffsetDateTime>,
    bool,
);

/// The server-side bound of the legacy read, `statement_timeout` of its transaction (VEZHA-29 S-RAW-11b, F-1 of the S-RAW-11 QA). The read is
/// a join over `lower(users.email)`, which the legacy schema does not index: a sequential scan (121 to 152 ms over 300,000 legacy users, QA
/// lab), and it runs on the FAVOURITES pool beside the writes since the same slice. Five seconds is two orders of magnitude over a scan of a
/// legacy table of the size a deployment can have, and a third of the pool's 15 s: a legacy table so large that the scan does not end here
/// fails the sign-in (a 500, fail closed, as every failed read) instead of holding one of the favourites pool's connections for the pool's
/// whole bound.
const LEGACY_READ_STATEMENT_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

async fn legacy_by_email(
    conn: &mut Conn,
    email: &str,
    bound: std::time::Duration,
) -> Result<Option<User>, RepoError> {
    use legacy::{customers, users};
    // ONE transaction so that the bound is the server's (`SET LOCAL`): it holds when this future is dropped. An undefined table fails in the
    // parse and ends the transaction with the error, which rolls back and is answered as "no such user" below, as before.
    let rows = match conn
        .transaction::<Vec<LegacyRow>, DieselError, _>(async |tx: &mut AsyncPgConnection| {
            set_local_timeouts(
                tx,
                TxOptions {
                    statement_timeout: bound,
                    ..TxOptions::default()
                },
            )
            .await
            .map_err(|_| DieselError::BrokenTransactionManager)?;
            users::table
                .inner_join(customers::table)
                .filter(lower_text(users::email.nullable()).eq(lower_text(Some(email))))
                .select((
                    users::id,
                    lower_text(users::email.nullable()),
                    users::password_hash,
                    users::name,
                    users::is_platform_admin,
                    users::created_at,
                    customers::license_level,
                    customers::license_expires_at,
                    customers::platform_paused,
                ))
                // two rows are an error, as `query_opt` made them: one more than a person can be is enough to know
                .limit(2)
                .load::<LegacyRow>(tx)
                .await
        })
        .await
    {
        Ok(rows) => rows,
        // a deployment that never had the legacy tables: the statement failed in the parse, nothing ran and the connection is as it was
        Err(DieselError::DatabaseError(_, info))
            if info.sqlstate() == Some(sql_state::UNDEFINED_TABLE) =>
        {
            return Ok(None);
        }
        Err(other) => return Err(other.into()),
    };
    if rows.len() > 1 {
        return Err(RepoError::Internal(
            "the legacy users table holds more than one user for the e-mail".into(),
        ));
    }
    rows.into_iter()
        .next()
        .map(
            |(id, email, password_hash, name, admin, created_at, level, expires, paused)| {
                Ok(User {
                    id,
                    email: email.unwrap_or_default(),
                    password: password_hash,
                    name,
                    is_admin: admin,
                    created_at: to_timestamp(created_at)?,
                    license_level: level,
                    license_expires_at: opt_ts(expires)?,
                    platform_paused: paused,
                    ip_mismatch_policy: "Allow".to_string(),
                    blocked_at: None,
                    deleted_at: None,
                })
            },
        )
        .transpose()
}

async fn set_admin_flag(conn: &mut Conn, id: Uuid, is_admin: bool) -> Result<(), RepoError> {
    // a deleted row is a tombstone: the request is refused by the standing check that follows, and a token must not rewrite what it
    // leaves behind
    diesel::update(
        app_users::table
            .filter(app_users::id.eq(id))
            .filter(app_users::deleted_at.is_null()),
    )
    .set(app_users::is_admin.eq(is_admin))
    .execute(conn)
    .await?;
    Ok(())
}

/// The provisioning upsert. The statement arbitrates the `email` index only; two first requests of one new person share the id (the
/// token's `sub`), so the loser of a race that passed the check together with the winner fails on the primary key (23505). The winner's
/// row is committed by then: the same statement again finds it by e-mail and updates the name.
async fn upsert(conn: &mut Conn, user: &User) -> Result<usize, RepoError> {
    Ok(diesel::insert_into(app_users::table)
        .values((
            app_users::id.eq(user.id),
            app_users::email.eq(&user.email),
            app_users::password.eq(&user.password),
            app_users::name.eq(&user.name),
            app_users::is_admin.eq(user.is_admin),
            app_users::created_at.eq(instant(user.created_at)?),
            app_users::license_level.eq(&user.license_level),
            app_users::license_expires_at.eq(user.license_expires_at.map(instant).transpose()?),
            app_users::platform_paused.eq(user.platform_paused),
            app_users::ip_mismatch_policy.eq(&user.ip_mismatch_policy),
        ))
        .on_conflict(app_users::email)
        .do_update()
        .set(app_users::name.eq(excluded(app_users::name)))
        .execute(conn)
        .await?)
}

/// The rank of a role, the lower the higher (Owner 1, Admin 2, Manager 3, Viewer 4, any other text 9): the order the old statement's
/// `CASE` spelled twice.
fn rank(role: &str) -> i32 {
    match role {
        "Owner" => 1,
        "Admin" => 2,
        "Manager" => 3,
        "Viewer" => 4,
        _ => 9,
    }
}

/// The roles that rank AT or ABOVE `role`: the ones an invitation to `role` must not replace. The old statement compared
/// `rank(EXCLUDED.role) < rank(role)` in SQL; the invited role is a value the unit knows, so the comparison is "the stored role is none of
/// these": the same truth table (a stored role of unknown text ranks 9 and is replaced by any invited one), as ONE bound array.
fn at_or_above(role: &str) -> Vec<&'static str> {
    ["Owner", "Admin", "Manager", "Viewer"]
        .into_iter()
        .filter(|candidate| rank(candidate) <= rank(role))
        .collect()
}

/// The roles an invitation may grant: no invitation makes an owner.
const GRANTABLE: [&str; 3] = ["Admin", "Manager", "Viewer"];
/// Every grantable invitation of the e-mail, in any case, FOR an account that is neither blocked nor deleted (the guard `me` of the old
/// statement, as an `EXISTS` of the same read: an account that is not there, or not in good standing, reads no invitation, which is
/// "nothing to grant, nothing to consume"): what the unit grants from and what it consumes.
macro_rules! pending_query {
    ($user:expr, $email:expr) => {{
        let user: Uuid = $user;
        let email: &str = $email;
        cluster_invitations::table
            .filter(lower_text(cluster_invitations::email.nullable()).eq(lower_text(Some(email))))
            .filter(cluster_invitations::role.eq_any(GRANTABLE))
            .filter(exists(
                app_users::table
                    .filter(app_users::id.eq(user))
                    .filter(app_users::blocked_at.is_null())
                    .filter(app_users::deleted_at.is_null()),
            ))
            .select((
                cluster_invitations::id,
                cluster_invitations::cluster_id,
                cluster_invitations::role,
                cluster_invitations::created_at,
            ))
            .order((
                cluster_invitations::cluster_id.asc(),
                cluster_invitations::id.asc(),
            ))
    }};
}

type Pending = (Uuid, Uuid, String, OffsetDateTime);

/// The acceptance (see the module comment). The common sign-in has NOTHING to accept (the overwhelmingly common case: the person was never
/// invited, or the invitations were taken at an earlier sign-in): that is ONE read on the READ pool and no transaction, as cheap as the one
/// statement it replaces. Only when the read finds something does the unit open a transaction on the WRITE pool, read AGAIN inside it
/// (the read of the unit is the one the writes are made from: a concurrent acceptance may have consumed what the first read saw), write the
/// memberships and delete the invitations it read.
async fn something_to_accept(
    conn: &mut Conn,
    user: Uuid,
    email: &str,
) -> Result<bool, DieselError> {
    let first: Vec<Pending> = pending_query!(user, email).load(conn).await?;
    Ok(!first.is_empty())
}

/// The unit itself (the transaction, on a connection of the WRITE pool).
async fn accept(conn: &mut Conn, user: Uuid, email: &str) -> Result<Vec<Granted>, DieselError> {
    conn.transaction::<Vec<Granted>, DieselError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default())
            .await
            .map_err(|_| DieselError::BrokenTransactionManager)?;
        // 1. what the unit grants from and consumes (the guard `me` is part of the read)
        let read: Vec<Pending> = pending_query!(user, email).load(tx).await?;
        if read.is_empty() {
            return Ok(Vec::new());
        }
        // 2. one per cluster: the highest role, then the oldest, then the lowest id (`DISTINCT ON (cluster_id) .. ORDER BY cluster_id,
        // CASE role .., created_at, id`); `read` is ordered by cluster, so the picks come out in the order of the cluster ids
        let mut picks: Vec<&Pending> = Vec::new();
        for invitation in &read {
            match picks.last_mut() {
                Some(held) if held.1 == invitation.1 => {
                    if (rank(&invitation.2), invitation.3, invitation.0)
                        < (rank(&held.2), held.3, held.0)
                    {
                        *held = invitation;
                    }
                }
                _ => picks.push(invitation),
            }
        }
        // 3. the memberships: a role that is there is replaced only by a higher one
        let mut granted = Vec::with_capacity(picks.len());
        for (_, cluster, role, _) in picks {
            let rows = diesel::insert_into(cluster_members::table)
                .values((
                    cluster_members::cluster_id.eq(*cluster),
                    cluster_members::user_id.eq(user),
                    cluster_members::role.eq(role),
                ))
                .on_conflict((cluster_members::cluster_id, cluster_members::user_id))
                .do_update()
                .set(
                    cluster_members::role.eq(case_when(
                        cluster_members::role.ne_all(at_or_above(role)),
                        excluded(cluster_members::role),
                    )
                    .otherwise(cluster_members::role)),
                )
                .returning((cluster_members::cluster_id, cluster_members::role))
                .get_results::<(Uuid, String)>(tx)
                .await?;
            granted.extend(
                rows.into_iter()
                    .map(|(cluster_id, role)| Granted { cluster_id, role }),
            );
        }
        // 4. exactly the invitations the unit READ
        let ids: Vec<Uuid> = read.iter().map(|(id, ..)| *id).collect();
        diesel::delete(cluster_invitations::table.filter(cluster_invitations::id.eq_any(&ids)))
            .execute(tx)
            .await?;
        Ok(granted)
    })
    .await
}

/// The SQLSTATE of a failed statement, for the one log line that may name it (never a message, never a value).
fn sqlstate_of(error: &DieselError) -> Option<String> {
    match error {
        DieselError::DatabaseError(_, info) => info.sqlstate().map(|s| s.as_str().to_string()),
        _ => None,
    }
}

#[async_trait]
impl Accounts for PgAccounts {
    async fn by_email(&self, email: &str) -> Result<Option<User>, PortError> {
        let mut conn = checkout(&self.read_pool).await?;
        // VEZHA-29 S-RAW-11b (F-8 of the S-RAW-11 QA): the statement's ANSWER is waited for at the pool's statement bound, not unboundedly:
        // inside the 5 s verify window of a connection a black hole is first met by the statement itself
        let result = within_statement_bound(&self.read_pool, by_email(&mut conn, email)).await;
        finish(conn, result)
    }

    async fn by_id(&self, id: Uuid) -> Result<Option<User>, PortError> {
        let mut conn = checkout(&self.read_pool).await?;
        let result = within_statement_bound(&self.read_pool, by_id(&mut conn, id)).await;
        finish(conn, result)
    }

    /// The legacy read is on the FAVOURITES pool, not the account pool (VEZHA-29 S-RAW-11b, F-1 of the S-RAW-11 QA): the account pool carries
    /// the lookup and the standing read of EVERY request, and this read is a sequential scan over the legacy tables of a deployment that has
    /// them, held for as long as it runs (121 to 152 ms at 300,000 legacy users; four first sign-ins at once moved the lookup's p95 from
    /// 6.8 to 181 ms, twelve the p50 from 3.9 to 547 ms). The pool of the writes is the one whose callers may wait; the first sign-in that
    /// meets it writes there next (the provisioning). The read has its own server-side bound ([`LEGACY_READ_STATEMENT_BOUND`]).
    async fn legacy_by_email(&self, email: &str) -> Result<Option<User>, PortError> {
        let mut conn = checkout(&self.write_pool).await?;
        let result = within_statement_bound(
            &self.write_pool,
            legacy_by_email(&mut conn, email, self.legacy_bound),
        )
        .await;
        finish(conn, result)
    }

    async fn set_admin_flag(&self, id: Uuid, is_admin: bool) -> Result<(), PortError> {
        let mut conn = checkout(&self.write_pool).await?;
        let result =
            within_statement_bound(&self.write_pool, set_admin_flag(&mut conn, id, is_admin)).await;
        finish(conn, result)
    }

    async fn provision(&self, user: &User) -> Result<Option<User>, ProvisionError> {
        let at = |step: ProvisionStep| move |error: PortError| ProvisionError { step, error };
        let mut conn = checkout(&self.write_pool)
            .await
            .map_err(at(ProvisionStep::Upsert))?;
        // the upsert, its one retry and the read-back are held to ONE bound together (the same statement bound the single statements have)
        let result = within_statement_bound(&self.write_pool, async {
            Ok(async {
                let mut stored = upsert(&mut conn, user).await;
                if let Err(RepoError::UniqueViolation { .. }) = &stored {
                    stored = upsert(&mut conn, user).await;
                }
                stored.map_err(|error| (ProvisionStep::Upsert, error))?;
                by_email(&mut conn, &user.email)
                    .await
                    .map_err(|error| (ProvisionStep::Load, error))
            }
            .await)
        })
        .await;
        match result {
            Ok(Ok(row)) => finish(conn, Ok(row)).map_err(at(ProvisionStep::Load)),
            Ok(Err((step, error))) => finish::<Option<User>>(conn, Err(error)).map_err(at(step)),
            // not answered within the bound: the call may still be in flight on its socket, so the connection is thrown away
            Err(error) => {
                finish::<Option<User>>(conn, Err(error)).map_err(at(ProvisionStep::Upsert))
            }
        }
    }

    async fn accept_invitations(
        &self,
        user: Uuid,
        email: &str,
    ) -> Result<Vec<Granted>, AcceptFailure> {
        // the first read, on the READ pool (the common sign-in has nothing to accept and never touches the write pool)
        let mut conn = checkout(&self.read_pool)
            .await
            .map_err(|_| AcceptFailure { sqlstate: None })?;
        // (VEZHA-29 S-RAW-11b, F-8: held to the statement bound; the SQLSTATE of a failure is kept INSIDE the bounded future, a call that is
        // not answered has none)
        let result = within_statement_bound(&self.read_pool, async {
            Ok(something_to_accept(&mut conn, user, email)
                .await
                .map_err(|error| (sqlstate_of(&error), RepoError::from(error))))
        })
        .await;
        let (outcome, sqlstate) = match result {
            Ok(Ok(found)) => (Ok(found), None),
            Ok(Err((sqlstate, error))) => (Err(error), sqlstate),
            Err(error) => (Err(error), None),
        };
        match finish(conn, outcome) {
            Ok(false) => return Ok(Vec::new()),
            Ok(true) => {}
            Err(_) => return Err(AcceptFailure { sqlstate }),
        }
        // something is pending: the unit, on the WRITE pool
        let mut conn = checkout(&self.write_pool)
            .await
            .map_err(|_| AcceptFailure { sqlstate: None })?;
        let result = within_statement_bound(&self.write_pool, async {
            Ok(accept(&mut conn, user, email)
                .await
                .map_err(|error| (sqlstate_of(&error), RepoError::from(error))))
        })
        .await;
        let (outcome, sqlstate) = match result {
            Ok(Ok(granted)) => (Ok(granted), None),
            Ok(Err((sqlstate, error))) => (Err(error), sqlstate),
            Err(error) => (Err(error), None),
        };
        match finish(conn, outcome) {
            Ok(granted) => Ok(granted),
            Err(_) => Err(AcceptFailure { sqlstate }),
        }
    }
}
