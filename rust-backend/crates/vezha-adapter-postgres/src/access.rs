//! The Postgres implementation of the cluster access port (VEZHA-35 PG2b): the three facts the access rules of the HTTP routes stand
//! on, moved out of `http/access.rs` (the helpers `get_caller_cluster_role_db`, `has_cluster_access_db`, `get_member_role_db`,
//! `cluster_hidden_from_caller_db`), where each was a statement on the in-tree pool's connection.
//!
//! | method | before (PG2a, a statement of `http/access.rs` on the request's connection) | here |
//! |---|---|---|
//! | `owner` | `SELECT c.owner_id, u.id, u.blocked_at, u.deleted_at, u.platform_paused, u.is_admin FROM clusters c LEFT JOIN app_users u ON u.id = c.owner_id WHERE c.id = $1` | the same join in the DSL (`LEFT JOIN`: an owner with no account row is read as `Missing`, as before), classified by the domain's `OwnerState::classify` |
//! | `member_role` | `SELECT role FROM cluster_members WHERE cluster_id = $1 AND user_id = $2` | the same statement, the first row of the primary key |
//! | `holds_grant` | `SELECT 1 FROM cluster_access_grants WHERE cluster_id = $1 AND user_id = $2`, an undefined-table error answered as "no grant" | the same statement, the same answer |
//! | `server_cluster` (PG2c-1) | `SELECT cluster_id FROM servers WHERE id = $1` (`lookup_server_cluster`) and `SELECT s.cluster_id, c.owner_id FROM servers s JOIN clusters c ON c.id = s.cluster_id WHERE s.id = $1` (`require_server_cluster_admin_db`) | the first statement, by the primary key; the join is gone (the foreign key `servers.cluster_id -> clusters(id)` makes every server have its cluster row, and `owner_id` was never read) |
//! | `account_standing` (PG2c-3) | `SELECT u.id AS owner_row_id, u.blocked_at, u.deleted_at, u.platform_paused, u.is_admin FROM app_users u WHERE u.id = $1` (`owner_standing::read_user`, on a connection of the in-tree pool) | the row by its primary key in the DSL (the presence column is not needed: a returned row is a present account), classified by the domain's `OwnerState::classify`; the stored `is_admin` travels with it |
//!
//! One connection per port call, a read in no transaction (the helpers read through the request's own connection before; the
//! repositories' pool carries the statement bound of the composition root, so no read waits for ever behind a table lock: PG2a QA F-1).
//! The repository shares the DIRECTORY pool with the cluster directory (`PgRepositories`, PG2c-1: the favourites have a pool of their own); nothing on it writes.
//!
//! **The legacy grants table.** `cluster_access_grants` belongs to the legacy `.NET` schema; the baseline of this application does not
//! create it, so a deployment that never had it must be answered, not failed: the table is declared PRIVATELY here (the two columns the
//! statement reads: `schema.rs` is compared with the baseline column for column and the baseline has no such table), and the statement
//! that names it is run as it was: a failure whose SQLSTATE is `42P01` (undefined table) is "nobody holds a grant". A prepared
//! statement that failed to prepare is not cached by the driver, so a table created later is seen by the next call.

use async_trait::async_trait;
use diesel::pg::sql_state;
use diesel::prelude::*;
use diesel::result::Error as DieselError;
use diesel_async::RunQueryDsl;
use time::{Date, OffsetDateTime};
use uuid::Uuid;
use vezha_application::{ClusterAccess, ClusterOwner, RepoError as PortError};
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::datetime::Day;
use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::LicenceFacts;

use crate::call::{checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::pool::{Conn, PgPool};
use crate::schema::{app_users, cluster_members, clusters};

mod legacy {
    diesel::table! {
        /// The legacy grants table, with the two columns the access repository reads (not in the baseline: see the module
        /// comment).
        cluster_access_grants (cluster_id, user_id) {
            cluster_id -> Uuid,
            user_id -> Uuid,
        }
    }
}

pub(crate) mod servers_read {
    diesel::table! {
        /// The servers table, with the three columns the access repository reads: the server, the cluster it belongs to (PG2c-1) and the
        /// platform's pause (PG2c-2). The table IS in the baseline, with more columns than these (`schema.rs` declares only the
        /// tables whose every column a repository uses, and compares them all with the baseline): the db test `access_contract` of
        /// this crate reads `information_schema` and pins that these three exist with these types.
        servers (id) {
            id -> Uuid,
            cluster_id -> Uuid,
            platform_paused -> Bool,
        }
    }
}

/// The licence tables, with the columns the licence reads of the access repository need (PG2c-2). Both are in the baseline with more
/// columns (`BUSINESS_SCHEMA_SQL`: `licenses` has the customer, the duration, the cancel and pause texts and the creator; the
/// assignments have nothing else): declared PRIVATELY like `servers_read`, pinned by `access_contract` against `information_schema`.
mod licences_read {
    diesel::table! {
        /// A licence: the customer it was issued to, its level (free text), the first and last valid day, the active flag (a cancel
        /// clears it) and the two marks.
        licenses (id) {
            id -> Uuid,
            customer_id -> Uuid,
            level -> Text,
            start_date -> Date,
            end_date -> Date,
            paused_at -> Nullable<Timestamptz>,
            is_active -> Bool,
            deleted_at -> Nullable<Timestamptz>,
        }
    }

    diesel::table! {
        /// The assignment of a licence to a server: from the day it activates, until it is deactivated.
        server_license_assignments (id) {
            id -> Uuid,
            server_id -> Uuid,
            license_id -> Uuid,
            activates_at -> Date,
            deactivated_at -> Nullable<Date>,
            created_at -> Timestamptz,
        }
    }
}

/// The joins of the private tables above and of `schema::clusters` (the `joinable!` and `allow_tables_to_appear_in_same_query!` macros
/// name tables by identifier, so the tables are brought into scope here).
mod joins {
    use super::licences_read::{licenses, server_license_assignments};
    use super::servers_read::servers;
    use crate::schema::clusters;

    diesel::joinable!(server_license_assignments -> licenses (license_id));
    diesel::joinable!(servers -> clusters (cluster_id));
    diesel::allow_tables_to_appear_in_same_query!(
        licenses,
        server_license_assignments,
        servers,
        clusters
    );
}

/// The cluster access facts on Postgres.
#[derive(Clone)]
pub struct PgClusterAccess {
    pool: PgPool,
    /// The pool of the account standing alone (VEZHA-35 PG2c-4, the F-4 of the PG2c-3 QA), or the same as `pool` when none was given.
    account_pool: PgPool,
}

impl PgClusterAccess {
    /// The repository over `pool` (the pool is cheap to clone and shared with whatever else uses it: a process builds the directory pool once, see
    /// [`crate::PgRepositories`], and has no constructor here that builds another). The account standing is read on the same pool
    /// until [`with_account_pool`](Self::with_account_pool) gives it one of its own.
    pub fn new(pool: PgPool) -> Self {
        Self {
            account_pool: pool.clone(),
            pool,
        }
    }

    /// The same repository with the account standing (`ClusterAccess::account_standing`: the first read of every authenticated request,
    /// of the sign-in family and of the session watchdog's tick) on `account_pool`, a small pool of its own with its own single-flight
    /// connect and its own hold-off (VEZHA-35 PG2c-4, F-4 of the PG2c-3 QA): a lock on the member rows (an `ACCESS EXCLUSIVE` held by a
    /// migration or an operator) fills the directory pool with gate reads that wait for it, and the account read, which touches
    /// `app_users` alone and never waits for that lock, must not queue behind them, nor be refused by the hold-off a failed connect of
    /// THAT pool arms. [`crate::PgRepositories`] builds both.
    #[must_use]
    pub fn with_account_pool(mut self, account_pool: PgPool) -> Self {
        self.account_pool = account_pool;
        self
    }
}

#[async_trait]
impl ClusterAccess for PgClusterAccess {
    async fn owner(&self, cluster: Uuid) -> Result<Option<ClusterOwner>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = owner_of(&mut conn, cluster).await;
        finish(conn, result)
    }

    async fn member_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = role_of(&mut conn, cluster, user).await;
        finish(conn, result)
    }

    async fn holds_grant(&self, cluster: Uuid, user: Uuid) -> Result<bool, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = grant_of(&mut conn, cluster, user).await;
        finish(conn, result)
    }

    async fn server_cluster(&self, server: Uuid) -> Result<Option<Uuid>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = cluster_of_server(&mut conn, server).await;
        finish(conn, result)
    }

    async fn server_paused(&self, server: Uuid) -> Result<Option<bool>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = pause_of_server(&mut conn, server).await;
        finish(conn, result)
    }

    async fn server_licences(&self, server: Uuid) -> Result<Option<LicenceFacts>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = licences_of_server(&mut conn, server).await;
        finish(conn, result)
    }

    async fn licence_of_server_owner(
        &self,
        server: Uuid,
        licence: Uuid,
    ) -> Result<Option<bool>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = licence_owner_of_server(&mut conn, server, licence).await;
        finish(conn, result)
    }

    async fn account_standing(&self, user: Uuid) -> Result<Option<OwnerStanding>, PortError> {
        let mut conn = checkout(&self.account_pool).await?;
        let result = account_of(&mut conn, user).await;
        finish(conn, result)
    }
}

/// What the statement reads of an account: the marks (`deleted_at`, `blocked_at`, `platform_paused`) and the stored platform-admin flag.
/// The row exists when it is returned at all, so there is no presence column to read (the LEFT JOIN of `owner_of` needs one).
type AccountRow = (Option<OffsetDateTime>, Option<OffsetDateTime>, bool, bool);

/// `SELECT u.blocked_at, u.deleted_at, u.platform_paused, u.is_admin FROM app_users u WHERE u.id = $1` (`owner_standing::read_user`): the
/// row by its primary key, classified by the domain's one rule. No row is `None` (the caller says what a missing account means); a
/// timestamp outside the supported range is an `Internal` failure, never a guessed standing (the old statement panicked on it).
async fn account_of(conn: &mut Conn, user: Uuid) -> Result<Option<OwnerStanding>, RepoError> {
    let row: Option<AccountRow> = app_users::table
        .find(user)
        .select((
            app_users::deleted_at,
            app_users::blocked_at,
            app_users::platform_paused,
            app_users::is_admin,
        ))
        .first(conn)
        .await
        .optional()?;
    let Some((deleted_at, blocked_at, paused, is_admin)) = row else {
        return Ok(None);
    };
    let deleted_at = deleted_at.map(to_timestamp).transpose()?;
    let blocked_at = blocked_at.map(to_timestamp).transpose()?;
    Ok(Some(OwnerStanding {
        state: OwnerState::classify(true, deleted_at, blocked_at, paused),
        is_admin,
    }))
}

/// `SELECT platform_paused FROM servers WHERE id = $1`: the flag of the row, `None` for no row. A NULL cannot occur (the column is NOT
/// NULL); a driver failure is an error, never "not paused".
async fn pause_of_server(conn: &mut Conn, server: Uuid) -> Result<Option<bool>, RepoError> {
    use servers_read::servers;
    Ok(servers::table
        .find(server)
        .select(servers::platform_paused)
        .first::<bool>(conn)
        .await
        .optional()?)
}

/// What one row of the licence statement is: the database's today, the licence's level, first and last valid day, active flag,
/// paused and deleted marks, and the assignment's activation day and deactivated mark.
type LicenceRow = (Date, String, Date, Date, bool, bool, bool, Date, bool);

/// The statement of `load_licence_facts` (`grpc_modes/policy.rs`), in the DSL: ALL the assignments of the server, newest activation first,
/// then the assignment made later first, then by id, each with its licence, and the database's own `CURRENT_DATE` in every row (the
/// date the licence is judged by is the database's: VEZHA-180). No row is no facts. A date the domain cannot hold (a year beyond its
/// range) is an `Internal` failure, never a clamped date: a licence judged by a wrong day is a wrong gate.
pub(crate) async fn licences_of_server(
    conn: &mut Conn,
    server: Uuid,
) -> Result<Option<LicenceFacts>, RepoError> {
    use licences_read::{licenses, server_license_assignments as assignments};
    let rows: Vec<LicenceRow> = assignments::table
        .inner_join(licenses::table)
        .filter(assignments::server_id.eq(server))
        .order((
            assignments::activates_at.desc(),
            assignments::created_at.desc(),
            assignments::id.asc(),
        ))
        .select((
            diesel::dsl::today,
            licenses::level,
            licenses::start_date,
            licenses::end_date,
            licenses::is_active,
            licenses::paused_at.is_not_null(),
            licenses::deleted_at.is_not_null(),
            assignments::activates_at,
            assignments::deactivated_at.is_not_null(),
        ))
        .load(conn)
        .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let judged_on = day(first.0)?;
    let assignments = rows
        .into_iter()
        .map(
            |(_, level, start, end, is_active, paused, deleted, activates_at, deactivated)| {
                Ok(Assignment {
                    level,
                    start_date: day(start)?,
                    end_date: day(end)?,
                    is_active,
                    paused,
                    deleted,
                    activates_at: day(activates_at)?,
                    deactivated,
                })
            },
        )
        .collect::<Result<Vec<_>, RepoError>>()?;
    Ok(Some(LicenceFacts {
        judged_on,
        assignments,
    }))
}

fn day(date: Date) -> Result<Day, RepoError> {
    Day::from_date(date)
        .ok_or_else(|| RepoError::Internal("a date outside the supported range".into()))
}

/// `SELECT l.customer_id = c.owner_id FROM licenses l JOIN servers s ON s.id = $2 JOIN clusters c ON c.id = s.cluster_id WHERE l.id = $1`.
/// No row (the licence or the server is not there) is `None`.
async fn licence_owner_of_server(
    conn: &mut Conn,
    server: Uuid,
    licence: Uuid,
) -> Result<Option<bool>, RepoError> {
    use licences_read::licenses;
    use servers_read::servers;
    Ok(licenses::table
        .inner_join(servers::table.on(servers::id.eq(server)))
        .inner_join(clusters::table.on(clusters::id.eq(servers::cluster_id)))
        .filter(licenses::id.eq(licence))
        .select(licenses::customer_id.eq(clusters::owner_id))
        .first::<bool>(conn)
        .await
        .optional()?)
}

async fn cluster_of_server(conn: &mut Conn, server: Uuid) -> Result<Option<Uuid>, RepoError> {
    use servers_read::servers;
    Ok(servers::table
        .find(server)
        .select(servers::cluster_id)
        .first::<Uuid>(conn)
        .await
        .optional()?)
}

/// What the join reads of the owner's account: its id (NULL when the join found no row), the two marks and the pause (NULL, as the id,
/// when there is no account; a NULL pause reads as false, as it did). The stored platform-admin flag is not read (PG2c-1, PG2b QA F-8:
/// nothing consumed it).
type OwnerRow = (
    Uuid,
    Option<Uuid>,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
    Option<bool>,
);

async fn owner_of(conn: &mut Conn, cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
    let row: Option<OwnerRow> = clusters::table
        .left_join(app_users::table.on(app_users::id.eq(clusters::owner_id)))
        .filter(clusters::id.eq(cluster))
        .select((
            clusters::owner_id,
            app_users::id.nullable(),
            app_users::deleted_at.nullable(),
            app_users::blocked_at.nullable(),
            app_users::platform_paused.nullable(),
        ))
        .first(conn)
        .await
        .optional()?;
    let Some((owner, account, deleted_at, blocked_at, paused)) = row else {
        return Ok(None);
    };
    let deleted_at = deleted_at.map(to_timestamp).transpose()?;
    let blocked_at = blocked_at.map(to_timestamp).transpose()?;
    Ok(Some(ClusterOwner {
        id: owner,
        state: OwnerState::classify(
            account.is_some(),
            deleted_at,
            blocked_at,
            paused.unwrap_or(false),
        ),
    }))
}

async fn role_of(conn: &mut Conn, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError> {
    Ok(cluster_members::table
        .find((cluster, user))
        .select(cluster_members::role)
        .first::<String>(conn)
        .await
        .optional()?)
}

async fn grant_of(conn: &mut Conn, cluster: Uuid, user: Uuid) -> Result<bool, RepoError> {
    use legacy::cluster_access_grants as grants;
    match grants::table
        .find((cluster, user))
        .select(grants::cluster_id)
        .first::<Uuid>(conn)
        .await
        .optional()
    {
        Ok(found) => Ok(found.is_some()),
        // a deployment that never had the legacy table: nobody holds a grant (the statement failed in the parse, nothing ran and
        // the connection is as it was)
        Err(DieselError::DatabaseError(_, info))
            if info.sqlstate() == Some(sql_state::UNDEFINED_TABLE) =>
        {
            Ok(false)
        }
        Err(other) => Err(other.into()),
    }
}
