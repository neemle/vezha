//! The Postgres implementation of the cluster access port (VEZHA-35 PG2b): the three facts the access rules of the HTTP routes stand
//! on, moved out of `http/access.rs` (the helpers `get_caller_cluster_role_db`, `has_cluster_access_db`, `get_member_role_db`,
//! `cluster_hidden_from_caller_db`), where each was a statement on the in-tree pool's connection.
//!
//! | method | before (PG2a, a statement of `http/access.rs` on the request's connection) | here |
//! |---|---|---|
//! | `owner` | `SELECT c.owner_id, u.id, u.blocked_at, u.deleted_at, u.platform_paused, u.is_admin FROM clusters c LEFT JOIN app_users u ON u.id = c.owner_id WHERE c.id = $1` | the same join in the DSL (`LEFT JOIN`: an owner with no account row is read as `Missing`, as before), classified by the domain's `OwnerState::classify` |
//! | `member_role` | `SELECT role FROM cluster_members WHERE cluster_id = $1 AND user_id = $2` | the same statement, the first row of the primary key |
//! | `holds_grant` | `SELECT 1 FROM cluster_access_grants WHERE cluster_id = $1 AND user_id = $2`, an undefined-table error answered as "no grant" | the same statement, the same answer |
//!
//! One connection per port call, a read in no transaction (the helpers read through the request's own connection before; the
//! repositories' pool carries the statement bound of the composition root, so no read waits for ever behind a table lock: PG2a QA F-1).
//! The repository shares the pool of the process with the other repositories of the crate (`PgRepositories`): ONE pool.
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
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::{ClusterAccess, ClusterOwner, RepoError as PortError};
use vezha_domain::access::{OwnerStanding, OwnerState};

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

/// The cluster access facts on Postgres.
#[derive(Clone)]
pub struct PgClusterAccess {
    pool: PgPool,
}

impl PgClusterAccess {
    /// The repository over `pool` (the pool is cheap to clone and shared with whatever else uses it: a process builds ONE, see
    /// [`crate::PgRepositories`], and has no constructor here that builds another).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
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
}

/// What the join reads of the owner's account: its id (NULL when the join found no row), the two marks, the pause and the stored
/// platform-admin flag (NULL, as the id, when there is no account; a NULL flag reads as false, as it did).
type OwnerRow = (
    Uuid,
    Option<Uuid>,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
    Option<bool>,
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
            app_users::is_admin.nullable(),
        ))
        .first(conn)
        .await
        .optional()?;
    let Some((owner, account, deleted_at, blocked_at, paused, is_admin)) = row else {
        return Ok(None);
    };
    let deleted_at = deleted_at.map(to_timestamp).transpose()?;
    let blocked_at = blocked_at.map(to_timestamp).transpose()?;
    Ok(Some(ClusterOwner {
        id: owner,
        standing: OwnerStanding {
            state: OwnerState::classify(
                account.is_some(),
                deleted_at,
                blocked_at,
                paused.unwrap_or(false),
            ),
            is_admin: is_admin.unwrap_or(false),
        },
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
