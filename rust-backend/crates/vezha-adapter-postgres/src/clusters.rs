//! The Postgres implementation of the cluster directory port (VEZHA-35 PG2a): the owner of a cluster, moved out of the favourites
//! repository (`PgProcessFavorites::cluster_owner`, PG1) where it was a read of another aggregate.
//!
//! | method | before (PG1, on the favourites repository) | here |
//! |---|---|---|
//! | `owner` | `clusters.find(id).select(owner_id)`, `optional` | the same statement: `SELECT owner_id FROM clusters WHERE id = $1`, one column of one row by the primary key, so a row whose optional columns are NULL is read like any other |
//!
//! One connection per port call, a read in no transaction (the favourites routes asked for it the same way before the move: no
//! `lock_timeout`, so a statement waits behind a table lock exactly as it always did). The repository shares the pool of the process
//! with the access port (`PgRepositories`: the DIRECTORY pool; the favourites have a pool of their own, PG2c-1), not one per repository.

use async_trait::async_trait;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;
use vezha_application::{ClusterDirectory, RepoError as PortError};

use crate::call::{checkout, finish};
use crate::error::RepoError;
use crate::pool::{Conn, PgPool};
use crate::schema::clusters;

/// The clusters on Postgres.
#[derive(Clone)]
pub struct PgClusterDirectory {
    pool: PgPool,
}

impl PgClusterDirectory {
    /// The repository over `pool` (the pool is cheap to clone and shared with whatever else uses it: a process builds the directory pool once, see
    /// [`crate::PgRepositories`], and has no constructor here that builds another).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ClusterDirectory for PgClusterDirectory {
    async fn owner(&self, cluster: Uuid) -> Result<Option<Uuid>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = owner_of(&mut conn, cluster).await;
        finish(conn, result)
    }
}

async fn owner_of(conn: &mut Conn, cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
    Ok(clusters::table
        .find(cluster)
        .select(clusters::owner_id)
        .first::<Uuid>(conn)
        .await
        .optional()?)
}
