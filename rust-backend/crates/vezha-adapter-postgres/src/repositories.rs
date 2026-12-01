//! The repositories of a process on ONE pool (VEZHA-35 PG2a): every repository of this crate that a process uses is built here, over
//! the same [`PgPool`], so the connections a process holds for its repositories are bounded by the pool's size once, not once per
//! repository (two repositories on two pools of four held up to eight, and the rule of the 70 connections counts per process).
//!
//! The composition root asks for [`PgRepositories`] and hands each repository to the application as its port; it never builds a pool
//! of its own for a repository. A slice that adds a repository adds a field here and one line in [`PgRepositories::new`].

use crate::access::PgClusterAccess;
use crate::clusters::PgClusterDirectory;
use crate::config::PgConfig;
use crate::error::RepoError;
use crate::favorites::PgProcessFavorites;
use crate::pool::PgPool;

/// Every repository of the crate, on one shared pool.
#[derive(Clone)]
pub struct PgRepositories {
    /// The process favourites.
    pub favorites: PgProcessFavorites,
    /// The clusters.
    pub clusters: PgClusterDirectory,
    /// The facts the access rules of the routes read: the owner and its standing, the member rows, the legacy grants.
    pub access: PgClusterAccess,
    pool: PgPool,
}

impl PgRepositories {
    /// The repositories over `pool` (every one of them over a clone of it: one pool).
    pub fn new(pool: PgPool) -> Self {
        Self {
            favorites: PgProcessFavorites::new(pool.clone()),
            clusters: PgClusterDirectory::new(pool.clone()),
            access: PgClusterAccess::new(pool.clone()),
            pool,
        }
    }

    /// The repositories on a NEW pool built from `config`, with its first connection open: the start of a process that cannot reach
    /// its database through it fails, with the reason.
    pub async fn connect(config: &PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::connect(config).await?))
    }

    /// The repositories on a new pool built from `config` WITHOUT dialling: the first call of any repository connects, and the pool
    /// grows on demand up to `config`'s size, for all of them together.
    pub fn lazy(config: &PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::build(config)?))
    }

    /// The pool the repositories share.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}
