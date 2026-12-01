//! The repositories of a process on ONE pool (VEZHA-35 PG2a): every repository of this crate that a process uses is built here, over
//! the same [`PgPool`], so the connections a process holds for its repositories are bounded by the pool's size once, not once per
//! repository (two repositories on two pools of four held up to eight, and the rule of the 70 connections counts per process).
//!
//! The composition root asks for [`PgRepositories`] and hands each repository to the application as its port; it never builds a pool
//! of its own for a repository. A slice that adds a repository adds a field here and one line in [`PgRepositories::new`].

use std::sync::Arc;

use vezha_application::{ChannelRegistry, SecretCipher};

use crate::access::PgClusterAccess;
use crate::channels::PgChannels;
use crate::clusters::PgClusterDirectory;
use crate::config::PgConfig;
use crate::error::RepoError;
use crate::favorites::PgProcessFavorites;
use crate::pool::PgPool;

/// The connections the notification pool needs: the channel writes and the delivery log (see [`PgNotificationRepositories`]). The sizes
/// are the composition root's policy; this is the number the accounting of `rust-backend/TESTING.md` (`## VEZHA-208 S7b-1`) counts.
pub const NOTIFICATION_POOL_MAX_SIZE: usize = 2;

/// The notification repositories (VEZHA-208 S7b-1), on a pool of THEIR OWN: the rule of the bulkhead (PG2b QA F-1, `rust-backend/TESTING.md`
/// `## VEZHA-35 PG2b QA and TL review`) says that a repository whose WRITES can wait for a lock gets a pool of its own, and the access
/// reads stay on a pool no writer can hold. The channel repository writes on every channel change and the delivery log writes one row for
/// EVERY delivery attempt of the platform and is pruned by a `DELETE` of up to 5000 rows: a lock or a slow prune on
/// `notification_deliveries` must not hold a connection of the directory / access pool (every cluster route reads it) nor of the
/// favourites pool. So the channel repository and the delivery log (one struct, [`PgChannels`], two ports) share ONE small pool
/// ([`NOTIFICATION_POOL_MAX_SIZE`] connections), separate from [`PgRepositories`]'s.
///
/// It is a type of its own, not a field of [`PgRepositories`], so that the constructor the backend calls today keeps its signature and a
/// process that does not wire the notification channels (every mode but the business API and the notification worker) builds no second pool.
/// The one place that builds the notification pool is here, once per constructor.
#[derive(Clone)]
pub struct PgNotificationRepositories {
    /// The channel repository and the delivery log, on the notification pool.
    pub channels: PgChannels,
    pool: PgPool,
}

impl PgNotificationRepositories {
    /// The repositories over `pool` (the notification pool: not the directory pool, not the favourites pool), splitting configs by the
    /// secret fields `registry` names and sealing them with `cipher`.
    pub fn new(
        pool: PgPool,
        registry: Arc<ChannelRegistry>,
        cipher: Arc<dyn SecretCipher>,
    ) -> Self {
        Self {
            channels: PgChannels::new(pool.clone(), registry, cipher),
            pool,
        }
    }

    /// The repositories on a NEW pool built from `config` (size [`NOTIFICATION_POOL_MAX_SIZE`] by the composition root's policy), with
    /// its first connection open.
    pub async fn connect(
        config: &PgConfig,
        registry: Arc<ChannelRegistry>,
        cipher: Arc<dyn SecretCipher>,
    ) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::connect(config).await?, registry, cipher))
    }

    /// The repositories on a new pool built from `config` WITHOUT dialling.
    pub fn lazy(
        config: &PgConfig,
        registry: Arc<ChannelRegistry>,
        cipher: Arc<dyn SecretCipher>,
    ) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::build(config)?, registry, cipher))
    }

    /// The notification pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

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
