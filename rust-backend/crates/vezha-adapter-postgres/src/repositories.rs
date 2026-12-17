//! The repositories of a process on TWO pools (VEZHA-35 PG2c-1, the bulkhead of PG2b QA F-1): every repository of this crate that a
//! process uses is built here, so the connections a process holds for its repositories are bounded by the sizes of two pools, not by
//! one per repository.
//!
//! | pool | repositories | why |
//! |---|---|---|
//! | the **directory pool** | [`PgClusterDirectory`], [`PgClusterAccess`] | the READS every cluster route asks before it does anything: the owner, the member row, the grant. No repository on this pool writes, so nothing on it waits for a table lock |
//! | the **favourites pool** | [`PgProcessFavorites`] | a repository whose WRITES can wait for a lock (a migration, a `CREATE INDEX`, a backup tool) and so hold a connection for the whole `lock_timeout` |
//!
//! PG2a put every repository on ONE pool of four, and PG2b made the access read of every cluster route one of its users: a lock on
//! `process_favorites` with retrying writers then held the four connections, and every route answered one request per 5 to 10 s (the
//! PG2b QA measured it, section 6; prototype ISO3 is this layout: the members list stayed at 43 ms for a 22 s lock). The rule from
//! here: **a repository whose writes can wait for a lock gets a pool of its own; the access reads and the lookups stay on a pool no
//! writer can hold.** An access-only pool (ISO1) does nothing, because the owner lookup of every route is the directory's: the
//! bulkhead has to cut the WRITERS off.
//!
//! The composition root asks for [`PgRepositories`] and hands each repository to the application as its port; it never builds a pool
//! of its own for a repository, and the sizes and bounds are its policy (`REPOSITORY_POOL_MAX_SIZE` of 8 and `FAVORITES_POOL_MAX_SIZE` of
//! 2; since PG2c-1b the directory pool, which only reads, also carries a `lock_timeout` and a 2 s acquire bound, see `PgConfig::lock_timeout`).
//! Every call of every repository takes ONE connection and gives it back before it returns (`call::checkout`, `call::finish`): a gate that
//! makes several calls holds one connection at a time, never two, which is what the sizes are counted on. A slice that
//! adds a repository adds a field here and one line in [`PgRepositories::new`], on the pool its writes allow.

use std::sync::Arc;

use vezha_application::{ChannelRegistry, SecretCipher};

use crate::access::PgClusterAccess;
use crate::accounts::PgAccounts;
use crate::agent_runtime::PgAgentRuntime;
use crate::audit_log::PgAuditLog;
use crate::channels::PgChannels;
use crate::clusters::PgClusterDirectory;
use crate::config::PgConfig;
use crate::error::RepoError;
use crate::favorites::PgProcessFavorites;
use crate::licences::PgLicences;
use crate::mail_guard::PgMailGuard;
use crate::mcp_store::PgMcpStore;
use crate::personal_channels::PgPersonalChannels;
use crate::platform_admin_read::PgPlatformAdminRead;
use crate::policy::PgNotificationPolicy;
use crate::pool::PgPool;
use crate::server_registry::PgServerRegistry;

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
    /// The notification policy store (VEZHA-208 S9b: the policy, the state of the alerts as rows, the outbox), on the
    /// same pool: its writes wait for the same locks. Nothing calls it yet; when the evaluator is wired the pool's size
    /// is to be accounted again (a commit per telemetry message that changes an alert).
    pub policy: PgNotificationPolicy,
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
            policy: PgNotificationPolicy::new(pool.clone()),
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

/// The audit log (VEZHA-29 S-RAW-13b, QF-2 of the S-RAW-13 QA) on a pool of ITS OWN: the audit write is the hottest write of the platform
/// (one row per mutating request and per typed line of a terminal session; the in-tree pool of ten carried 1,000 to 1,500 a second and
/// the favourites class of two connections about 300) and it WRITES, so by the rule of the bulkhead above it gets a pool no read of
/// another repository waits on; and the favourites pool, which it shared in S-RAW-13, carries the MCP store's writes, which a burst of
/// audit rows would have queued. A type of its own, like [`PgNotificationRepositories`], so that the constructors of [`PgRepositories`]
/// keep their signatures and a process that writes no audit row builds no pool for it. The size is the composition root's policy
/// (`AUDIT_POOL_MAX_SIZE` of the backend, measured in `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-13b`).
///
/// **The cluster audit READ shares this pool, behind a gate (VEZHA-29 S-RAW-13c, QF-5 of the S-RAW-13b QA).** Eight slow pages held all
/// eight connections and starved the writes; the pages now pass a gate of [`crate::DEFAULT_PAGE_CONCURRENCY`] places (the backend's
/// `AUDIT_PAGE_CONCURRENCY`) before they take a connection, so a page crowd holds at most that many of them. The alternative, the pages on
/// the DIRECTORY pool (`PgAuditLog::with_read_pool`), was measured and not taken: it moves the starvation to the access reads of every
/// cluster route (`rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-13c`).
#[derive(Clone)]
pub struct PgAuditRepositories {
    /// The audit log: the write of every audit row and the cluster audit read.
    pub audit: PgAuditLog,
    pool: PgPool,
}

impl PgAuditRepositories {
    /// The audit repositories over `pool` (the audit pool: not the directory pool, not the favourites pool).
    pub fn new(pool: PgPool) -> Self {
        Self {
            audit: PgAuditLog::new(pool.clone()),
            pool,
        }
    }

    /// The audit repositories on a NEW pool built from `config`, with its first connection open.
    pub async fn connect(config: &PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::connect(config).await?))
    }

    /// The audit repositories on a new pool built from `config` WITHOUT dialling: the first call connects and the pool grows on demand up
    /// to its configuration's size.
    pub fn lazy(config: &PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::build(config)?))
    }

    /// The audit pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

/// The connections the agent runtime's pool needs (VEZHA-29 S-RAW-7b, which re-sized the 4 of S-RAW-7): the hello, the policy refresh of every
/// live stream (4 port calls, 5 statements, per stream per 30 s) and the bounded `last_seen_at` refresh. The sizes are the composition root's policy; this is
/// the number the accounting of `rust-backend/TESTING.md` (`## VEZHA-29 S-RAW-7b`) counts, measured with the 30 s policy refresh of every
/// stream and a restart of the whole fleet at 5,000 and 10,000 connected agents: four was too small for 10,000 agents (policy-cycle p95
/// 39 ms against 6 ms at ten), six holds the old pool's figures at 10,000 and serves a restart of 5,000.
pub const AGENT_POOL_MAX_SIZE: usize = 6;

/// The agent runtime (VEZHA-29 S-RAW-7) on a pool of ITS OWN. The agent side is the busiest reader and writer of the platform (every hello
/// reads the policy, the licence, the geo blocks and the mismatch policy and writes the row; every live stream does the same every 30 s;
/// every stream refreshes `servers.last_seen_at` at most every 30 s), and it must neither queue behind the access reads of a cluster route
/// (the directory pool: a reconnect storm of 5 000 agents would turn the UI away) nor hold the favourites pool, whose writes may wait for
/// a lock. A type of its own, like [`PgNotificationRepositories`], so that the constructors of [`PgRepositories`] keep their signatures and
/// a process that serves no agent builds no pool for it.
#[derive(Clone)]
pub struct PgAgentRepositories {
    /// The agent runtime.
    pub runtime: PgAgentRuntime,
    pool: PgPool,
}

impl PgAgentRepositories {
    /// The agent repositories over `pool` (the agent pool: not the directory pool, not the favourites pool).
    pub fn new(pool: PgPool) -> Self {
        Self {
            runtime: PgAgentRuntime::new(pool.clone()),
            pool,
        }
    }

    /// The agent repositories on a NEW pool built from `config` (size [`AGENT_POOL_MAX_SIZE`] by the composition root's policy), with its
    /// first connection open.
    pub async fn connect(config: &PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::connect(config).await?))
    }

    /// The agent repositories on a new pool built from `config` WITHOUT dialling.
    pub fn lazy(config: &PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::build(config)?))
    }

    /// The agent pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

/// Every repository of the crate, on three pools (VEZHA-35 PG2c-4: the account standing has a small pool of its own, F-4 of the PG2c-3 QA).
#[derive(Clone)]
pub struct PgRepositories {
    /// The process favourites, on the favourites pool.
    pub favorites: PgProcessFavorites,
    /// The clusters, on the directory pool.
    pub clusters: PgClusterDirectory,
    /// The facts the access rules of the routes read: the owner and its standing, the member rows, the legacy grants, on the
    /// directory pool, with the clusters; the ACCOUNT standing (`account_standing`) on the account pool.
    pub access: PgClusterAccess,
    /// The MCP store (VEZHA-29 S-RAW-3): the tokens, grants, settings and audit rows of the MCP module, on the FAVOURITES pool: it WRITES
    /// (the mint holds an advisory lock for its unit, the audit rows of the calls are inserts, a Hello writes the capabilities), so by the
    /// rule above it must not share the directory pool the cluster routes read through; the favourites pool is the existing class whose
    /// writes may wait for a lock. No connection is added to a process.
    pub mcp: PgMcpStore,
    /// The legacy per-user Email / Telegram channels (VEZHA-29 S-RAW-12): the channel writes, the verification codes and their counters, the
    /// Telegram link tokens, the dead letters. On the FAVOURITES pool: every call WRITES, and a write can wait for a lock (the create unit
    /// waits for the user's advisory lock, a counter row is locked by the senders of one address); the notification pool is the alert
    /// DELIVERY path's (a flood of verification requests must not hold its two connections) and it is built by the business API alone,
    /// while the notification worker, which records the dead letters and redeems the link tokens, builds only the favourites class. No
    /// connection is added to a process.
    pub personal_channels: PgPersonalChannels,
    /// The database side of the verification-mail limits (VEZHA-29 S-RAW-12), on the favourites pool for the same reason: its writes are
    /// locks on a counter row (the global day total is ONE row every send takes).
    pub mail_guard: PgMailGuard,
    /// What the platform administrator's lists, the admin dashboard, the health probe, the Prometheus gauges and the identity
    /// reconciliation read (VEZHA-29 S-RAW-9), on the DIRECTORY pool: it only READS (no writer holds a connection of this pool, and the
    /// pool's `lock_timeout` ends a read that waits for a migration's lock), and it is the existing class of the reads the routes make. The
    /// online count is on the METRICS database: the composition root gives it a small pool of its own
    /// ([`PgPlatformAdminRead::with_metrics_pool`]) when the process has one.
    pub admin_read: PgPlatformAdminRead,
    /// The server registry (VEZHA-29 S-RAW-7): the servers of the clusters. Its READS are on the directory pool (the access reads every cluster route
    /// makes), its WRITES (update, pause, delete: a row lock a reconnect mint waits on) on the favourites pool.
    pub servers: PgServerRegistry,
    /// The accounts (VEZHA-29 S-RAW-11): the user lookups of EVERY authenticated request on the ACCOUNT pool (`app_users` alone, the class of
    /// `account_standing`: no writer holds a connection of it), the legacy identity read (VEZHA-29 S-RAW-11b: a sequential scan of the legacy
    /// tables, it must not hold a connection of the pool every request reads on), the provisioning upsert, the admin-flag sync and the
    /// acceptance of pending invitations on the FAVOURITES pool (reads and writes that may wait). No pool is added to a process; the ACCOUNT
    /// pool grew because the lookup of every request joined the standing read on it (D9, measured: `rust-backend/TESTING.md`,
    /// `## VEZHA-29 S-RAW-11` section 5 and `## VEZHA-29 S-RAW-11b`).
    pub accounts: PgAccounts,
    /// The licences (VEZHA-29 S-RAW-11): the lifecycle of a licence and its assignments, on the FAVOURITES pool (the writes take advisory
    /// locks and rows an attach, a cancel and a server delete also take). No connection is added to a process.
    pub licences: PgLicences,
    directory_pool: PgPool,
    favorites_pool: PgPool,
    account_pool: PgPool,
}

impl PgRepositories {
    /// The repositories over the three pools: the clusters and the access reads over a clone of `directory_pool`, the account standing
    /// over `account_pool` (a small pool of its own: the sign-in family and every authenticated request read the account FIRST, and the
    /// read touches `app_users` alone, so a lock on the member rows that fills the directory pool with waiting gate reads must not be
    /// able to turn it away; its connect and its hold-off after a failed connect are its own, the pool's), the favourites over a clone of
    /// `favorites_pool`. Pools that are one (the same [`PgPool`] twice) would be the layout of PG2a, which the tests of this crate and of
    /// the backend refuse.
    pub fn new(directory_pool: PgPool, favorites_pool: PgPool, account_pool: PgPool) -> Self {
        Self {
            favorites: PgProcessFavorites::new(favorites_pool.clone()),
            clusters: PgClusterDirectory::new(directory_pool.clone()),
            access: PgClusterAccess::new(directory_pool.clone())
                .with_account_pool(account_pool.clone()),
            mcp: PgMcpStore::new(favorites_pool.clone()),
            personal_channels: PgPersonalChannels::new(favorites_pool.clone()),
            mail_guard: PgMailGuard::new(favorites_pool.clone()),
            admin_read: PgPlatformAdminRead::new(directory_pool.clone()),
            servers: PgServerRegistry::new(directory_pool.clone(), favorites_pool.clone()),
            accounts: PgAccounts::new(account_pool.clone(), favorites_pool.clone()),
            licences: PgLicences::new(favorites_pool.clone()),
            directory_pool,
            favorites_pool,
            account_pool,
        }
    }

    /// The repositories on three NEW pools built from `directory`, `favorites` and `account`, each with its first connection open: the
    /// start of a process that cannot reach its database through them fails, with the reason.
    pub async fn connect(
        directory: &PgConfig,
        favorites: &PgConfig,
        account: &PgConfig,
    ) -> Result<Self, RepoError> {
        Ok(Self::new(
            PgPool::connect(directory).await?,
            PgPool::connect(favorites).await?,
            PgPool::connect(account).await?,
        ))
    }

    /// The repositories on three new pools WITHOUT dialling: the first call of a repository connects, and each pool grows on demand up
    /// to its configuration's size, for the repositories on it together.
    pub fn lazy(
        directory: &PgConfig,
        favorites: &PgConfig,
        account: &PgConfig,
    ) -> Result<Self, RepoError> {
        Ok(Self::new(
            PgPool::build(directory)?,
            PgPool::build(favorites)?,
            PgPool::build(account)?,
        ))
    }

    /// The pool of the cluster directory and the access port's gate reads.
    pub fn pool(&self) -> &PgPool {
        &self.directory_pool
    }

    /// The pool of the favourites.
    pub fn favorites_pool(&self) -> &PgPool {
        &self.favorites_pool
    }

    /// The pool of the account standing.
    pub fn account_pool(&self) -> &PgPool {
        &self.account_pool
    }
}
