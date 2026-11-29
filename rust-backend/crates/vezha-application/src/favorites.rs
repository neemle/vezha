//! The process favourites port (VEZHA-35 PG1, the first persistence port): what the routes
//! `GET|POST /api/clusters/{id}/process-favorites` and `DELETE .../{favorite}` read and write. The adapter is
//! `vezha-adapter-postgres`; the tables and the SQL live there and nowhere else.
//!
//! Classification (rulebook 201.1): Persistence, authoritative: a failed call is an error the caller shows, never a cache miss.
//!
//! Enumerated from the routes (`http/favorites.rs`, before the move), one method per statement group the handlers ran:
//!
//! * [`ProcessFavorites::cluster_owner`]: `SELECT owner_id FROM clusters WHERE id = $1`, the lookup every route makes first
//!   (the not-found answer and the owner the access check compares with). It belongs to the clusters port of a later
//!   slice; it is here until that port exists, so that the favourites handlers run no SQL of their own;
//! * [`ProcessFavorites::list`]: the favourites of a cluster, `ORDER BY created_at ASC`;
//! * [`ProcessFavorites::create`]: the duplicate check, the insert and its audit row (one unit: both or neither), the row
//!   as stored;
//! * [`ProcessFavorites::ownership`]: who made a favourite and in which cluster it lives (the delete route's checks);
//! * [`ProcessFavorites::delete`]: the delete and its audit row (one unit).
//!
//! The audit row is part of the write, not a second call: an adapter writes it in the same transaction, so a failed audit
//! row is a failed write and the reverse (VEZHA-106).
//!
//! Rules every implementation keeps (the contract suite `port_contract_process_favorites` pins them against the double
//! and the real adapter):
//!
//! * one favourite per `(cluster, pattern)`, the pattern compared BYTE FOR BYTE (`NGINX` and `nginx`, `x` and `x ` are
//!   different); a duplicate is [`CreateOutcome::Duplicate`], not an error, and writes no row and no audit row;
//! * the list is ordered by `created_at`, oldest first, and holds the favourites of ONE cluster;
//! * the audit row of a create carries the favourite as target, the creating user as actor, the cluster of the favourite,
//!   the client address and `{"name": <first 64 CHARACTERS of the display name>}` as detail; the delete's row has the same
//!   shape under its own action with the DELETING actor;
//! * a favourite of a cluster that is deleted goes with it.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::repo::RepoError;

/// The action text of the audit row of a create.
pub const AUDIT_CREATE_PROCESS_FAVORITE: &str = "CreateProcessFavorite";
/// The action text of the audit row of a delete.
pub const AUDIT_DELETE_PROCESS_FAVORITE: &str = "DeleteProcessFavorite";
/// The resource type of both audit rows.
pub const AUDIT_RESOURCE_PROCESS_FAVORITE: &str = "ProcessFavorite";
/// How many characters of the display name the audit detail keeps.
pub const AUDIT_NAME_CHARACTERS: usize = 64;

/// A stored favourite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessFavorite {
    /// The favourite.
    pub id: Uuid,
    /// The user who made it.
    pub user_id: Uuid,
    /// The cluster it belongs to.
    pub cluster_id: Uuid,
    /// The command-line pattern (free text, no length limit).
    pub cmdline_pattern: String,
    /// The name shown to the users.
    pub display_name: String,
    /// When the row was stored (the database's clock).
    pub created_at: Timestamp,
}

/// A favourite to store: the id comes from the caller (the port has no random source).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewProcessFavorite {
    /// The id of the new favourite.
    pub id: Uuid,
    /// The creating user (also the actor of the audit row).
    pub user_id: Uuid,
    /// The cluster.
    pub cluster_id: Uuid,
    /// The command-line pattern.
    pub cmdline_pattern: String,
    /// The display name.
    pub display_name: String,
}

/// Who made a favourite and where it lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FavoriteOwnership {
    /// The creating user.
    pub user_id: Uuid,
    /// The cluster of the favourite.
    pub cluster_id: Uuid,
}

/// The answer of [`ProcessFavorites::create`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateOutcome {
    /// The favourite was stored (and its audit row written); the row as stored.
    Created(ProcessFavorite),
    /// The cluster already has a favourite with this pattern: nothing was written.
    Duplicate,
}

/// The process favourites of the clusters.
#[async_trait]
pub trait ProcessFavorites: Send + Sync {
    /// The owner of `cluster`; `None` when there is no such cluster.
    async fn cluster_owner(&self, cluster: Uuid) -> Result<Option<Uuid>, RepoError>;

    /// The favourites of `cluster`, oldest first; empty for a cluster without any or without existing.
    async fn list(&self, cluster: Uuid) -> Result<Vec<ProcessFavorite>, RepoError>;

    /// Stores `new` and writes the audit row of the create with `client_ip` (`None`: the request has no address, the audit row
    /// has a NULL `ip`) (one unit), unless the cluster already has the
    /// pattern ([`CreateOutcome::Duplicate`]: a sequential duplicate and the loser of a concurrent pair alike). A cluster or
    /// a user that does not exist is [`RepoError::Reference`] and nothing is written.
    async fn create(
        &self,
        new: NewProcessFavorite,
        client_ip: Option<&str>,
    ) -> Result<CreateOutcome, RepoError>;

    /// The maker and the cluster of `favorite`; `None` when there is no such favourite.
    async fn ownership(&self, favorite: Uuid) -> Result<Option<FavoriteOwnership>, RepoError>;

    /// Deletes `favorite` and writes the audit row of the delete for `actor` with `client_ip` (one unit); `true` when a
    /// row was deleted, `false` (and nothing written) when there was none (a delete that lost a race is not an error).
    async fn delete(
        &self,
        favorite: Uuid,
        actor: Uuid,
        client_ip: Option<&str>,
    ) -> Result<bool, RepoError>;
}
