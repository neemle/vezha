//! The cluster directory port (VEZHA-35 PG2a): what the application asks of the `clusters` table, and nothing more than the
//! routes it has moved need TODAY. The adapter is `vezha-adapter-postgres`; the table and the SQL live there and nowhere else.
//!
//! Classification (rulebook 201.1): Persistence, authoritative: a failed call is an error the caller shows, never "there is no
//! such cluster".
//!
//! One method, [`ClusterDirectory::owner`]: `SELECT owner_id FROM clusters WHERE id = $1`, the lookup the list and the create routes make
//! first (the not-found answer, and the maker the access check compares the caller with; the delete route reads the favourite's own
//! ownership instead). It sat on the favourites port
//! (`ProcessFavorites::cluster_owner`, PG1) until a clusters port existed: a read of another aggregate has no place in the port of
//! the favourites (PG1 QA, F-12). The same statement is written out by other handlers still (`http/alerts.rs`, `http/clusters.rs`);
//! they move onto this port with their own slices, which add the methods they need.
//!
//! Rules every implementation keeps (the contract suite `port_contract_cluster_directory` pins them against the double and the real
//! adapter):
//!
//! * the owner is the user the cluster row names TODAY: a cluster that changes hands is read with its new owner on the next call,
//!   nothing is remembered;
//! * [`ClusterDirectory::server_owner`] (PG2c-2): the server's cluster and that cluster's maker TODAY, `None` for a server that is
//!   not there; the owner it names is the one [`ClusterDirectory::owner`] names for the same cluster;
//! * a cluster that does not exist (never did, or was deleted) has no owner: `Ok(None)`, not an error;
//! * the shape of the row does not matter: a cluster whose optional columns are all empty and one with all of them filled have an
//!   owner alike.

use async_trait::async_trait;
use uuid::Uuid;

use crate::repo::RepoError;

/// The cluster a server is in and the maker of that cluster (`servers.cluster_id`, `clusters.owner_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerOwner {
    /// The cluster the server row names.
    pub cluster: Uuid,
    /// The user that cluster row names as its maker.
    pub owner: Uuid,
}

/// The clusters, as far as the routes that have moved read them.
#[async_trait]
pub trait ClusterDirectory: Send + Sync {
    /// The owner of `cluster`; `None` when there is no such cluster.
    async fn owner(&self, cluster: Uuid) -> Result<Option<Uuid>, RepoError>;

    /// The cluster `server` is in and that cluster's owner, as the rows say NOW; `None` when there is no such server (VEZHA-35
    /// PG2c-2: the customer of a licence issued to a server is the owner of the server's cluster). A server that was moved to a
    /// cluster of another maker is read with the new maker on the next call, and a server goes with its cluster.
    async fn server_owner(&self, server: Uuid) -> Result<Option<ServerOwner>, RepoError>;
}
