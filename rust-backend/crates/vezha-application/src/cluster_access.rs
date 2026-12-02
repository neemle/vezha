//! The cluster access port (VEZHA-35 PG2b): the FACTS the access rules of the HTTP routes stand on, read from the tables that hold
//! them, and nothing more. The rules themselves (the ladder: platform admin, hidden by a deleted owner, owner, member row, grant
//! holder; which role may do what) are the backend's and the domain's; this port answers three questions of fact, one statement each,
//! so the rule can stay where it is and read its facts through a port instead of a database handle. The adapter is
//! `vezha-adapter-postgres`; the tables and the SQL live there and nowhere else.
//!
//! Classification (rulebook 201.1): Persistence, authoritative: a failed call is an error the caller shows or fails closed on, never
//! "no access" read out of a failure by this port (what a gate does with an error is the gate's decision: the request gates answer
//! the route's own error, a lookup that cannot answer is not an answer).
//!
//! | method | the fact | before PG2b (a statement of `http/access.rs`) |
//! |---|---|---|
//! | [`ClusterAccess::owner`] | the maker of the cluster and the standing of the maker's account | `SELECT c.owner_id, <standing columns> FROM clusters c LEFT JOIN app_users u ON u.id = c.owner_id WHERE c.id = $1` |
//! | [`ClusterAccess::member_role`] | the role the member row of a user in a cluster names | `SELECT role FROM cluster_members WHERE cluster_id = $1 AND user_id = $2` |
//! | [`ClusterAccess::holds_grant`] | does the user hold a row of the legacy `cluster_access_grants` table for the cluster | `SELECT 1 FROM cluster_access_grants WHERE cluster_id = $1 AND user_id = $2`, with the undefined-table answer of a deployment that never had the table |
//! | [`ClusterAccess::server_cluster`] (PG2c-1) | the cluster a server belongs to | `SELECT cluster_id FROM servers WHERE id = $1` (`lookup_server_cluster`), and the `servers JOIN clusters` of `require_server_cluster_admin_db`, which read the same column |
//!
//! Rules every implementation keeps (the contract suite `port_contract_cluster_access` pins them against the double and the real
//! adapter):
//!
//! * [`ClusterAccess::owner`] reads the cluster as it is NOW: a change of hands, a block or a delete of the maker's account is seen by
//!   the next call (nothing is remembered); a cluster that is not there has no owner (`Ok(None)`, not an error); the standing is the
//!   domain's one classification of the account's marks (deleted before blocked before paused), so it is the same for the agent side and
//!   the HTTP side;
//! * [`ClusterAccess::member_role`] returns the role text exactly as stored (it is free text: the caller ranks it, an unknown role
//!   ranks last), `None` when the user has no member row in THAT cluster; the owner has no member row (the owner is a fact of the
//!   cluster, read by [`ClusterAccess::owner`]); a member row goes with its cluster;
//! * [`ClusterAccess::holds_grant`]: the legacy grants table is OPTIONAL (a deployment that never ran the grants migration does not
//!   have it): when the table is not there nobody holds a grant, and that is not an error; when it is there the answer is the row;
//! * [`ClusterAccess::server_cluster`] reads the server row as it is now (a move to another cluster is seen by the next call), `None`
//!   for a server that is not there, and a server goes with its cluster.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::OwnerState;

use crate::repo::RepoError;

/// The maker of a cluster and the state of the maker's account (the marks of `app_users`: deleted, blocked, paused), classified by
/// [`vezha_domain::access::OwnerState::classify`]. There is no platform-admin flag of the maker here (PG2c-1, PG2b QA F-8: the port
/// carried the stored flag and nothing consumed it; the access rules read the CALLER's flag from the caller's own token, never the
/// maker's). A consumer that needs it adds a method that asks for it, with its contract line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterOwner {
    /// The user the cluster row names (`clusters.owner_id`).
    pub id: Uuid,
    /// The state of that user's account.
    pub state: OwnerState,
}

/// What the access rules of the routes read of the clusters, their members and their legacy grants.
#[async_trait]
pub trait ClusterAccess: Send + Sync {
    /// The owner of `cluster` and the standing of the owner's account; `None` when there is no such cluster.
    async fn owner(&self, cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError>;

    /// The role the member row of `user` in `cluster` names; `None` when there is no such row.
    async fn member_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError>;

    /// Does `user` hold a row of the legacy `cluster_access_grants` table for `cluster`? `false` when the table is not there.
    async fn holds_grant(&self, cluster: Uuid, user: Uuid) -> Result<bool, RepoError>;

    /// The cluster the server `server` belongs to, as the row says NOW (a server that was moved is read in its new cluster); `None`
    /// when there is no such server (never added, or deleted: a server goes with its cluster). VEZHA-35 PG2c-1: the fact the gates of
    /// every server route and of the sessions of the WebSocket tunnels ask first.
    async fn server_cluster(&self, server: Uuid) -> Result<Option<Uuid>, RepoError>;
}
