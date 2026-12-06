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
//! | [`ClusterAccess::server_paused`] (PG2c-2) | has the platform paused the server | `SELECT platform_paused FROM servers WHERE id = $1` (`require_remote_session_allowed`) |
//! | [`ClusterAccess::server_licences`] (PG2c-2) | the licence assignments of a server and the database's date | the statement of `load_licence_facts` (`server_license_assignments JOIN licenses`, `CURRENT_DATE`), behind the Total gates, the tunnels' gate and the watchdog's tick |
//! | [`ClusterAccess::licence_of_server_owner`] (PG2c-2) | is the licence the customer's of the cluster the server is in | `SELECT l.customer_id = c.owner_id FROM licenses l JOIN servers s ON s.id = $2 JOIN clusters c ON c.id = s.cluster_id WHERE l.id = $1` (`require_license_of_cluster_owner_db`) |
//! | [`ClusterAccess::account_standing`] (PG2c-3) | the standing of an account (deleted, blocked, paused, live) and its STORED platform-admin flag | `SELECT <standing columns> FROM app_users u WHERE u.id = $1` (`owner_standing::read_user`: the read behind every authenticated request, the session watchdog's tick and four routes of the platform admin) |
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
//!   for a server that is not there, and a server goes with its cluster;
//! * [`ClusterAccess::server_paused`] reads the flag as it is now (a pause and an unpause are seen by the next call), `None` for a
//!   server that is not there; a failed read is an error, NEVER "not paused" (a gate that read a failure as "not paused" would open a
//!   session on a paused server);
//! * [`ClusterAccess::server_licences`] reads ALL the assignments of the server, newest activation first (`activates_at`, then the
//!   creation instant, then the id), each with the facts of its licence (level as stored, the dates, active, paused, deleted) and the
//!   mark of a deactivated assignment, and the database's own today: it judges nothing (a paused, expired or deleted licence is in
//!   the facts, the domain decides what counts); a server with no assignment, and a server that is not there, hold `None`; a licence
//!   that is deleted is still read (the mark says so); a failed read is an error, NEVER "no licence" (that is the 403 "Free" of a
//!   licensed server);
//! * [`ClusterAccess::licence_of_server_owner`] compares the licence's customer with the CURRENT maker of the server's cluster (a
//!   cluster that changed hands is seen by the next call), `Some(false)` for another customer's licence, `None` when the licence or
//!   the server is not there, and an error for a failed read (never `Some(true)`);
//! * [`ClusterAccess::account_standing`] reads the account as it is NOW (a block, a delete, a pause and their undoing are seen by the
//!   next call: nothing is remembered), classifies its marks by the domain's one rule (deleted before blocked before paused: an
//!   account that is both reads as deleted), carries the STORED `is_admin` of the same row (one statement, one snapshot), and answers
//!   `None` for an id that names no account (the caller's own rule says what a missing account means); a failed read is an error,
//!   NEVER `Active` (an account that cannot be read cannot be told from a blocked one) and never `None`.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::policy::LicenceFacts;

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

    /// Has the platform paused `server` (`servers.platform_paused`), as the row says NOW; `None` when there is no such server.
    /// VEZHA-35 PG2c-2: the first fact of the gate of the three remote-control tunnels and of the watchdog's tick of their sessions
    /// (`require_remote_session_allowed`): no session opens on a paused server.
    async fn server_paused(&self, server: Uuid) -> Result<Option<bool>, RepoError>;

    /// The licence assignments of `server` and the database's own date, as ONE statement read them (the facts
    /// [`vezha_domain::policy::decide_licence`] judges: the licence the server holds today, the highest level that counts); `None`
    /// when the server has no assignment at all (no assignment, or no such server: both hold no licence). VEZHA-35 PG2c-2: the fact
    /// every licence gate stands on (the Total gate of the forensic and integrity routes, the tunnels' gate and the watchdog's tick).
    async fn server_licences(&self, server: Uuid) -> Result<Option<LicenceFacts>, RepoError>;

    /// Is the customer of the licence `licence` the maker of the cluster `server` belongs to (`licenses.customer_id ==
    /// clusters.owner_id`)? `None` when there is no such licence or no such server (nothing to compare: the caller answers the same
    /// 404 for a licence that does not exist as for one that is someone else's). VEZHA-35 PG2c-2: the fact of the licence ownership
    /// gate of the attach (VEZHA-73).
    async fn licence_of_server_owner(
        &self,
        server: Uuid,
        licence: Uuid,
    ) -> Result<Option<bool>, RepoError>;

    /// The standing of the account `user` (deleted, blocked, paused or live) and the stored platform-admin flag of the same row, as the
    /// row says NOW; `None` when there is no such account. VEZHA-35 PG2c-3: the fact every authenticated request, the session
    /// watchdog's tick and the platform admin's peer-admin guard stand on (`read_account_standing`, `owner_standing::read_user`).
    async fn account_standing(&self, user: Uuid) -> Result<Option<OwnerStanding>, RepoError>;
}
