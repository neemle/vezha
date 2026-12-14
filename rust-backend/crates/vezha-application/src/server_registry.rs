//! The server registry port (VEZHA-29 S-RAW-7): the rows of `servers` the administration of a cluster reads and writes, behind ONE port.
//! Before this slice `http/servers.rs` and `http/server_ops.rs` held eight statements of their own on a `tokio_postgres::Client`
//! (the list, one server, the update in two shapes, the pause, the delete's lock, its one data-modifying statement with three dependents
//! and the legacy `enrollment_otps` probe and delete); the adapter is `vezha-adapter-postgres` (`PgServerRegistry`, typed DSL), the
//! in-memory double is [`crate::testing::InMemoryServerRegistry`] and the contract suite [`crate::testing::port_contract_server_registry`]
//! runs against both.
//!
//! Classification (rulebook 201.1): Persistence, authoritative. The routes gate on the ACCESS port first (`ClusterAccess`); this port is
//! what they do after the gate. No method turns a failure into a fact: a failed read is an `Err`, never `None` or an empty list.
//!
//! | method | before (`http/servers.rs`, `http/server_ops.rs`) |
//! |---|---|
//! | [`ServerRegistry::list_by_cluster`] | `SELECT * FROM servers WHERE cluster_id = $1 ORDER BY created_at ASC` |
//! | [`ServerRegistry::get`] | `SELECT * FROM servers WHERE id = $1` (twice: `get_server`, `upgrade_agent`) |
//! | [`ServerRegistry::update`] | `UPDATE servers SET name = COALESCE($2, name), ingest_mode = COALESCE($3, ingest_mode), alias = COALESCE($4, alias) | NULL WHERE id = $1 RETURNING ..` (two statements: one that clears the alias) |
//! | [`ServerRegistry::set_platform_paused`] | `UPDATE servers SET platform_paused = $2 WHERE id = $1 RETURNING ..` |
//! | [`ServerRegistry::delete`] | in ONE transaction: the legacy-table probe and delete (best effort), `SELECT 1 FROM servers WHERE id = $1 FOR UPDATE`, and ONE statement `WITH dead_events AS (DELETE FROM incident_events ..), dead_incidents AS (DELETE FROM incidents ..), dead_otps AS (DELETE FROM otps ..) DELETE FROM servers WHERE id = $1` |
//!
//! **What the single delete statement guaranteed, and what the sequence guarantees.** The data-modifying CTE removed the events of the
//! server's incidents, the incidents, the server's `server_reconnect` code of the unified `otps` table (polymorphic: no foreign key reaches
//! it) and the server's row in ONE statement: all or nothing, one snapshot. The adapter runs the four deletes as ONE transaction, in the
//! order the dependents need (events, incidents, the code, the server) AFTER the row lock, so: all or nothing is the transaction's (any
//! failing step rolls every earlier one back, the legacy row included); the row lock is taken first, as the statement did, so a reconnect
//! mint (`FOR KEY SHARE`) that holds the row finishes before the first delete and its unified `otps` row is swept with the server, and one
//! that comes after finds no row; the one thing the single snapshot gave and the sequence does not is that an incident OPENED for this
//! server between two steps is invisible to the earlier steps: its row then makes the last delete fail on the foreign key and the whole
//! transaction roll back (a 500, nothing deleted), exactly what the statement did for an incident committed after its snapshot.
//!
//! Rules every implementation keeps (the contract suite pins them):
//!
//! * `list_by_cluster` answers the servers of ONE cluster, oldest `created_at` first (the order among servers created in one instant is
//!   not a promise, as before); an unknown cluster is an empty list;
//! * `update` changes only what is given: no name keeps the name, no ingest mode keeps the mode, [`AliasChange::Keep`] keeps the alias,
//!   [`AliasChange::Clear`] stores NULL; it answers the row as it stands afterwards, `None` for an unknown server, and the statement runs
//!   (and fires the row's triggers) even when nothing is given;
//! * `set_platform_paused` stores the flag and answers the row, `None` for an unknown server;
//! * `delete` removes the server, its incidents with their events and its `server_reconnect` code; an unknown server is `Ok` (nothing to
//!   delete: the route says 204); a failing step leaves EVERYTHING as it was; a legacy `enrollment_otps` row that blocks the server's row
//!   is removed first when that table exists, and a failure of that best-effort step is logged by the adapter and does not fail the delete.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::entities::Server;

use crate::repo::RepoError;

/// What happens to the alias of a server in an update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AliasChange {
    /// The alias is left as it is.
    Keep,
    /// The alias becomes this text.
    Set(String),
    /// The alias becomes NULL.
    Clear,
}

/// The change an update makes: `None` and [`AliasChange::Keep`] leave a field alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerUpdate {
    /// The new name.
    pub name: Option<String>,
    /// The new ingest mode (the caller has validated it).
    pub ingest_mode: Option<String>,
    /// What happens to the alias.
    pub alias: AliasChange,
}

/// The servers of the clusters.
#[async_trait]
pub trait ServerRegistry: Send + Sync {
    /// The servers of a cluster, oldest first.
    async fn list_by_cluster(&self, cluster: Uuid) -> Result<Vec<Server>, RepoError>;

    /// One server, `None` when there is none.
    async fn get(&self, server: Uuid) -> Result<Option<Server>, RepoError>;

    /// Changes a server and answers it as it stands afterwards; `None` when there is no such server.
    async fn update(
        &self,
        server: Uuid,
        update: ServerUpdate,
    ) -> Result<Option<Server>, RepoError>;

    /// Stores the platform pause of a server and answers it as it stands afterwards; `None` when there is no such server.
    async fn set_platform_paused(
        &self,
        server: Uuid,
        paused: bool,
    ) -> Result<Option<Server>, RepoError>;

    /// Deletes a server with its incidents (and their events) and its reconnect code, ALL or NOTHING.
    async fn delete(&self, server: Uuid) -> Result<(), RepoError>;
}
