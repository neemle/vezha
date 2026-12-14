//! The platform-admin read port (VEZHA-29 S-RAW-9): everything the platform administrator's lists, the admin dashboard, the health probe,
//! the Prometheus gauges and the identity reconciliation READ from the business database (and, for the online count, from the metrics
//! database), behind ONE port. Before this slice these were 22 statements in `http/platform_admin_lists.rs` (19), `http/health_docs.rs`
//! (2) and `integration/keycloak.rs` (1), on a `tokio_postgres::Client` of the in-tree pool, two of them with a text built by `format!`
//! (the customers' filter and sort, the servers' sort); the adapter is `vezha-adapter-postgres` (`PgPlatformAdminRead`, the typed diesel DSL,
//! boxed queries and column enums where a statement is dynamic), the in-memory double is [`crate::testing::InMemoryPlatformAdminRead`] and the
//! contract suite [`crate::testing::port_contract_platform_admin_read`] runs against both.
//!
//! Classification (rulebook 201.1): Persistence, authoritative, READ-ONLY: no method writes, and a failed call is an error the caller
//! answers (the route's fixed 500, or the pool's 503), never an empty list read out of a failure. The one answer that is a number by
//! decision and not by failure is [`PlatformAdminRead::online_servers`]: the dashboard has always shown 0 when the metrics database cannot
//! be asked, and the CALLER keeps that decision (`unwrap_or(0)`): the port still reports the failure.
//!
//! Time is the DATABASE clock: the labels of a licence ("active today", "pending") and the days a licence has left are judged by the
//! database's `CURRENT_DATE` (VEZHA-180), the double judges by its injected clock.
//!
//! | method | the fact | before (a statement of ...) |
//! |---|---|---|
//! | [`PlatformAdminRead::ping`] | the database answers | `health_docs.rs`: `SELECT 1` |
//! | [`PlatformAdminRead::platform_totals`] | servers, clusters, accounts (the three gauges of `/metrics`) | `health_docs.rs`: three scalar `COUNT(*)` subselects in one statement |
//! | [`PlatformAdminRead::entity_counts`] | accounts, platform admins, clusters, servers | `platform_admin_lists.rs`: four `SELECT COUNT(*)::BIGINT` (one `WHERE is_admin = TRUE`) |
//! | [`PlatformAdminRead::servers_by_license`] | the servers by the licence level of the owner of their cluster | `platform_admin_lists.rs`: `GROUP BY COALESCE(u.license_level, 'Free')` (`license_level` is NOT NULL: the `COALESCE` was a no-op) |
//! | [`PlatformAdminRead::online_servers`] | servers with a metric sample within a window (the METRICS database) | `platform_admin_lists.rs`: `COUNT(DISTINCT server_id) .. recorded_at > NOW() - INTERVAL '120 seconds'` |
//! | [`PlatformAdminRead::list_accounts`] | every live account, oldest first | `SELECT <12 columns> FROM app_users WHERE deleted_at IS NULL ORDER BY created_at ASC` |
//! | [`PlatformAdminRead::live_accounts`] | the id and address of every live account | `keycloak.rs`: `SELECT id, email FROM app_users WHERE deleted_at IS NULL` |
//! | [`PlatformAdminRead::list_clusters`] | the clusters (of one owner, or all) with their counts | two literals of the same text (with and without `WHERE c.owner_id = $1`) |
//! | [`PlatformAdminRead::latest_incidents`] | the newest incident of each listed cluster | `SELECT DISTINCT ON (cluster_id) .. WHERE cluster_id = ANY($1) ORDER BY cluster_id, created_at DESC` |
//! | [`PlatformAdminRead::cluster_servers`] | the servers of the listed clusters and the licences of those servers | `SELECT * FROM servers ORDER BY name ASC` and the assignments read |
//! | [`PlatformAdminRead::list_servers`] | the servers (filtered by owner and cluster, in one of six orders) with the licences of the listed ones | a `format!`-built statement over `build_admin_server_where` and `AdminServerSort::order_by_sql`, and the assignments read |
//! | [`PlatformAdminRead::server_assignments`] | the licence assignments of a server, newest activation first | `concat!`-built literal with `assignment_is_pending_today!()` |
//! | [`PlatformAdminRead::count_customers`], [`PlatformAdminRead::list_customers`] | the total of the customers list and one page of it | two `format!`-built statements (count and data) with a spliced sort column, direction, deleted clause and licence join |
//! | [`PlatformAdminRead::customer_licences`] | the live licences of a customer, newest first, with the database's `is_active` label | `concat!`-built literal with `license_is_active_today!()` |
//! | [`PlatformAdminRead::geo_blocks_of`], [`PlatformAdminRead::global_geo_blocks`] | the geo blocks of a customer and the platform's, oldest first | two plain selects |
//!
//! Rules every implementation keeps (the contract suite pins them against the double and the real adapter):
//!
//! * the lists judge nothing: the licence a server HOLDS is decided by the caller from the assignment facts ([`listed_licences`], the
//!   domain's `licence_resolver::first_in_force`), the port returns the assignments newest activation first (then creation, then id) with
//!   the facts of their licence and the database's today;
//! * [`PlatformAdminRead::list_accounts`] and [`PlatformAdminRead::live_accounts`] never return a deleted account; a blocked or paused one is listed;
//! * [`PlatformAdminRead::list_clusters`] orders by cluster name; a cluster counts its servers, its alert rules and the ACTIVE licences of its
//!   OWNER (active, not paused, not cancelled, not deleted: the customer's, not the cluster's); an owner filter that matches nothing is an
//!   empty list (not an error); [`PlatformAdminRead::latest_incidents`] answers the newest incident by creation, whatever its start, and nothing
//!   for a cluster without one; [`PlatformAdminRead::cluster_servers`] answers the servers of the clusters asked for ([`ServerScope::All`]: of
//!   every cluster), by server name, with the assignments of those servers only;
//! * [`PlatformAdminRead::list_servers`] answers a server with its cluster and the cluster's owner (a server always has both), filtered by
//!   the owner of its cluster and by its cluster when given (both: both must hold), in the order of [`ServerSort`]: the primary key in its
//!   direction, then the ties ascending: the displayed name (`alias`, else `name`) for the sorts by customer and by cluster, the server
//!   name, the id; the licences are those of the LISTED servers only;
//! * [`PlatformAdminRead::count_customers`] counts every account that the filter admits (the total is not the page: a page past the end of
//!   [`PlatformAdminRead::list_customers`] is empty and the count is still the true one), the
//!   search is LITERAL text (the LIKE characters `%`, `_` and `\` mean themselves), case-insensitive, in the address OR the name; the bounds are on
//!   `created_at`, both inclusive; deleted accounts are admitted only on request; the three counts are of the account's own clusters, the servers of
//!   those clusters and the licences it holds that are not deleted (a paused or cancelled one counts); the order is the sort field in its direction;
//! * [`PlatformAdminRead::customer_licences`] never lists a deleted licence; the label `is_active_today` is "not paused, not cancelled, not deleted,
//!   started and not ended" by the store's today; [`PlatformAdminRead::server_assignments`] labels an assignment `is_pending_today` when it is
//!   not deactivated and activates after the store's today.

use std::collections::HashMap;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Day, Timestamp};
use vezha_domain::licence_resolver::{Assignment, first_in_force};

use crate::repo::RepoError;

/// The gauges of `/metrics` that count rows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlatformTotals {
    /// Rows of `servers`.
    pub servers: i64,
    /// Rows of `clusters`.
    pub clusters: i64,
    /// Rows of `app_users`, deleted accounts included.
    pub users: i64,
}

/// The row counts of the admin dashboard's snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntityCounts {
    /// Rows of `app_users`, deleted accounts included.
    pub users: i64,
    /// Rows of `app_users` with the stored platform-admin flag.
    pub admins: i64,
    /// Rows of `clusters`.
    pub clusters: i64,
    /// Rows of `servers`.
    pub servers: i64,
}

/// An account as the admin's list of users shows it (no password, no deletion mark: a deleted account is not listed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAccount {
    /// `app_users.id`.
    pub id: Uuid,
    /// The address.
    pub email: String,
    /// The display name.
    pub name: String,
    /// The STORED platform-admin flag.
    pub is_admin: bool,
    /// When the account was made.
    pub created_at: Timestamp,
    /// The level of the account's own licence column, as stored.
    pub license_level: String,
    /// When that licence ends, if it does.
    pub license_expires_at: Option<Timestamp>,
    /// The platform paused the account.
    pub platform_paused: bool,
    /// The IP mismatch policy, as stored.
    pub ip_mismatch_policy: String,
    /// When the account was blocked.
    pub blocked_at: Option<Timestamp>,
}

/// A live account as the identity reconciliation reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveAccount {
    /// `app_users.id`.
    pub id: Uuid,
    /// The address (personal data: the caller logs the domain, never the address).
    pub email: String,
}

/// A cluster of the admin's list with its counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminCluster {
    /// `clusters.id`.
    pub id: Uuid,
    /// The owner.
    pub owner_id: Uuid,
    /// The name.
    pub name: String,
    /// When it was made.
    pub created_at: Timestamp,
    /// The stored JSON text of the selected charts.
    pub selected_charts_json: Option<String>,
    /// The owner's address.
    pub owner_email: String,
    /// The owner's display name.
    pub owner_name: String,
    /// Servers of the cluster.
    pub server_count: i64,
    /// Active licences (active, not paused, not cancelled, not deleted) of the cluster's OWNER.
    pub active_license_count: i64,
    /// Alert rules of the cluster.
    pub alert_count: i64,
}

/// The newest incident of a cluster (by creation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatestIncident {
    /// Its title.
    pub title: String,
    /// When it started, if it did.
    pub started_at: Option<Timestamp>,
    /// When it ended, if it did.
    pub ended_at: Option<Timestamp>,
}

/// A server inside a cluster of the admin's list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminClusterServer {
    /// `servers.id`.
    pub id: Uuid,
    /// Its cluster.
    pub cluster_id: Uuid,
    /// Its name.
    pub name: String,
    /// What the agent reported.
    pub hostname: Option<String>,
    /// What the agent reported.
    pub os: Option<String>,
    /// The last frame of the agent.
    pub last_seen_at: Option<Timestamp>,
}

/// One licence assignment of a server with the facts of its licence, as the database holds them (see [`listed_licences`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedAssignment {
    /// The server.
    pub server_id: Uuid,
    /// The licence.
    pub license_id: Uuid,
    /// `licenses.level`, unparsed.
    pub level: String,
    /// `licenses.start_date`.
    pub start_date: Day,
    /// `licenses.end_date` (the last valid day).
    pub end_date: Day,
    /// `licenses.is_active`.
    pub is_active: bool,
    /// `licenses.paused_at IS NOT NULL`.
    pub paused: bool,
    /// `licenses.deleted_at IS NOT NULL`.
    pub deleted: bool,
    /// `server_license_assignments.activates_at`.
    pub activates_at: Day,
    /// `server_license_assignments.deactivated_at IS NOT NULL`.
    pub deactivated: bool,
}

/// The assignments of the listed servers, newest activation first for every server, with the database's today.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListedAssignments {
    /// The store's `CURRENT_DATE` of the statement; `None` when there is no assignment at all.
    pub db_date: Option<Day>,
    /// The rows, ordered by server, then `activates_at` DESC, `created_at` DESC, assignment id.
    pub rows: Vec<ListedAssignment>,
}

/// The licence a server holds in the admin's lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedLicence {
    /// `licenses.level` as stored (`Level360` and `360` are both in the data).
    pub level: String,
    /// The licence.
    pub license_id: Uuid,
    /// `licenses.end_date` minus the database's today.
    pub days_remaining: i64,
}

/// The active licence of each server that holds one (the others are absent from the map): the first assignment of each server that is in
/// force by [`first_in_force`], the predicate of the entitlement check (VEZHA-100): an assignment that has not begun, a licence that has not
/// started or has ended, or one that is paused, cancelled, deleted or deactivated is not the active licence.
pub fn listed_licences(facts: &ListedAssignments) -> HashMap<Uuid, ListedLicence> {
    let Some(db_date) = facts.db_date else {
        return HashMap::new();
    };
    let mut by_server: HashMap<Uuid, (Vec<Assignment>, Vec<Uuid>)> = HashMap::new();
    for row in &facts.rows {
        let (assignments, ids) = by_server.entry(row.server_id).or_default();
        assignments.push(Assignment {
            level: row.level.clone(),
            start_date: row.start_date,
            end_date: row.end_date,
            is_active: row.is_active,
            paused: row.paused,
            deleted: row.deleted,
            activates_at: row.activates_at,
            deactivated: row.deactivated,
        });
        ids.push(row.license_id);
    }
    by_server
        .into_iter()
        .filter_map(|(server_id, (assignments, ids))| {
            let at = first_in_force(&assignments, db_date)?;
            let held = &assignments[at];
            Some((
                server_id,
                ListedLicence {
                    level: held.level.clone(),
                    license_id: ids[at],
                    days_remaining: datetime::days_between(held.end_date, db_date),
                },
            ))
        })
        .collect()
}

/// Which servers [`PlatformAdminRead::cluster_servers`] reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerScope {
    /// Every server of the platform (the list of ALL clusters: every server has its cluster).
    All,
    /// The servers of these clusters.
    Clusters(Vec<Uuid>),
}

/// The servers inside the clusters of the admin's list, with their licences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterServers {
    /// The servers, by server name.
    pub servers: Vec<AdminClusterServer>,
    /// The assignments of those servers.
    pub assignments: ListedAssignments,
}

/// Which servers of the platform the admin's servers list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdminServerFilter {
    /// Only the servers of clusters owned by this account.
    pub owner: Option<Uuid>,
    /// Only the servers of this cluster.
    pub cluster: Option<Uuid>,
}

/// The primary key of the servers list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServerSortKey {
    /// The owner of the server's cluster, by address.
    Customer,
    /// The cluster, by name.
    Cluster,
    /// The name the table shows: the alias, else the name.
    #[default]
    Name,
}

/// The direction of a primary key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortDirection {
    /// Smallest first.
    #[default]
    Asc,
    /// Largest first.
    Desc,
}

/// One of the six orders of the servers list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServerSort {
    /// The primary key.
    pub key: ServerSortKey,
    /// Its direction (the tie breakers are always ascending).
    pub direction: SortDirection,
}

/// A server of the admin's servers list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminServer {
    /// `servers.id`.
    pub id: Uuid,
    /// Its name.
    pub name: String,
    /// Its alias.
    pub alias: Option<String>,
    /// What the agent reported.
    pub hostname: Option<String>,
    /// What the agent reported.
    pub os: Option<String>,
    /// Its cluster.
    pub cluster_id: Uuid,
    /// The cluster's name.
    pub cluster_name: String,
    /// The cluster's owner.
    pub owner_id: Uuid,
    /// The owner's address.
    pub owner_email: String,
    /// The platform paused the server.
    pub platform_paused: bool,
    /// The IP stick mode.
    pub ip_stick_mode: bool,
    /// The ingest mode, as stored.
    pub ingest_mode: String,
    /// The pinned address.
    pub pinned_ip: Option<String>,
    /// When it was made.
    pub created_at: Timestamp,
}

/// The servers list with the assignments of the listed servers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminServerList {
    /// The servers in the order asked.
    pub servers: Vec<AdminServer>,
    /// Their assignments.
    pub assignments: ListedAssignments,
}

/// A licence assignment of a server as the admin's route shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerAssignment {
    /// The assignment.
    pub id: Uuid,
    /// The server.
    pub server_id: Uuid,
    /// The licence.
    pub license_id: Uuid,
    /// From this day.
    pub activates_at: Day,
    /// Deactivated on this day.
    pub deactivated_at: Option<Day>,
    /// Not deactivated and activating after the store's today.
    pub is_pending_today: bool,
    /// The licence's level, as stored.
    pub level: String,
    /// The licence's duration.
    pub duration_months: i32,
    /// The licence's last valid day.
    pub end_date: Day,
}

/// The sort field of the customers list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CustomerSortField {
    /// The address.
    Email,
    /// The display name.
    Name,
    /// When the account was made.
    #[default]
    CreatedAt,
    /// Clusters owned.
    ClusterCount,
    /// Servers in the owned clusters.
    ServerCount,
    /// Licences held (not deleted).
    LicenseCount,
}

/// Which accounts the customers list admits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustomerFilter {
    /// Literal text to find, case-insensitively, in the address or the name (`None`: no search).
    pub search: Option<String>,
    /// Accounts created at or after this instant.
    pub from: Option<Timestamp>,
    /// Accounts created at or before this instant.
    pub to: Option<Timestamp>,
    /// Admit deleted accounts.
    pub include_deleted: bool,
}

/// One page of the customers list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomerPageQuery {
    /// The accounts the page is of.
    pub filter: CustomerFilter,
    /// The sort field.
    pub sort: CustomerSortField,
    /// Its direction.
    pub direction: SortDirection,
    /// Rows of a page.
    pub limit: i64,
    /// Rows to skip.
    pub offset: i64,
}

/// An account of the customers list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomerRow {
    /// `app_users.id`.
    pub id: Uuid,
    /// The address.
    pub email: String,
    /// The display name.
    pub name: String,
    /// The stored platform-admin flag.
    pub is_admin: bool,
    /// When the account was made.
    pub created_at: Timestamp,
    /// When it was blocked.
    pub blocked_at: Option<Timestamp>,
    /// When it was deleted.
    pub deleted_at: Option<Timestamp>,
    /// Clusters owned.
    pub cluster_count: i64,
    /// Servers in the owned clusters.
    pub server_count: i64,
    /// Licences held, deleted ones excluded.
    pub license_count: i64,
}

/// A licence of a customer as the admin's route shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomerLicence {
    /// `licenses.id`.
    pub id: Uuid,
    /// The customer.
    pub customer_id: Uuid,
    /// The level, as stored.
    pub level: String,
    /// The first valid day.
    pub start_date: Day,
    /// The duration.
    pub duration_months: i32,
    /// The last valid day.
    pub end_date: Day,
    /// When it was paused.
    pub paused_at: Option<Timestamp>,
    /// Why.
    pub pause_reason: Option<String>,
    /// The admin who issued it.
    pub created_by_user_id: Uuid,
    /// When it was issued.
    pub created_at: Timestamp,
    /// When it was cancelled.
    pub cancelled_at: Option<Timestamp>,
    /// Why.
    pub cancel_reason: Option<String>,
    /// The comment of the cancel.
    pub cancel_comment: Option<String>,
    /// Always `None` (a deleted licence is not listed); the column the response carries.
    pub deleted_at: Option<Timestamp>,
    /// Not paused, cancelled or deleted, started and not ended, by the store's today.
    pub is_active_today: bool,
}

/// A geo block of a customer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminGeoBlock {
    /// `geo_blocks.id`.
    pub id: Uuid,
    /// The customer.
    pub customer_id: Uuid,
    /// `Country` or `Continent`.
    pub level: String,
    /// The code.
    pub code: String,
    /// When it was made.
    pub created_at: Timestamp,
}

/// A platform-wide geo block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminGlobalGeoBlock {
    /// `global_geo_blocks.id`.
    pub id: Uuid,
    /// `Country` or `Continent`.
    pub level: String,
    /// The code.
    pub code: String,
    /// What the block refuses.
    pub block_type: String,
    /// When it was made.
    pub created_at: Timestamp,
}

/// What the platform administrator's lists read.
#[async_trait]
pub trait PlatformAdminRead: Send + Sync {
    /// The database answers a trivial statement.
    async fn ping(&self) -> Result<(), RepoError>;

    /// The three row counts of the Prometheus gauges.
    async fn platform_totals(&self) -> Result<PlatformTotals, RepoError>;

    /// The row counts of the admin dashboard's snapshot.
    async fn entity_counts(&self) -> Result<EntityCounts, RepoError>;

    /// For every licence level held by an OWNER of a cluster that has servers: the number of servers (one entry per level, in no order).
    async fn servers_by_license(&self) -> Result<Vec<(String, i64)>, RepoError>;

    /// Servers with a metric sample in the last `within_secs` seconds, counted on the METRICS database; `Ok(0)` when the process has no
    /// metrics database; an error when it has one and cannot ask it.
    async fn online_servers(&self, within_secs: u32) -> Result<i64, RepoError>;

    /// Every live account, oldest first.
    async fn list_accounts(&self) -> Result<Vec<AdminAccount>, RepoError>;

    /// The id and address of every live account.
    async fn live_accounts(&self) -> Result<Vec<LiveAccount>, RepoError>;

    /// The clusters (of `owner`, or all of them) with their counts, by name.
    async fn list_clusters(&self, owner: Option<Uuid>) -> Result<Vec<AdminCluster>, RepoError>;

    /// The newest incident of each of `clusters` that has one (by creation); a cluster with none is absent.
    async fn latest_incidents(
        &self,
        clusters: &[Uuid],
    ) -> Result<HashMap<Uuid, LatestIncident>, RepoError>;

    /// The servers in `scope`, by server name, with their assignments.
    async fn cluster_servers(&self, scope: ServerScope) -> Result<ClusterServers, RepoError>;

    /// The servers `filter` admits, in the order of `sort`, with their assignments.
    async fn list_servers(
        &self,
        filter: AdminServerFilter,
        sort: ServerSort,
    ) -> Result<AdminServerList, RepoError>;

    /// The assignments of `server`, newest activation first.
    async fn server_assignments(&self, server: Uuid) -> Result<Vec<ServerAssignment>, RepoError>;

    /// How many accounts `filter` admits (the total of the customers list, whatever the page).
    async fn count_customers(&self, filter: &CustomerFilter) -> Result<i64, RepoError>;

    /// One page of the customers list.
    async fn list_customers(
        &self,
        query: &CustomerPageQuery,
    ) -> Result<Vec<CustomerRow>, RepoError>;

    /// The licences of `customer` that are not deleted, newest first.
    async fn customer_licences(&self, customer: Uuid) -> Result<Vec<CustomerLicence>, RepoError>;

    /// The geo blocks of `customer`, oldest first.
    async fn geo_blocks_of(&self, customer: Uuid) -> Result<Vec<AdminGeoBlock>, RepoError>;

    /// The platform's geo blocks, oldest first.
    async fn global_geo_blocks(&self) -> Result<Vec<AdminGlobalGeoBlock>, RepoError>;
}
