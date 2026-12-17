//! The Postgres implementation of the platform-admin read port (VEZHA-29 S-RAW-9): the 22 statements of the backend's
//! `http/platform_admin_lists.rs` (19), `http/health_docs.rs` (2) and `integration/keycloak.rs` (1), moved here with the same semantics and
//! written in the typed diesel DSL: no SQL string, no `sql_query`, no `diesel::dsl::sql`, no `format!`-built text. The two dynamic ones
//! (the customers' filter and sort, the servers' sort) are BOXED queries over typed column expressions.
//!
//! | method | before (literal, file) | here |
//! |---|---|---|
//! | `ping` | `SELECT 1` (`health_docs.rs`) | `SELECT $1` with a bound `1` (the pool's own probe, [`PgPool::health`], is the same statement) |
//! | `platform_totals` | three scalar `SELECT COUNT(*)::BIGINT FROM ..` subselects in one statement (`health_docs.rs`) | the same, `.count().single_value()` three times in one `select` |
//! | `entity_counts` | four `SELECT COUNT(*)::BIGINT FROM <table>` (one with `WHERE is_admin = TRUE`) | the four counts in ONE statement of four subselects |
//! | `servers_by_license` | `SELECT COALESCE(u.license_level, 'Free'), COUNT(s.id)::BIGINT FROM servers s JOIN clusters c .. JOIN app_users u .. GROUP BY COALESCE(u.license_level, 'Free')` | the group by is `license_level` itself (the column is NOT NULL since the baseline, so the `COALESCE` was a no-op: `tests/schema_reflection.rs` pins the column NOT NULL) |
//! | `online_servers` | `SELECT COUNT(DISTINCT server_id)::BIGINT FROM metric_samples WHERE recorded_at > NOW() - INTERVAL '120 seconds'` on the metrics database | `count(server_id).aggregate_distinct()` and `recorded_at > now - <interval>` on the metrics pool, the interval a bound `PgInterval` of the caller's window |
//! | `list_accounts` | the 12-column `SELECT .. FROM app_users WHERE deleted_at IS NULL ORDER BY created_at ASC` | the same, ten columns (the password hash and the deletion mark are never read) |
//! | `live_accounts` | `SELECT id, email FROM app_users WHERE deleted_at IS NULL` | the same |
//! | `list_clusters` | two literals of one text (with and without `WHERE c.owner_id = $1`): `clusters c JOIN app_users u` with three scalar subselect counts (servers, ACTIVE licences of the owner, alert rules), `ORDER BY c.name` | one boxed query (the owner filter is added or not), the correlated counts are `.count().single_value()` |
//! | `latest_incidents` | `SELECT DISTINCT ON (cluster_id) .. FROM incidents WHERE cluster_id = ANY($1) ORDER BY cluster_id, created_at DESC` | `distinct_on` and `eq_any` |
//! | `cluster_servers` | `SELECT * FROM servers ORDER BY name ASC` and the assignments read | the six columns the list shows (not `*`: the old read carried the identity secret of every server of the platform) and, for a list of ONE owner, only the servers of the listed clusters (`cluster_id = ANY($1)`: the old code read every server of the platform and dropped the others in Rust); the list of all clusters reads every server |
//! | `list_servers` | `format!`-built: `SELECT .. FROM servers s JOIN clusters c JOIN app_users u {where} {order_by_sql()}` (a `WHERE` of two optional `$n` conditions, six constant `ORDER BY` texts with `COALESCE(s.alias, s.name)`), and the assignments read | one boxed query, the two filters added when given, the six orders as typed `order` calls with the declared `coalesce` |
//! | assignments of listed servers | `SELECT sla.server_id, sla.license_id, CURRENT_DATE AS db_date, l.level, l.start_date, l.end_date, l.is_active, (l.paused_at IS NOT NULL), (l.deleted_at IS NOT NULL), sla.activates_at, (sla.deactivated_at IS NOT NULL) FROM server_license_assignments sla JOIN licenses l .. WHERE sla.server_id = ANY($1) ORDER BY sla.server_id, sla.activates_at DESC, sla.created_at DESC, sla.id` | the same, `CURRENT_DATE` is `diesel::dsl::today` |
//! | `server_assignments` | `concat!` of a literal and `assignment_is_pending_today!()`: `SELECT sla.id, .., (sla.deactivated_at IS NULL AND sla.activates_at > CURRENT_DATE) AS is_pending_today, l.level, l.duration_months, l.end_date FROM sla JOIN licenses l WHERE sla.server_id = $1 ORDER BY sla.activates_at DESC` | the same, the label is `is_null().and(gt(today))` |
//! | `count_customers`, `list_customers` | two `format!`-built statements (count, page): `FROM app_users u [LEFT JOIN (SELECT owner_id, COUNT(*) FROM clusters GROUP BY owner_id) cc] [.. sc] [.. lc] WHERE ($1::TEXT IS NULL OR u.email ILIKE '%' \|\| $1 \|\| '%' OR u.name ILIKE ..) AND ($2 IS NULL OR u.created_at >= $2) AND ($3 IS NULL OR .. <= $3) [AND u.deleted_at IS NULL] ORDER BY {col} {dir} LIMIT $4 OFFSET $5`, where `{license_col}` / `{license_join}` fall back to `0::BIGINT` / nothing when `to_regclass('public.licenses')` is NULL | boxed filters on `app_users` (a filter is added only when its value is given: the same set of rows as the `$n IS NULL OR` text) for the count and the page. The page is the account's columns with a typed order when the sort is one of its own (`createdAt`, `email`, `name`: ONE statement); the three counts are read from the migration-defined VIEWS `vezha_cluster_counts`, `vezha_server_counts` and `vezha_license_counts` ([`crate::views`], business migration `00000000000010`: one row per owner that has any, `GROUP BY owner` inside the view), scoped to the accounts of the page by `= ANY($1)` (the filter is pushed below the aggregate and probes the indexes of the migrations `00000000000011` to `00000000000013`), and for a sort BY a count the account table is LEFT JOINed to the view of that count (aggregated BEFORE the join, as the old derived table was) and ranked by `coalesce(count, 0)` then by id, the window taken by that one statement. **Why a view**: diesel has no derived table in `FROM`; the typed twins measured on the lab of the record lose to the old statement (the correlated subselect reads the child table once per account, the left join with `GROUP BY account` groups all 150,000 accounts after the join: +27 to +84 per cent, S-RAW-9 QA F-2, `## VEZHA-29 S-RAW-9b` section 3), the view is the shape the program's plan names for it and the planner flattens it into the old statement's plan. A deployment without the licence table counts no licences (the three counts of such an account are what a missing table counts: none) |
//! | `customer_licences` | `SELECT .. , (paused_at IS NULL AND cancelled_at IS NULL AND deleted_at IS NULL AND start_date <= CURRENT_DATE AND end_date >= CURRENT_DATE) AS is_active_today FROM licenses WHERE customer_id = $1 AND deleted_at IS NULL ORDER BY created_at DESC` after `SELECT to_regclass($1) IS NOT NULL` | the same, the label a typed boolean expression over `today`; the existence probe is the declared `to_regclass` |
//! | `geo_blocks_of`, `global_geo_blocks` | two plain selects | the same |
//!
//! **Time**: the licence labels and the days a licence has left are judged on the DATABASE's `CURRENT_DATE` (VEZHA-180), as before; the
//! windows are the database's `now()`.
//!
//! **Failures**: one connection per call, taken from the pool this repository is built on; the calls read in no transaction, one
//! statement after the other, as the routes did on the request's connection (a list and its assignments were never one snapshot).
//! A failure is the port's [`RepoError`]: the pool's refusal (a 503 at the route) or the statement's SQLSTATE (the route's fixed 500).

use std::collections::HashMap;

use async_trait::async_trait;
use diesel::dsl::{count_star, now, today};
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::sql_types::{Integer, Timestamptz};
use diesel_async::{AsyncConnection, RunQueryDsl};
use time::{Date, OffsetDateTime};
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::platform_admin_read::{
    AdminAccount, AdminCluster, AdminClusterServer, AdminGeoBlock, AdminGlobalGeoBlock,
    AdminServer, AdminServerFilter, AdminServerList, ClusterServers, CustomerFilter,
    CustomerLicence, CustomerPageQuery, CustomerRow, CustomerSortField, EntityCounts,
    LatestIncident, ListedAssignment, ListedAssignments, LiveAccount, PlatformAdminRead,
    PlatformTotals, ServerAssignment, ServerScope, ServerSort, ServerSortKey, SortDirection,
};
use vezha_domain::datetime::{self, Day, Timestamp};

use crate::call::{FirstRow, checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::{coalesce, set_config, to_regclass};
use crate::pool::{Conn, PgPool};
use crate::schema::{
    alert_rules, app_users, clusters, geo_blocks, global_geo_blocks, incidents, licenses,
    metric_samples, server_license_assignments, servers,
};
use crate::views::{vezha_cluster_counts, vezha_license_counts, vezha_server_counts};

/// The database's clock as a `timestamptz` (`now()` is a `timestamp` in diesel's own typing: see the MCP store).
macro_rules! clock {
    () => {
        now.into_sql::<Timestamptz>()
    };
}

/// How many of the PLATFORM-WIDE reads (the clusters list, the servers list, the servers of the clusters list: their work grows with the
/// platform, not with a page) may hold a connection at once (VEZHA-29 S-RAW-9b, F-4 of the S-RAW-9 QA). They run on the DIRECTORY pool (8
/// connections in production, 3 s acquire bound) that every tenant's access check and the health probe also use: the QA measured eight
/// lists of all clusters holding all eight connections for their whole run and `/api/health` answering 503 after its 3 s bound. With the
/// indexes of the migrations 11 to 14 a list of 20,000 clusters takes 1.2 s (26 s for one owner's 1,538 and more than 150 s for all
/// before), which is still all eight connections for 1.2 s at the lab's size and proportionally more on a bigger platform: two of them hold
/// at most two connections, six stay for the rest of the process. A caller that finds both places taken WAITS for one (holding no
/// connection) for [`WIDE_READ_WAIT`] and then gets the retryable 503 of an unavailable pool.
pub const WIDE_READS_AT_ONCE: usize = 2;

/// How long a platform-wide read waits for one of its [`WIDE_READS_AT_ONCE`] places: the directory pool's own acquire bound.
pub const WIDE_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// The platform-admin reads on Postgres.
#[derive(Clone)]
pub struct PgPlatformAdminRead {
    pool: PgPool,
    /// The pool of the METRICS database (`online_servers`); `None` in a process that has none.
    metrics: Option<PgPool>,
    /// The places of the platform-wide reads ([`WIDE_READS_AT_ONCE`]); clones of this repository share them.
    wide: std::sync::Arc<tokio::sync::Semaphore>,
}

impl PgPlatformAdminRead {
    /// The reads over `pool` (the pool of the business database, shared with whatever else uses it: a process builds its pools once,
    /// see [`crate::PgRepositories`]; there is no constructor here that builds a pool of its own).
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            metrics: None,
            wide: std::sync::Arc::new(tokio::sync::Semaphore::new(WIDE_READS_AT_ONCE)),
        }
    }

    /// A place for a platform-wide read, waiting at most `limit` for one: the place is held until the returned permit is dropped (after
    /// the read's connection is given back). Taken BEFORE a connection, so a caller that waits holds none.
    async fn wide_within(
        &self,
        limit: std::time::Duration,
    ) -> Result<tokio::sync::SemaphorePermit<'_>, PortError> {
        match tokio::time::timeout(limit, self.wide.acquire()).await {
            Ok(Ok(permit)) => Ok(permit),
            _ => Err(PortError::Unavailable(format!(
                "the platform-wide admin reads are all busy (at most {WIDE_READS_AT_ONCE} at once)"
            ))),
        }
    }

    /// [`Self::wide_within`] for [`WIDE_READ_WAIT`].
    async fn wide(&self) -> Result<tokio::sync::SemaphorePermit<'_>, PortError> {
        self.wide_within(WIDE_READ_WAIT).await
    }

    /// The same reads with the online count on `pool`, the pool of the metrics database (a small pool of its own: the metrics database
    /// is another server in production).
    pub fn with_metrics_pool(mut self, pool: PgPool) -> Self {
        self.metrics = Some(pool);
        self
    }

    /// The same reads with the online count on a NEW, lazy pool built from `config` (the composition root's policy: the metrics string, a
    /// small size, the repositories' bounds); nothing is dialled until the first online count.
    pub fn with_metrics_config(self, config: &crate::config::PgConfig) -> Result<Self, RepoError> {
        Ok(self.with_metrics_pool(PgPool::build(config)?))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// conversions
// ---------------------------------------------------------------------------------------------------------------------

fn day(date: Date) -> Result<Day, RepoError> {
    Day::from_date(date)
        .ok_or_else(|| RepoError::Internal("a date outside the supported range".into()))
}

fn instant(at: Timestamp) -> Result<OffsetDateTime, RepoError> {
    OffsetDateTime::from_unix_timestamp(datetime::unix_secs(at))
        .ok()
        .and_then(|t| t.replace_nanosecond(datetime::subsec_nanos(at)).ok())
        .ok_or_else(|| RepoError::Internal("a timestamp outside the supported range".into()))
}

fn opt_ts(at: Option<OffsetDateTime>) -> Result<Option<Timestamp>, RepoError> {
    at.map(to_timestamp).transpose()
}

fn seconds(secs: i64) -> PgInterval {
    PgInterval::from_microseconds(secs.saturating_mul(1_000_000))
}

/// The text `LIKE` / `ILIKE` reads as itself: the three pattern characters escaped with the default escape, a backslash.
fn escape_like(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Runs `body` in a transaction whose time zone is the DATABASE's. diesel-async sets the zone of EVERY session it opens to `UTC`
/// (`SET TIME ZONE 'UTC'`, in its connection set-up), so a session's `CURRENT_DATE` is the UTC date; the licence labels and the days a
/// licence has left are judged on the date of the database's own zone (VEZHA-180: the agent handshake compares with it), which the
/// in-tree pool's sessions had. The first statement of the transaction puts the zone back to the setting the database gives it, for the
/// transaction only: the connection returns to the pool as it was. The reset is the library's own [`set_config`] with a NULL value
/// (`set_config(name, NULL, true)`: a NULL value resets the setting to what the DATABASE or the role gives it, `ALTER DATABASE .. SET ..`);
/// this file declares no SQL function of its own (S-RAW-9b, F-3: the S-RAW-0b gate refuses a binding outside the library's modules).
/// (The same gap is in `access.rs`'s licence read, a finding of `## VEZHA-29 S-RAW-9`.)
///
/// A macro, not a function taking the body: the body's future has to be `Send` for `transaction`, which a generic async closure cannot
/// promise. `in_database_zone!(conn, tx, <a query>.load::<Row>(tx))` is the future of that one load, in the transaction `tx`.
macro_rules! in_database_zone {
    ($conn:ident, $tx:ident, $load:expr) => {
        $conn
            .transaction::<_, RepoError, _>(async |$tx: &mut Conn| {
                diesel::select(set_config("TimeZone", None::<String>, true))
                    .execute($tx)
                    .await?;
                Ok($load.await?)
            })
            .await
    };
}

// ---------------------------------------------------------------------------------------------------------------------
// the statements
// ---------------------------------------------------------------------------------------------------------------------

async fn ping(conn: &mut Conn) -> Result<(), RepoError> {
    let one = diesel::select(1_i32.into_sql::<Integer>())
        .first_row::<i32>(conn)
        .await?;
    if one != 1 {
        return Err(RepoError::Internal("the probe did not answer 1".into()));
    }
    Ok(())
}

async fn platform_totals(conn: &mut Conn) -> Result<PlatformTotals, RepoError> {
    let (servers_n, clusters_n, users_n) = diesel::select((
        servers::table.count().single_value(),
        clusters::table.count().single_value(),
        app_users::table.count().single_value(),
    ))
    .first_row::<(Option<i64>, Option<i64>, Option<i64>)>(conn)
    .await?;
    Ok(PlatformTotals {
        servers: servers_n.unwrap_or(0),
        clusters: clusters_n.unwrap_or(0),
        users: users_n.unwrap_or(0),
    })
}

async fn entity_counts(conn: &mut Conn) -> Result<EntityCounts, RepoError> {
    let (users, admins, clusters_n, servers_n) = diesel::select((
        app_users::table.count().single_value(),
        app_users::table
            .filter(app_users::is_admin.eq(true))
            .count()
            .single_value(),
        clusters::table.count().single_value(),
        servers::table.count().single_value(),
    ))
    .first_row::<(Option<i64>, Option<i64>, Option<i64>, Option<i64>)>(conn)
    .await?;
    Ok(EntityCounts {
        users: users.unwrap_or(0),
        admins: admins.unwrap_or(0),
        clusters: clusters_n.unwrap_or(0),
        servers: servers_n.unwrap_or(0),
    })
}

/// The servers by the licence level of the owner of their cluster: `license_level` is NOT NULL, so the old `COALESCE(.., 'Free')` never
/// chose its second argument and the group is the column itself.
async fn servers_by_license(conn: &mut Conn) -> Result<Vec<(String, i64)>, RepoError> {
    Ok(servers::table
        .inner_join(clusters::table.on(clusters::id.eq(servers::cluster_id)))
        .inner_join(app_users::table.on(app_users::id.eq(clusters::owner_id)))
        .group_by(app_users::license_level)
        .select((app_users::license_level, diesel::dsl::count(servers::id)))
        .load::<(String, i64)>(conn)
        .await?)
}

async fn online_servers(conn: &mut Conn, within_secs: u32) -> Result<i64, RepoError> {
    Ok(metric_samples::table
        .filter(metric_samples::recorded_at.gt(clock!() - seconds(i64::from(within_secs))))
        .select(diesel::dsl::count(metric_samples::server_id).aggregate_distinct())
        .first_row::<i64>(conn)
        .await?)
}

#[derive(Queryable)]
struct AccountRow {
    id: Uuid,
    email: String,
    name: String,
    is_admin: bool,
    created_at: OffsetDateTime,
    license_level: String,
    license_expires_at: Option<OffsetDateTime>,
    platform_paused: bool,
    ip_mismatch_policy: String,
    blocked_at: Option<OffsetDateTime>,
}

async fn list_accounts(conn: &mut Conn) -> Result<Vec<AdminAccount>, RepoError> {
    let rows = app_users::table
        .filter(app_users::deleted_at.is_null())
        .order(app_users::created_at.asc())
        .select((
            app_users::id,
            app_users::email,
            app_users::name,
            app_users::is_admin,
            app_users::created_at,
            app_users::license_level,
            app_users::license_expires_at,
            app_users::platform_paused,
            app_users::ip_mismatch_policy,
            app_users::blocked_at,
        ))
        .load::<AccountRow>(conn)
        .await?;
    rows.into_iter()
        .map(|r| {
            Ok(AdminAccount {
                id: r.id,
                email: r.email,
                name: r.name,
                is_admin: r.is_admin,
                created_at: to_timestamp(r.created_at)?,
                license_level: r.license_level,
                license_expires_at: opt_ts(r.license_expires_at)?,
                platform_paused: r.platform_paused,
                ip_mismatch_policy: r.ip_mismatch_policy,
                blocked_at: opt_ts(r.blocked_at)?,
            })
        })
        .collect()
}

async fn live_accounts(conn: &mut Conn) -> Result<Vec<LiveAccount>, RepoError> {
    let rows = app_users::table
        .filter(app_users::deleted_at.is_null())
        .select((app_users::id, app_users::email))
        .load::<(Uuid, String)>(conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, email)| LiveAccount { id, email })
        .collect())
}

/// The assignments of `ids` with the database's today, in the order the licence resolver reads them.
async fn assignments_of(conn: &mut Conn, ids: &[Uuid]) -> Result<ListedAssignments, RepoError> {
    if ids.is_empty() {
        return Ok(ListedAssignments::default());
    }
    let rows = in_database_zone!(
        conn,
        tx,
        server_license_assignments::table
            .inner_join(licenses::table.on(licenses::id.eq(server_license_assignments::license_id)))
            .filter(server_license_assignments::server_id.eq_any(ids))
            .order((
                server_license_assignments::server_id.asc(),
                server_license_assignments::activates_at.desc(),
                server_license_assignments::created_at.desc(),
                server_license_assignments::id.asc(),
            ))
            .select((
                server_license_assignments::server_id,
                server_license_assignments::license_id,
                today,
                licenses::level,
                licenses::start_date,
                licenses::end_date,
                licenses::is_active,
                licenses::paused_at.is_not_null(),
                licenses::deleted_at.is_not_null(),
                server_license_assignments::activates_at,
                server_license_assignments::deactivated_at.is_not_null(),
            ))
            .load::<(
                Uuid,
                Uuid,
                Date,
                String,
                Date,
                Date,
                bool,
                bool,
                bool,
                Date,
                bool,
            )>(tx)
    )?;
    let mut db_date = None;
    let mut out = Vec::with_capacity(rows.len());
    for (
        server_id,
        license_id,
        today_db,
        level,
        start,
        end,
        is_active,
        paused,
        deleted,
        activates,
        deactivated,
    ) in rows
    {
        db_date = Some(day(today_db)?);
        out.push(ListedAssignment {
            server_id,
            license_id,
            level,
            start_date: day(start)?,
            end_date: day(end)?,
            is_active,
            paused,
            deleted,
            activates_at: day(activates)?,
            deactivated,
        });
    }
    Ok(ListedAssignments { db_date, rows: out })
}

#[derive(Queryable)]
struct ClusterRow {
    id: Uuid,
    owner_id: Uuid,
    name: String,
    created_at: OffsetDateTime,
    selected_charts_json: Option<String>,
    owner_email: String,
    owner_name: String,
    server_count: Option<i64>,
    active_license_count: Option<i64>,
    alert_count: Option<i64>,
}

/// The query of [`list_clusters`] (a macro: its type, with three correlated subselects and the boxing, cannot be named, and the statement
/// text of the plan tests must come from the very same builder as the repository's call).
macro_rules! clusters_query {
    ($owner:expr) => {{
        let owner: Option<Uuid> = $owner;
        let mut query = clusters::table
            .inner_join(app_users::table.on(app_users::id.eq(clusters::owner_id)))
            .select((
                clusters::id,
                clusters::owner_id,
                clusters::name,
                clusters::created_at,
                clusters::selected_charts_json,
                app_users::email,
                app_users::name,
                servers::table
                    .filter(servers::cluster_id.eq(clusters::id))
                    .count()
                    .single_value(),
                licenses::table
                    .filter(licenses::customer_id.eq(clusters::owner_id))
                    .filter(licenses::is_active.eq(true))
                    .filter(licenses::paused_at.is_null())
                    .filter(licenses::cancelled_at.is_null())
                    .filter(licenses::deleted_at.is_null())
                    .count()
                    .single_value(),
                alert_rules::table
                    .filter(alert_rules::cluster_id.eq(clusters::id))
                    .count()
                    .single_value(),
            ))
            .order(clusters::name.asc())
            .into_boxed();
        if let Some(owner) = owner {
            query = query.filter(clusters::owner_id.eq(owner));
        }
        query
    }};
}

/// The statement of [`PlatformAdminRead::list_clusters`] as text with its bound values (the plan tests run `EXPLAIN` on exactly this).
#[doc(hidden)]
pub fn clusters_statement(owner: Option<Uuid>) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&clusters_query!(owner)).to_string()
}

async fn list_clusters(
    conn: &mut Conn,
    owner: Option<Uuid>,
) -> Result<Vec<AdminCluster>, RepoError> {
    let rows = clusters_query!(owner).load::<ClusterRow>(conn).await?;
    let mut clusters_out = Vec::with_capacity(rows.len());
    for r in rows {
        clusters_out.push(AdminCluster {
            id: r.id,
            owner_id: r.owner_id,
            name: r.name,
            created_at: to_timestamp(r.created_at)?,
            selected_charts_json: r.selected_charts_json,
            owner_email: r.owner_email,
            owner_name: r.owner_name,
            server_count: r.server_count.unwrap_or(0),
            active_license_count: r.active_license_count.unwrap_or(0),
            alert_count: r.alert_count.unwrap_or(0),
        });
    }
    Ok(clusters_out)
}

/// `SELECT DISTINCT ON (cluster_id) .. FROM incidents WHERE cluster_id = ANY($1) ORDER BY cluster_id, created_at DESC`.
async fn latest_incidents(
    conn: &mut Conn,
    clusters: &[Uuid],
) -> Result<HashMap<Uuid, LatestIncident>, RepoError> {
    if clusters.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = incidents::table
        .filter(incidents::cluster_id.eq_any(clusters))
        .distinct_on(incidents::cluster_id)
        .order((incidents::cluster_id.asc(), incidents::created_at.desc()))
        .select((
            incidents::cluster_id,
            incidents::title,
            incidents::started_at,
            incidents::ended_at,
        ))
        .load::<(Uuid, String, Option<OffsetDateTime>, Option<OffsetDateTime>)>(conn)
        .await?;
    let mut latest = HashMap::with_capacity(rows.len());
    for (cluster, title, started_at, ended_at) in rows {
        latest.insert(
            cluster,
            LatestIncident {
                title,
                started_at: opt_ts(started_at)?,
                ended_at: opt_ts(ended_at)?,
            },
        );
    }
    Ok(latest)
}

/// The servers of the clusters in `scope` by name, six columns (the old statement read `*`, the identity secrets of every server of the
/// platform included), and the assignments of those servers.
async fn cluster_servers(conn: &mut Conn, scope: ServerScope) -> Result<ClusterServers, RepoError> {
    let mut query = servers::table
        .select((
            servers::id,
            servers::cluster_id,
            servers::name,
            servers::hostname,
            servers::os,
            servers::last_seen_at,
        ))
        .order(servers::name.asc())
        .into_boxed();
    match &scope {
        ServerScope::All => {}
        ServerScope::Clusters(ids) if ids.is_empty() => return Ok(ClusterServers::default()),
        ServerScope::Clusters(ids) => query = query.filter(servers::cluster_id.eq_any(ids)),
    }
    let rows = query
        .load::<(
            Uuid,
            Uuid,
            String,
            Option<String>,
            Option<String>,
            Option<OffsetDateTime>,
        )>(conn)
        .await?;
    let mut servers_out = Vec::with_capacity(rows.len());
    for (id, cluster_id, name, hostname, os, last_seen_at) in rows {
        servers_out.push(AdminClusterServer {
            id,
            cluster_id,
            name,
            hostname,
            os,
            last_seen_at: opt_ts(last_seen_at)?,
        });
    }
    let server_ids: Vec<Uuid> = servers_out.iter().map(|s| s.id).collect();
    let assignments = assignments_of(conn, &server_ids).await?;
    Ok(ClusterServers {
        servers: servers_out,
        assignments,
    })
}

#[derive(Queryable)]
struct ServerRow {
    id: Uuid,
    name: String,
    alias: Option<String>,
    hostname: Option<String>,
    os: Option<String>,
    cluster_id: Uuid,
    cluster_name: String,
    owner_id: Uuid,
    owner_email: String,
    platform_paused: bool,
    ip_stick_mode: bool,
    ingest_mode: String,
    pinned_ip: Option<String>,
    created_at: OffsetDateTime,
}

/// The query of [`list_servers`] without its order (a macro, for the same reason as [`clusters_query`]).
macro_rules! servers_query {
    ($filter:expr) => {{
        let filter: AdminServerFilter = $filter;
        let mut query = servers::table
            .inner_join(clusters::table.on(clusters::id.eq(servers::cluster_id)))
            .inner_join(app_users::table.on(app_users::id.eq(clusters::owner_id)))
            .select((
                servers::id,
                servers::name,
                servers::alias,
                servers::hostname,
                servers::os,
                servers::cluster_id,
                clusters::name,
                clusters::owner_id,
                app_users::email,
                servers::platform_paused,
                servers::ip_stick_mode,
                servers::ingest_mode,
                servers::pinned_ip,
                servers::created_at,
            ))
            .into_boxed();
        if let Some(owner) = filter.owner {
            query = query.filter(clusters::owner_id.eq(owner));
        }
        if let Some(cluster) = filter.cluster {
            query = query.filter(servers::cluster_id.eq(cluster));
        }
        query
    }};
}

/// The six orders of the servers list over [`servers_query`]: the primary key in its direction, then the displayed name (for the two keys
/// that are not the name), the server name and the id, all ascending whatever the direction. `COALESCE(s.alias, s.name)` is the name the
/// table shows (VEZHA-1 TL review F9).
macro_rules! ordered_servers {
    ($query:expr, $sort:expr) => {{
        let sort: ServerSort = $sort;
        let query = $query;
        match (sort.key, sort.direction) {
            (ServerSortKey::Name, SortDirection::Asc) => query.order((
                coalesce(servers::alias, servers::name).asc(),
                servers::name.asc(),
                servers::id.asc(),
            )),
            (ServerSortKey::Name, SortDirection::Desc) => query.order((
                coalesce(servers::alias, servers::name).desc(),
                servers::name.asc(),
                servers::id.asc(),
            )),
            (ServerSortKey::Customer, SortDirection::Asc) => query.order((
                app_users::email.asc(),
                coalesce(servers::alias, servers::name).asc(),
                servers::name.asc(),
                servers::id.asc(),
            )),
            (ServerSortKey::Customer, SortDirection::Desc) => query.order((
                app_users::email.desc(),
                coalesce(servers::alias, servers::name).asc(),
                servers::name.asc(),
                servers::id.asc(),
            )),
            (ServerSortKey::Cluster, SortDirection::Asc) => query.order((
                clusters::name.asc(),
                coalesce(servers::alias, servers::name).asc(),
                servers::name.asc(),
                servers::id.asc(),
            )),
            (ServerSortKey::Cluster, SortDirection::Desc) => query.order((
                clusters::name.desc(),
                coalesce(servers::alias, servers::name).asc(),
                servers::name.asc(),
                servers::id.asc(),
            )),
        }
    }};
}

/// The statement of [`PlatformAdminRead::list_servers`] as text with its bound values.
#[doc(hidden)]
pub fn servers_statement(filter: AdminServerFilter, sort: ServerSort) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&ordered_servers!(servers_query!(filter), sort))
        .to_string()
}

async fn list_servers(
    conn: &mut Conn,
    filter: AdminServerFilter,
    sort: ServerSort,
) -> Result<AdminServerList, RepoError> {
    let rows = ordered_servers!(servers_query!(filter), sort)
        .load::<ServerRow>(conn)
        .await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(AdminServer {
            id: r.id,
            name: r.name,
            alias: r.alias,
            hostname: r.hostname,
            os: r.os,
            cluster_id: r.cluster_id,
            cluster_name: r.cluster_name,
            owner_id: r.owner_id,
            owner_email: r.owner_email,
            platform_paused: r.platform_paused,
            ip_stick_mode: r.ip_stick_mode,
            ingest_mode: r.ingest_mode,
            pinned_ip: r.pinned_ip,
            created_at: to_timestamp(r.created_at)?,
        });
    }
    let assignments = assignments_of(conn, &ids).await?;
    Ok(AdminServerList {
        servers: out,
        assignments,
    })
}

async fn server_assignments(
    conn: &mut Conn,
    server: Uuid,
) -> Result<Vec<ServerAssignment>, RepoError> {
    let rows = in_database_zone!(
        conn,
        tx,
        server_license_assignments::table
            .inner_join(licenses::table.on(licenses::id.eq(server_license_assignments::license_id)))
            .filter(server_license_assignments::server_id.eq(server))
            .order(server_license_assignments::activates_at.desc())
            .select((
                server_license_assignments::id,
                server_license_assignments::server_id,
                server_license_assignments::license_id,
                server_license_assignments::activates_at,
                server_license_assignments::deactivated_at,
                server_license_assignments::deactivated_at
                    .is_null()
                    .and(server_license_assignments::activates_at.gt(today)),
                licenses::level,
                licenses::duration_months,
                licenses::end_date,
            ))
            .load::<(
                Uuid,
                Uuid,
                Uuid,
                Date,
                Option<Date>,
                bool,
                String,
                i32,
                Date,
            )>(tx)
    )?;
    rows.into_iter()
        .map(
            |(id, server_id, license_id, activates, deactivated, pending, level, months, end)| {
                Ok(ServerAssignment {
                    id,
                    server_id,
                    license_id,
                    activates_at: day(activates)?,
                    deactivated_at: deactivated.map(day).transpose()?,
                    is_pending_today: pending,
                    level,
                    duration_months: months,
                    end_date: day(end)?,
                })
            },
        )
        .collect()
}

#[derive(Queryable)]
struct AccountPageRow {
    id: Uuid,
    email: String,
    name: String,
    is_admin: bool,
    created_at: OffsetDateTime,
    blocked_at: Option<OffsetDateTime>,
    deleted_at: Option<OffsetDateTime>,
}

/// The filter of the customers list over a boxed query on `app_users`: a condition is added only when its value is given, which is the
/// set of rows the old `($n IS NULL OR ..)` text admitted.
macro_rules! customers_filtered {
    ($query:expr, $filter:expr) => {{
        let mut query = $query;
        let filter: &CustomerFilter = $filter;
        if let Some(search) = filter.search.as_deref() {
            let pattern = format!("%{}%", escape_like(search));
            query = query.filter(
                app_users::email
                    .ilike(pattern.clone())
                    .or(app_users::name.ilike(pattern)),
            );
        }
        if let Some(from) = filter.from {
            query = query.filter(app_users::created_at.ge(instant(from)?));
        }
        if let Some(to) = filter.to {
            query = query.filter(app_users::created_at.le(instant(to)?));
        }
        if !filter.include_deleted {
            query = query.filter(app_users::deleted_at.is_null());
        }
        query
    }};
}

/// The columns of the customers list that are the account's own.
macro_rules! account_page_columns {
    () => {
        (
            app_users::id,
            app_users::email,
            app_users::name,
            app_users::is_admin,
            app_users::created_at,
            app_users::blocked_at,
            app_users::deleted_at,
        )
    };
}

/// The clusters an account owns, per owner (`None`: every owner), read from the migration-defined view `vezha_cluster_counts` (one row per
/// owner with at least one: [`crate::views`]). The old statement summed them for every account at once in a derived table, which diesel
/// cannot write; the correlated subselect that would be its typed twin reads `clusters` once PER ROW. A filter on the view's grouping column
/// is pushed below the aggregate, so a read scoped to the accounts of a page probes `clusters(owner_id)`.
macro_rules! clusters_by_owner_query {
    ($owners:expr) => {{
        let owners: Option<&[Uuid]> = $owners;
        let mut query = vezha_cluster_counts::table
            .select((vezha_cluster_counts::account_id, vezha_cluster_counts::cnt))
            .into_boxed();
        if let Some(owners) = owners {
            query = query.filter(vezha_cluster_counts::account_id.eq_any(owners));
        }
        query
    }};
}

/// The servers in the clusters an account owns, per owner (the view `vezha_server_counts`).
macro_rules! servers_by_owner_query {
    ($owners:expr) => {{
        let owners: Option<&[Uuid]> = $owners;
        let mut query = vezha_server_counts::table
            .select((vezha_server_counts::account_id, vezha_server_counts::cnt))
            .into_boxed();
        if let Some(owners) = owners {
            query = query.filter(vezha_server_counts::account_id.eq_any(owners));
        }
        query
    }};
}

/// The licences an account holds that are not deleted (a paused or cancelled one counts), per customer (the view `vezha_license_counts`).
macro_rules! licences_by_owner_query {
    ($owners:expr) => {{
        let owners: Option<&[Uuid]> = $owners;
        let mut query = vezha_license_counts::table
            .select((vezha_license_counts::account_id, vezha_license_counts::cnt))
            .into_boxed();
        if let Some(owners) = owners {
            query = query.filter(vezha_license_counts::account_id.eq_any(owners));
        }
        query
    }};
}

/// The order of a page whose sort is one of the account's own columns (the other three sorts are made from the counts).
///
/// **A total order (S-RAW-9b, F-5).** The old statements ended every `ORDER BY` with ONE key, so two accounts that tie on it (a bulk import
/// or a migration that stamps one instant on every row: `createdAt`, the DEFAULT sort; two people called alike: `name`) could appear on two
/// pages or on none, because the plan decides the order of ties anew at each page. `createdAt` and `name` end with the account's id
/// (ascending, whatever the direction: the same last key as the three count sorts and the servers' six sorts). `email` is `UNIQUE NOT NULL`
/// in the schema, so it is a total order by itself and carries no second key (the plan reads the unique index for it).
macro_rules! ordered_accounts {
    ($query:expr, $sort:expr, $direction:expr) => {{
        let query = $query;
        match ($sort, $direction) {
            (CustomerSortField::Email, SortDirection::Asc) => query.order(app_users::email.asc()),
            (CustomerSortField::Email, SortDirection::Desc) => query.order(app_users::email.desc()),
            (CustomerSortField::Name, SortDirection::Asc) => {
                query.order((app_users::name.asc(), app_users::id.asc()))
            }
            (CustomerSortField::Name, SortDirection::Desc) => {
                query.order((app_users::name.desc(), app_users::id.asc()))
            }
            (_, SortDirection::Asc) => {
                query.order((app_users::created_at.asc(), app_users::id.asc()))
            }
            (_, SortDirection::Desc) => {
                query.order((app_users::created_at.desc(), app_users::id.asc()))
            }
        }
    }};
}

/// The statement of [`PlatformAdminRead::count_customers`] as text with its bound values.
#[doc(hidden)]
pub fn customers_count_statement(filter: &CustomerFilter) -> Result<String, RepoError> {
    let built = customers_filtered!(app_users::table.select(count_star()).into_boxed(), filter);
    Ok(diesel::debug_query::<diesel::pg::Pg, _>(&built).to_string())
}

/// The statement of the page of [`PlatformAdminRead::list_customers`] when the sort is one of the account's own columns (the page of the
/// default sort: `createdAt`) as text with its bound values; the three counts of the page are [`owner_counts_statements`].
#[doc(hidden)]
pub fn customers_page_statement(query: &CustomerPageQuery) -> Result<String, RepoError> {
    let built = ordered_accounts!(
        customers_filtered!(
            app_users::table
                .select(account_page_columns!())
                .into_boxed(),
            &query.filter
        ),
        query.sort,
        query.direction
    )
    .limit(query.limit)
    .offset(query.offset);
    Ok(diesel::debug_query::<diesel::pg::Pg, _>(&built).to_string())
}

/// The three statements that count, for the accounts `owners`, their clusters, the servers in them and their licences (not deleted).
#[doc(hidden)]
pub fn owner_counts_statements(owners: &[Uuid]) -> [String; 3] {
    let owners = Some(owners);
    [
        diesel::debug_query::<diesel::pg::Pg, _>(&clusters_by_owner_query!(owners)).to_string(),
        diesel::debug_query::<diesel::pg::Pg, _>(&servers_by_owner_query!(owners)).to_string(),
        diesel::debug_query::<diesel::pg::Pg, _>(&licences_by_owner_query!(owners)).to_string(),
    ]
}

async fn count_customers(conn: &mut Conn, filter: &CustomerFilter) -> Result<i64, RepoError> {
    Ok(
        customers_filtered!(app_users::table.select(count_star()).into_boxed(), filter)
            .first_row::<i64>(conn)
            .await?,
    )
}

/// The page of the customers list RANKED BY A COUNT: `$joined` is `app_users` left-joined to the view that holds the count (one row per
/// owner that has any, aggregated BEFORE the join, as the old statement's derived table was), `$counted` is `coalesce(count, 0)`; filtered
/// like every page, ordered by the count in the direction asked and then by id (the old statement had no second key; this one makes the
/// order total), windowed. (S-RAW-9b, F-2: the first form of this statement joined the child rows themselves and grouped by the account,
/// which groups every admitted account after the join and lost to the old statement by 27 to 84 per cent on the lab of the record.)
///
/// **It ranks over the NARROW tuple `(id, count)`** and the page's rows are read by id afterwards (`list_customers`): the sort of a deep page
/// orders every admitted account, and a sort of 150,000 seven-column rows is slower than a sort of 150,000 pairs (measured on the lab of the
/// record, a deep page of the licence count: 12 per cent slower than the old statement with the wide tuple, 5 to 11 per cent faster with the
/// narrow one; `## VEZHA-29 S-RAW-9b`, section 3).
macro_rules! ranked_query {
    ($joined:expr, $counted:expr, $query:expr) => {{
        let query: &CustomerPageQuery = $query;
        let boxed = customers_filtered!(
            $joined.select((app_users::id, $counted)).into_boxed(),
            &query.filter
        );
        let ordered = match query.direction {
            SortDirection::Asc => boxed.order(($counted.asc(), app_users::id.asc())),
            SortDirection::Desc => boxed.order(($counted.desc(), app_users::id.asc())),
        };
        ordered.limit(query.limit).offset(query.offset)
    }};
}

/// The ranked statement of the count `$which` (the licence one as a deployment WITH the licence table sends it), bound to `$q`, then `$body`.
macro_rules! with_ranked {
    ($which:expr, $query:expr, $q:ident => $body:expr) => {
        match $which {
            Count::Clusters => {
                let $q = ranked_query!(
                    app_users::table.left_join(
                        vezha_cluster_counts::table
                            .on(vezha_cluster_counts::account_id.eq(app_users::id))
                    ),
                    coalesce(vezha_cluster_counts::cnt.nullable(), 0_i64),
                    $query
                );
                $body
            }
            Count::Servers => {
                let $q = ranked_query!(
                    app_users::table.left_join(
                        vezha_server_counts::table
                            .on(vezha_server_counts::account_id.eq(app_users::id))
                    ),
                    coalesce(vezha_server_counts::cnt.nullable(), 0_i64),
                    $query
                );
                $body
            }
            Count::Licences => {
                let $q = ranked_query!(
                    app_users::table.left_join(
                        vezha_license_counts::table
                            .on(vezha_license_counts::account_id.eq(app_users::id))
                    ),
                    coalesce(vezha_license_counts::cnt.nullable(), 0_i64),
                    $query
                );
                $body
            }
        }
    };
}

/// The statement of the page of the customers list when the sort is a COUNT (`clusterCount`, `serverCount`, `licenseCount`), as text with its
/// bound values; `None` when the sort is one of the account's own columns (that page is [`customers_page_statement`]).
#[doc(hidden)]
pub fn customers_ranked_statement(query: &CustomerPageQuery) -> Result<Option<String>, RepoError> {
    let which = match query.sort {
        CustomerSortField::ClusterCount => Count::Clusters,
        CustomerSortField::ServerCount => Count::Servers,
        CustomerSortField::LicenseCount => Count::Licences,
        _ => return Ok(None),
    };
    Ok(Some(with_ranked!(which, query, built => {
        diesel::debug_query::<diesel::pg::Pg, _>(&built).to_string()
    })))
}

/// One of the three counts of an account.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Count {
    Clusters,
    Servers,
    Licences,
}

async fn counts_by_owner(
    conn: &mut Conn,
    which: Count,
    owners: Option<&[Uuid]>,
    has_licences: bool,
) -> Result<HashMap<Uuid, i64>, RepoError> {
    if owners.is_some_and(<[Uuid]>::is_empty) {
        return Ok(HashMap::new());
    }
    let rows = match which {
        Count::Clusters => {
            clusters_by_owner_query!(owners)
                .load::<(Uuid, i64)>(conn)
                .await?
        }
        Count::Servers => {
            servers_by_owner_query!(owners)
                .load::<(Uuid, i64)>(conn)
                .await?
        }
        // a deployment without the licence table counts none
        Count::Licences if !has_licences => Vec::new(),
        Count::Licences => {
            licences_by_owner_query!(owners)
                .load::<(Uuid, i64)>(conn)
                .await?
        }
    };
    Ok(rows.into_iter().collect())
}

async fn list_customers(
    conn: &mut Conn,
    query: &CustomerPageQuery,
) -> Result<Vec<CustomerRow>, RepoError> {
    let has_licences = diesel::select(to_regclass("public.licenses").is_not_null())
        .first_row::<bool>(conn)
        .await?;
    let by_count = match query.sort {
        CustomerSortField::ClusterCount => Some(Count::Clusters),
        CustomerSortField::ServerCount => Some(Count::Servers),
        CustomerSortField::LicenseCount => Some(Count::Licences),
        _ => None,
    };
    let mut maps: HashMap<u8, HashMap<Uuid, i64>> = HashMap::new();
    let key = |which: Count| which as u8;
    let rows: Vec<AccountPageRow> = match by_count {
        None => {
            // the account's own columns decide: one statement, the window of the page
            ordered_accounts!(
                customers_filtered!(
                    app_users::table
                        .select(account_page_columns!())
                        .into_boxed(),
                    &query.filter
                ),
                query.sort,
                query.direction
            )
            .limit(query.limit)
            .offset(query.offset)
            .load::<AccountPageRow>(conn)
            .await?
        }
        Some(which) => {
            // a count decides: ONE statement joins the accounts to the view that holds that count (aggregated before the join), ranks
            // them by it over the narrow pair (id, count) and takes the window; the rows of the window and the other two counts of the page
            // are read after, by id (an account that went away between the two reads is not on the page)
            let ranked: Vec<(AccountPageRow, i64)> = match which {
                _ if which != Count::Licences || has_licences => {
                    let window: Vec<(Uuid, i64)> = with_ranked!(
                        which, query, built => built.load::<(Uuid, i64)>(conn).await?
                    );
                    let wanted: Vec<Uuid> = window.iter().map(|(id, _)| *id).collect();
                    let mut accounts: HashMap<Uuid, AccountPageRow> = if wanted.is_empty() {
                        HashMap::new()
                    } else {
                        app_users::table
                            .filter(app_users::id.eq_any(&wanted))
                            .select(account_page_columns!())
                            .load::<AccountPageRow>(conn)
                            .await?
                            .into_iter()
                            .map(|row| (row.id, row))
                            .collect()
                    };
                    window
                        .into_iter()
                        .filter_map(|(id, count)| accounts.remove(&id).map(|row| (row, count)))
                        .collect()
                }
                // a deployment without the licence table: every count is 0, nothing ranks (the order is the creation time)
                _ => ordered_accounts!(
                    customers_filtered!(
                        app_users::table
                            .select(account_page_columns!())
                            .into_boxed(),
                        &query.filter
                    ),
                    CustomerSortField::CreatedAt,
                    query.direction
                )
                .limit(query.limit)
                .offset(query.offset)
                .load::<AccountPageRow>(conn)
                .await?
                .into_iter()
                .map(|r| (r, 0))
                .collect(),
            };
            maps.insert(
                key(which),
                ranked.iter().map(|(r, count)| (r.id, *count)).collect(),
            );
            ranked.into_iter().map(|(r, _)| r).collect()
        }
    };
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    for which in [Count::Clusters, Count::Servers, Count::Licences] {
        if let std::collections::hash_map::Entry::Vacant(slot) = maps.entry(key(which)) {
            slot.insert(counts_by_owner(conn, which, Some(&ids), has_licences).await?);
        }
    }
    let count_of = |which: Count, id: &Uuid| {
        maps.get(&key(which))
            .and_then(|m| m.get(id))
            .copied()
            .unwrap_or(0)
    };
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(CustomerRow {
            cluster_count: count_of(Count::Clusters, &r.id),
            server_count: count_of(Count::Servers, &r.id),
            license_count: count_of(Count::Licences, &r.id),
            id: r.id,
            email: r.email,
            name: r.name,
            is_admin: r.is_admin,
            created_at: to_timestamp(r.created_at)?,
            blocked_at: opt_ts(r.blocked_at)?,
            deleted_at: opt_ts(r.deleted_at)?,
        });
    }
    Ok(out)
}

#[derive(Queryable)]
struct LicenceDbRow {
    id: Uuid,
    customer_id: Uuid,
    level: String,
    start_date: Date,
    duration_months: i32,
    end_date: Date,
    paused_at: Option<OffsetDateTime>,
    pause_reason: Option<String>,
    created_by_user_id: Uuid,
    created_at: OffsetDateTime,
    cancelled_at: Option<OffsetDateTime>,
    cancel_reason: Option<String>,
    cancel_comment: Option<String>,
    deleted_at: Option<OffsetDateTime>,
    is_active_today: bool,
}

async fn customer_licences(
    conn: &mut Conn,
    customer: Uuid,
) -> Result<Vec<CustomerLicence>, RepoError> {
    // a deployment without the licence table lists none (the route answered an empty list before its statement)
    let has_licences = diesel::select(to_regclass("public.licenses").is_not_null())
        .first_row::<bool>(conn)
        .await?;
    if !has_licences {
        return Ok(Vec::new());
    }
    let rows = in_database_zone!(
        conn,
        tx,
        licenses::table
            .filter(licenses::customer_id.eq(customer))
            .filter(licenses::deleted_at.is_null())
            // newest first; licences made in the same instant (a bulk issue) end in id order. (S-RAW-9b: the old text had the creation time
            // alone, so the order of such a tie was the plan's: it changed when `licenses(customer_id)` was indexed, which the QA's
            // `crowd` situation showed; a deterministic order cannot be changed by an index)
            .order((licenses::created_at.desc(), licenses::id.asc()))
            .select((
                licenses::id,
                licenses::customer_id,
                licenses::level,
                licenses::start_date,
                licenses::duration_months,
                licenses::end_date,
                licenses::paused_at,
                licenses::pause_reason,
                licenses::created_by_user_id,
                licenses::created_at,
                licenses::cancelled_at,
                licenses::cancel_reason,
                licenses::cancel_comment,
                licenses::deleted_at,
                licenses::paused_at
                    .is_null()
                    .and(licenses::cancelled_at.is_null())
                    .and(licenses::deleted_at.is_null())
                    .and(licenses::start_date.le(today))
                    .and(licenses::end_date.ge(today)),
            ))
            .load::<LicenceDbRow>(tx)
    )?;
    rows.into_iter()
        .map(|r| {
            Ok(CustomerLicence {
                id: r.id,
                customer_id: r.customer_id,
                level: r.level,
                start_date: day(r.start_date)?,
                duration_months: r.duration_months,
                end_date: day(r.end_date)?,
                paused_at: opt_ts(r.paused_at)?,
                pause_reason: r.pause_reason,
                created_by_user_id: r.created_by_user_id,
                created_at: to_timestamp(r.created_at)?,
                cancelled_at: opt_ts(r.cancelled_at)?,
                cancel_reason: r.cancel_reason,
                cancel_comment: r.cancel_comment,
                deleted_at: opt_ts(r.deleted_at)?,
                is_active_today: r.is_active_today,
            })
        })
        .collect()
}

async fn geo_blocks_of(conn: &mut Conn, customer: Uuid) -> Result<Vec<AdminGeoBlock>, RepoError> {
    let rows = geo_blocks::table
        .filter(geo_blocks::customer_id.eq(customer))
        .order(geo_blocks::created_at.asc())
        .select((
            geo_blocks::id,
            geo_blocks::customer_id,
            geo_blocks::level,
            geo_blocks::code,
            geo_blocks::created_at,
        ))
        .load::<(Uuid, Uuid, String, String, OffsetDateTime)>(conn)
        .await?;
    rows.into_iter()
        .map(|(id, customer_id, level, code, created_at)| {
            Ok(AdminGeoBlock {
                id,
                customer_id,
                level,
                code,
                created_at: to_timestamp(created_at)?,
            })
        })
        .collect()
}

async fn global_geo_blocks(conn: &mut Conn) -> Result<Vec<AdminGlobalGeoBlock>, RepoError> {
    let rows = global_geo_blocks::table
        .order(global_geo_blocks::created_at.asc())
        .select((
            global_geo_blocks::id,
            global_geo_blocks::level,
            global_geo_blocks::code,
            global_geo_blocks::block_type,
            global_geo_blocks::created_at,
        ))
        .load::<(Uuid, String, String, String, OffsetDateTime)>(conn)
        .await?;
    rows.into_iter()
        .map(|(id, level, code, block_type, created_at)| {
            Ok(AdminGlobalGeoBlock {
                id,
                level,
                code,
                block_type,
                created_at: to_timestamp(created_at)?,
            })
        })
        .collect()
}

#[async_trait]
impl PlatformAdminRead for PgPlatformAdminRead {
    async fn ping(&self) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = ping(&mut conn).await;
        finish(conn, result)
    }

    async fn platform_totals(&self) -> Result<PlatformTotals, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = platform_totals(&mut conn).await;
        finish(conn, result)
    }

    async fn entity_counts(&self) -> Result<EntityCounts, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = entity_counts(&mut conn).await;
        finish(conn, result)
    }

    async fn servers_by_license(&self) -> Result<Vec<(String, i64)>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = servers_by_license(&mut conn).await;
        finish(conn, result)
    }

    async fn online_servers(&self, within_secs: u32) -> Result<i64, PortError> {
        let Some(pool) = &self.metrics else {
            return Ok(0);
        };
        let mut conn = checkout(pool).await?;
        let result = online_servers(&mut conn, within_secs).await;
        finish(conn, result)
    }

    async fn list_accounts(&self) -> Result<Vec<AdminAccount>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = list_accounts(&mut conn).await;
        finish(conn, result)
    }

    async fn live_accounts(&self) -> Result<Vec<LiveAccount>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = live_accounts(&mut conn).await;
        finish(conn, result)
    }

    async fn list_clusters(&self, owner: Option<Uuid>) -> Result<Vec<AdminCluster>, PortError> {
        let _place = self.wide().await?;
        let mut conn = checkout(&self.pool).await?;
        let result = list_clusters(&mut conn, owner).await;
        finish(conn, result)
    }

    async fn latest_incidents(
        &self,
        clusters: &[Uuid],
    ) -> Result<HashMap<Uuid, LatestIncident>, PortError> {
        if clusters.is_empty() {
            return Ok(HashMap::new());
        }
        let mut conn = checkout(&self.pool).await?;
        let result = latest_incidents(&mut conn, clusters).await;
        finish(conn, result)
    }

    async fn cluster_servers(&self, scope: ServerScope) -> Result<ClusterServers, PortError> {
        let _place = self.wide().await?;
        let mut conn = checkout(&self.pool).await?;
        let result = cluster_servers(&mut conn, scope).await;
        finish(conn, result)
    }

    async fn list_servers(
        &self,
        filter: AdminServerFilter,
        sort: ServerSort,
    ) -> Result<AdminServerList, PortError> {
        let _place = self.wide().await?;
        let mut conn = checkout(&self.pool).await?;
        let result = list_servers(&mut conn, filter, sort).await;
        finish(conn, result)
    }

    async fn server_assignments(&self, server: Uuid) -> Result<Vec<ServerAssignment>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = server_assignments(&mut conn, server).await;
        finish(conn, result)
    }

    async fn count_customers(&self, filter: &CustomerFilter) -> Result<i64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = count_customers(&mut conn, filter).await;
        finish(conn, result)
    }

    async fn list_customers(
        &self,
        query: &CustomerPageQuery,
    ) -> Result<Vec<CustomerRow>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = list_customers(&mut conn, query).await;
        finish(conn, result)
    }

    async fn customer_licences(&self, customer: Uuid) -> Result<Vec<CustomerLicence>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = customer_licences(&mut conn, customer).await;
        finish(conn, result)
    }

    async fn geo_blocks_of(&self, customer: Uuid) -> Result<Vec<AdminGeoBlock>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = geo_blocks_of(&mut conn, customer).await;
        finish(conn, result)
    }

    async fn global_geo_blocks(&self) -> Result<Vec<AdminGlobalGeoBlock>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = global_geo_blocks(&mut conn).await;
        finish(conn, result)
    }
}

#[cfg(test)]
mod wide_read_tests {
    use std::time::Duration;

    use super::*;
    use crate::config::PgConfig;

    /// A repository over a pool that never dials (nothing here touches the database).
    fn repository() -> PgPlatformAdminRead {
        let config = PgConfig::new("postgres://u@127.0.0.1:1/none", 1).expect("a configuration");
        PgPlatformAdminRead::new(PgPool::build(&config).expect("a lazy pool"))
    }

    /// F-4 of the S-RAW-9 QA: the platform-wide reads hold at most [`WIDE_READS_AT_ONCE`] (two) connections of the directory pool at once
    /// (the pool every tenant's access check and `/api/health` use); a third waits for a place, holding no connection, and ends as the
    /// retryable 503 of an unavailable pool when none is free in time. Killed by a cap of three (the third place is free), by a permit
    /// that is dropped at once (no place is ever taken) and by clones that do not share the places.
    #[tokio::test]
    async fn a_third_platform_wide_read_waits_for_a_place_and_is_refused_when_none_is_free() {
        assert_eq!(WIDE_READS_AT_ONCE, 2);
        let repository = repository();
        let first = repository.wide_within(Duration::from_millis(50)).await;
        let clone = repository.clone();
        let second = clone.wide_within(Duration::from_millis(50)).await;
        assert!(first.is_ok() && second.is_ok(), "two places");
        let third = repository.wide_within(Duration::from_millis(50)).await;
        match third {
            Err(PortError::Unavailable(text)) => {
                assert!(text.contains("at most 2 at once"), "{text}");
            }
            other => panic!("the third read must be refused as unavailable: {other:?}"),
        }
        drop(first);
        assert!(
            repository
                .wide_within(Duration::from_millis(50))
                .await
                .is_ok(),
            "a place is free again once a read is over"
        );
    }

    /// The three platform-wide reads of the port take their place BEFORE their connection (a caller that waits holds no connection of the
    /// directory pool), and no other method does (a page of the customers list, a count, the health probe are not queued behind a list).
    /// Killed by a read that lost its `self.wide().await?` line and by one that gained it.
    #[test]
    fn exactly_the_three_platform_wide_reads_take_a_place_before_their_connection() {
        let source = include_str!("platform_admin_read.rs").replace("\r\n", "\n");
        let implementation = &source[source
            .find("impl PlatformAdminRead for PgPlatformAdminRead")
            .expect("the implementation")
            ..source
                .find("#[cfg(test)]\nmod wide_read_tests")
                .expect("the tests")];
        let mut with_place = Vec::new();
        for method in implementation.split("    async fn ").skip(1) {
            let name = method.split('(').next().expect("a name").trim();
            let body_start = method.find("{\n").expect("a body");
            let body = &method[body_start..];
            if let Some(at) = body.find("self.wide().await?") {
                let connection = body.find("checkout(").expect("a connection");
                assert!(
                    at < connection,
                    "{name}: the place is taken before the connection"
                );
                with_place.push(name.to_string());
            }
        }
        assert_eq!(
            with_place,
            ["list_clusters", "cluster_servers", "list_servers"]
        );
    }
}
