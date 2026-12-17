//! A database of its own for the tests of the repositories (VEZHA-35 PG1): `CREATE DATABASE vezha_pg1_<uuid>` on the disposable
//! server, the REAL baseline schema applied to it (the `BUSINESS_SCHEMA_SQL` text of the backend, read from its source file at
//! compile time: no second copy of the DDL to drift), dropped when the value is dropped. Also the [`FavoritesFixture`] of the
//! contract suite over the real tables.
//!
//! The admin URL is `VEZHA_TEST_DATABASE_URL` (the rule of `common::database_url`: a remote host needs the explicit opt-in).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::schema::{audit_log, clusters};
use vezha_adapter_postgres::{PgConfig, PgPool, PgProcessFavorites};
use vezha_application::testing::{AuditEntry, FavoritesFixture};

use super::database_url;

// The users of the baseline schema; the repositories never touch it, the fixture creates the users the foreign keys need.
diesel::table! {
    app_users (id) {
        id -> Uuid,
        email -> Text,
        password -> Text,
        name -> Text,
    }
}

/// The baseline schema of every deployment: the BASELINE MIGRATION of the business set (VEZHA-29 S-RAW-1), which is the text of the
/// `BUSINESS_SCHEMA_SQL` constant the backend ran at every start before the facility, byte for byte (`tests/migration_files.rs` pins its hash).
/// ONE `include_str!` for every fixture of this crate's tests.
const BASELINE_MIGRATION: &str =
    include_str!("../../migrations/business/00000000000001_baseline/up.sql");

/// The text of the business baseline: what the old start-up applied, what the migrator applies first.
pub fn baseline_schema_sql() -> &'static str {
    BASELINE_MIGRATION
}

/// The plain-Postgres (partitioned) form of the metrics schema of VEZHA-31 (S-RAW-2: the reflection of the three metrics tables; the live
/// TimescaleDB form needs the extension, which the disposable server lacks): since VEZHA-29 S-RAW-1 the text of the old
/// `PARTITIONED_METRICS_SCHEMA_SQL` constant is the baseline migration of the partitioned metrics set, byte for byte (`migration_files` pins it).
pub fn partitioned_metrics_schema_sql() -> &'static str {
    include_str!("../../migrations/metrics_partitioned/00000000000001_partitioned_baseline/up.sql")
}

/// `url` with the database name replaced by `database` (the path of a `postgres://` URL).
pub fn url_for_database(url: &str, database: &str) -> String {
    let (head, query) = match url.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (url, None),
    };
    let (authority, _) = head
        .rsplit_once('/')
        .filter(|(left, _)| left.contains("://") && !left.ends_with(':'))
        .expect("a URL with a database name");
    match query {
        Some(query) => format!("{authority}/{database}?{query}"),
        None => format!("{authority}/{database}"),
    }
}

/// A database of the test's own, with the baseline schema; dropped with the value.
pub struct FavoritesDb {
    name: String,
    admin_url: String,
    url: String,
}

impl FavoritesDb {
    pub async fn create() -> Self {
        Self::create_with(false).await
    }

    /// VEZHA-29 S-RAW-1b (QF-8): the database a START builds. `create` applies the BASELINE text only (the old start-up's schema: neither
    /// `vezha_interval_secs` nor any later migration); this one runs the migrator over the whole business set, as a service does, so the
    /// helper function, the CONCURRENTLY indexes and every later migration are there and `__diesel_schema_migrations` records them. The first
    /// test that calls `vezha_interval_secs` (S-RAW-5) builds its database with this.
    pub async fn create_migrated() -> Self {
        Self::create_with(true).await
    }

    async fn create_with(migrated: bool) -> Self {
        let admin_url = database_url();
        let name = format!("vezha_pg1_{}", Uuid::new_v4().simple());
        let url = url_for_database(&admin_url, &name);
        let mut admin = AsyncPgConnection::establish(&admin_url)
            .await
            .expect("the admin connection of the disposable server");
        admin
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .expect("create the test database");
        if migrated {
            vezha_adapter_postgres::migrate_up(
                &url,
                vezha_adapter_postgres::MigrationSet::Business,
                &super::migrator_db::limits(),
            )
            .await
            .expect("the migrator builds the business schema");
        } else {
            let mut conn = AsyncPgConnection::establish(&url)
                .await
                .expect("a connection to the new database");
            conn.batch_execute(baseline_schema_sql())
                .await
                .expect("the baseline schema applies");
        }
        Self {
            name,
            admin_url,
            url,
        }
    }

    /// [`create`](Self::create) and the partitioned metrics schema of VEZHA-31 on top (`metric_samples`, `metric_samples_1m`,
    /// `metric_maintenance_state`): the schema the reflection test of the three metrics tables reads.
    pub async fn create_with_metrics() -> Self {
        let db = Self::create().await;
        let mut conn = db.connection().await;
        conn.batch_execute(partitioned_metrics_schema_sql())
            .await
            .expect("the partitioned metrics schema applies");
        db
    }

    /// The URL of the database (credentials of the admin URL, the database name of this one).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// A pool on this database with test-sized bounds and room for the concurrent scenario.
    pub fn pool(&self, max_size: usize) -> PgPool {
        PgPool::build(&super::config(&self.url, max_size)).expect("a pool")
    }

    /// A pool whose sessions are NAMED (`application_name = quiet`). The kill-the-session hammers of this tier end the sessions of the
    /// database that have NO name (`application_name = ''`, which is what every other pool and connection here has), so a pool that
    /// must answer WHILE a hammer runs (the setup and the check of a scenario) has to be this one: a plain pool is killed with the
    /// victim, and what it answers then depends on where the next kill falls (S-RAW-CI1: a 2-vCPU hosted runner found it).
    pub fn quiet_pool(&self, max_size: usize) -> PgPool {
        let separator = if self.url.contains('?') { '&' } else { '?' };
        let url = format!("{}{separator}application_name=quiet", self.url);
        PgPool::build(&super::config(&url, max_size)).expect("a quiet pool")
    }

    pub fn config(&self, max_size: usize) -> PgConfig {
        super::config(&self.url, max_size)
    }

    /// The fixture over this database, with its own connection.
    pub async fn fixture(&self) -> RealFavoritesFixture {
        RealFavoritesFixture {
            conn: tokio::sync::Mutex::new(
                AsyncPgConnection::establish(&self.url)
                    .await
                    .expect("the fixture's connection"),
            ),
        }
    }

    /// The repository on a pool of this database.
    pub fn repository(&self, max_size: usize) -> Arc<PgProcessFavorites> {
        Arc::new(PgProcessFavorites::new(self.pool(max_size)))
    }

    /// The cluster directory on a pool of this database.
    pub fn directory(&self, max_size: usize) -> Arc<vezha_adapter_postgres::PgClusterDirectory> {
        Arc::new(vezha_adapter_postgres::PgClusterDirectory::new(
            self.pool(max_size),
        ))
    }

    /// The fixture of the cluster directory's contract over this database.
    pub async fn cluster_fixture(&self) -> RealClusterFixture {
        RealClusterFixture::new(self.fixture().await)
    }

    /// The cluster access repository on a pool of this database.
    pub fn access(&self, max_size: usize) -> Arc<vezha_adapter_postgres::PgClusterAccess> {
        Arc::new(vezha_adapter_postgres::PgClusterAccess::new(
            self.pool(max_size),
        ))
    }

    /// The fixture of the cluster access contract over this database.
    pub async fn access_fixture(&self) -> RealAccessFixture {
        RealAccessFixture::new(self.cluster_fixture().await)
    }

    /// A connection of the test's own (to plant a trigger, to read what the repository wrote).
    pub async fn connection(&self) -> AsyncPgConnection {
        AsyncPgConnection::establish(&self.url)
            .await
            .expect("a connection to the test database")
    }
}

impl Drop for FavoritesDb {
    fn drop(&mut self) {
        // the sessions of the test's own pools may still be open: FORCE ends them (PostgreSQL 13+). A thread of its own
        // with a runtime of its own: a drop cannot await, and the test's runtime may be gone or busy.
        let (admin_url, name) = (self.admin_url.clone(), self.name.clone());
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async {
                if let Ok(mut admin) = AsyncPgConnection::establish(&admin_url).await {
                    let _ = admin
                        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
                        .await;
                }
            });
        })
        .join();
    }
}

/// The fixture of the contract suite over the real tables.
pub struct RealFavoritesFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
}

#[async_trait]
impl FavoritesFixture for RealFavoritesFixture {
    async fn id(&self) -> Uuid {
        Uuid::new_v4()
    }

    async fn user(&self) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(app_users::table)
            .values((
                app_users::id.eq(id),
                app_users::email.eq(format!("{id}@pg1.test")),
                app_users::password.eq("x"),
                app_users::name.eq("pg1"),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a user");
        id
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(clusters::table)
            .values((
                clusters::id.eq(id),
                clusters::owner_id.eq(owner),
                clusters::name.eq("pg1"),
                clusters::offline_threshold_seconds.eq(60),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a cluster");
        id
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::delete(clusters::table.filter(clusters::id.eq(cluster)))
            .execute(&mut *conn)
            .await
            .expect("delete a cluster");
    }

    async fn audit(&self, cluster: Uuid) -> Vec<AuditEntry> {
        let mut conn = self.conn.lock().await;
        let rows: Vec<(
            Uuid,
            String,
            String,
            Option<Uuid>,
            Option<serde_json::Value>,
            Option<String>,
        )> = audit_log::table
            .filter(audit_log::cluster_id.eq(cluster))
            .order((audit_log::created_at.asc(), audit_log::action.asc()))
            .select((
                audit_log::actor_id,
                audit_log::action,
                audit_log::resource_type,
                audit_log::resource_id,
                audit_log::metadata,
                audit_log::ip,
            ))
            .load(&mut *conn)
            .await
            .expect("read the audit rows");
        rows.into_iter()
            .map(
                |(actor_id, action, resource_type, resource_id, metadata, ip)| AuditEntry {
                    actor_id,
                    action,
                    resource_type,
                    resource_id,
                    name: metadata
                        .as_ref()
                        .and_then(|m| m.get("name"))
                        .and_then(|n| n.as_str())
                        .map(str::to_owned),
                    client_ip: ip,
                },
            )
            .collect()
    }

    async fn settle(&self) {
        // `created_at` is the database's `now()` (microseconds): a later transaction has a later one after any pause
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

/// The fixture of the cluster directory's contract suite over the real table: the favourites fixture's users, clusters and
/// deletions (one connection, one way of making a user), plus the two things the directory's contract adds, a cluster with every
/// optional column filled and a hand-over.
pub struct RealClusterFixture {
    inner: RealFavoritesFixture,
}

impl RealClusterFixture {
    pub fn new(inner: RealFavoritesFixture) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl vezha_application::testing::ClusterFixture for RealClusterFixture {
    async fn id(&self) -> Uuid {
        FavoritesFixture::id(&self.inner).await
    }

    async fn user(&self) -> Uuid {
        FavoritesFixture::user(&self.inner).await
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        FavoritesFixture::cluster(&self.inner, owner).await
    }

    async fn full_cluster(&self, owner: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.inner.conn.lock().await;
        diesel::insert_into(clusters::table)
            .values((
                clusters::id.eq(id),
                clusters::owner_id.eq(owner),
                clusters::name.eq("pg2a full"),
                clusters::offline_threshold_seconds.eq(600),
                clusters::metric_window_config_json.eq(Some("{}")),
                clusters::selected_charts_json.eq(Some("[\"cpu\"]")),
                clusters::enabled_collectors_json.eq(Some("[\"cpu\",\"mem\"]")),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a full cluster");
        id
    }

    async fn change_owner(&self, cluster: Uuid, owner: Uuid) {
        let mut conn = self.inner.conn.lock().await;
        diesel::update(clusters::table.filter(clusters::id.eq(cluster)))
            .set(clusters::owner_id.eq(owner))
            .execute(&mut *conn)
            .await
            .expect("hand a cluster over");
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        FavoritesFixture::remove_cluster(&self.inner, cluster).await;
    }
}

/// The fixture of the cluster access contract (PG2b) over the real tables: the cluster fixture's users and clusters, plus the member
/// rows, the marks of an account and the legacy grants table (`DROP` / `CREATE TABLE`: the baseline schema has none).
pub struct RealAccessFixture {
    inner: RealClusterFixture,
}

impl RealAccessFixture {
    pub fn new(inner: RealClusterFixture) -> Self {
        Self { inner }
    }

    async fn run(&self, sql: String) {
        let mut conn = self.inner.inner.conn.lock().await;
        conn.batch_execute(&sql)
            .await
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"));
    }
}

#[async_trait]
impl vezha_application::testing::ClusterFixture for RealAccessFixture {
    async fn id(&self) -> Uuid {
        vezha_application::testing::ClusterFixture::id(&self.inner).await
    }

    async fn user(&self) -> Uuid {
        vezha_application::testing::ClusterFixture::user(&self.inner).await
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        vezha_application::testing::ClusterFixture::cluster(&self.inner, owner).await
    }

    async fn full_cluster(&self, owner: Uuid) -> Uuid {
        vezha_application::testing::ClusterFixture::full_cluster(&self.inner, owner).await
    }

    async fn change_owner(&self, cluster: Uuid, owner: Uuid) {
        vezha_application::testing::ClusterFixture::change_owner(&self.inner, cluster, owner).await;
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        vezha_application::testing::ClusterFixture::remove_cluster(&self.inner, cluster).await;
    }
}

#[async_trait]
impl vezha_application::testing::AccessFixture for RealAccessFixture {
    async fn set_member(&self, cluster: Uuid, user: Uuid, role: &str) {
        self.run(format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster}', '{user}', '{role}') \
             ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = EXCLUDED.role"
        ))
        .await;
    }

    async fn remove_member(&self, cluster: Uuid, user: Uuid) {
        self.run(format!(
            "DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{user}'"
        ))
        .await;
    }

    async fn set_standing(&self, user: Uuid, state: vezha_domain::access::OwnerState) {
        use vezha_domain::access::OwnerState;
        let (deleted, blocked, paused) = match state {
            OwnerState::Active => ("NULL", "NULL", "FALSE"),
            OwnerState::Deleted => ("NOW()", "NULL", "FALSE"),
            OwnerState::Blocked => ("NULL", "NOW()", "FALSE"),
            OwnerState::PlatformPaused => ("NULL", "NULL", "TRUE"),
            OwnerState::Missing => panic!("a user is created with its account"),
        };
        self.run(format!(
            "UPDATE app_users SET deleted_at = {deleted}, blocked_at = {blocked}, platform_paused = {paused} WHERE id = '{user}'"
        ))
        .await;
    }

    async fn set_marks(&self, user: Uuid, deleted: bool, blocked: bool, paused: bool) {
        let mark = |on: bool| if on { "NOW()" } else { "NULL" };
        self.run(format!(
            "UPDATE app_users SET deleted_at = {}, blocked_at = {}, platform_paused = {paused} WHERE id = '{user}'",
            mark(deleted),
            mark(blocked)
        ))
        .await;
    }

    async fn set_stored_admin(&self, user: Uuid, admin: bool) {
        self.run(format!(
            "UPDATE app_users SET is_admin = {admin} WHERE id = '{user}'"
        ))
        .await;
    }

    async fn grants_table(&self, present: bool) {
        self.run("DROP TABLE IF EXISTS cluster_access_grants".to_string())
            .await;
        if present {
            self.run(
                "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (cluster_id, user_id))"
                    .to_string(),
            )
            .await;
        }
    }

    async fn grant(&self, cluster: Uuid, user: Uuid) {
        self.run(format!(
            "INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{user}')"
        ))
        .await;
    }

    async fn server(&self, cluster: Uuid) -> Uuid {
        let server = Uuid::new_v4();
        self.run(format!(
            "INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 'pg2c1')"
        ))
        .await;
        server
    }

    async fn move_server(&self, server: Uuid, cluster: Uuid) {
        self.run(format!(
            "UPDATE servers SET cluster_id = '{cluster}' WHERE id = '{server}'"
        ))
        .await;
    }

    async fn remove_server(&self, server: Uuid) {
        self.run(format!("DELETE FROM servers WHERE id = '{server}'"))
            .await;
    }

    async fn pause_server(&self, server: Uuid, paused: bool) {
        self.run(format!(
            "UPDATE servers SET platform_paused = {paused} WHERE id = '{server}'"
        ))
        .await;
    }

    async fn today(&self) -> vezha_domain::datetime::Day {
        let mut conn = self.inner.inner.conn.lock().await;
        let date: time::Date = diesel::select(diesel::dsl::today)
            .get_result(&mut *conn)
            .await
            .expect("the database's date");
        vezha_domain::datetime::Day::from_date(date).expect("a supported date")
    }

    async fn licence(
        &self,
        customer: Uuid,
        spec: &vezha_application::testing::LicenceSpec,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let (level, start, end) = (
            spec.level.replace('\'', "''"),
            vezha_domain::datetime::day_to_string(spec.start),
            vezha_domain::datetime::day_to_string(spec.end),
        );
        let (active, paused, deleted) = (
            spec.is_active,
            if spec.paused { "NOW()" } else { "NULL" },
            if spec.deleted { "NOW()" } else { "NULL" },
        );
        self.run(format!(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, is_active, \
             paused_at, deleted_at) VALUES ('{id}', '{customer}', '{level}', '{start}', 1, '{end}', '{customer}', {active}, {paused}, {deleted})"
        ))
        .await;
        id
    }

    async fn change_licence(&self, licence: Uuid, spec: &vezha_application::testing::LicenceSpec) {
        let (level, start, end) = (
            spec.level.replace('\'', "''"),
            vezha_domain::datetime::day_to_string(spec.start),
            vezha_domain::datetime::day_to_string(spec.end),
        );
        let (active, paused, deleted) = (
            spec.is_active,
            if spec.paused { "NOW()" } else { "NULL" },
            if spec.deleted { "NOW()" } else { "NULL" },
        );
        self.run(format!(
            "UPDATE licenses SET level = '{level}', start_date = '{start}', end_date = '{end}', is_active = {active}, \
             paused_at = {paused}, deleted_at = {deleted} WHERE id = '{licence}'"
        ))
        .await;
    }

    async fn assign(
        &self,
        server: Uuid,
        licence: Uuid,
        activates_at: vezha_domain::datetime::Day,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let at = vezha_domain::datetime::day_to_string(activates_at);
        // the creation instant (the tie-break of the statement's order) is the database's `now()`: a later statement has a later one
        // after any pause
        tokio::time::sleep(Duration::from_millis(3)).await;
        self.run(format!(
            "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) VALUES ('{id}', '{server}', '{licence}', '{at}')"
        ))
        .await;
        id
    }

    async fn deactivate(&self, assignment: Uuid) {
        self.run(format!(
            "UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE WHERE id = '{assignment}'"
        ))
        .await;
    }

    async fn remove_licence(&self, licence: Uuid) {
        self.run(format!("DELETE FROM licenses WHERE id = '{licence}'"))
            .await;
    }
}
