//! Helpers of the migration facility's tests (VEZHA-29 S-RAW-1): an EMPTY database of the test's own (the baseline is the migrator's job
//! here, not the fixture's), a migration source written in Rust (the test sets of the failure paths: a migration that fails half way, one
//! that sleeps, one that runs inside a transaction when it must not), and a catalogue fingerprint two databases are compared by.

use std::fmt;
use std::time::Duration;

use diesel::connection::SimpleConnection;
use diesel::migration::{
    Migration, MigrationMetadata, MigrationName, MigrationSource, MigrationVersion,
};
use diesel::pg::Pg;
use diesel::sql_types::Text;
use diesel::{QueryableByName, connection::BoxableConnection};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::MigrationLimits;

use super::database_url;
use super::favorites_db::url_for_database;

/// The limits of a test: the production values of the start-up, except the connect bound (a test server is local).
pub fn limits() -> MigrationLimits {
    MigrationLimits {
        connect: Duration::from_secs(10),
        phase: Duration::from_secs(120),
        lock_timeout: Duration::from_secs(30),
        statement_timeout: Duration::from_secs(60),
        idle_in_transaction_timeout: Duration::from_secs(60),
    }
}

/// A database with nothing in it, dropped with the value.
pub struct EmptyDb {
    name: String,
    admin_url: String,
    url: String,
}

impl EmptyDb {
    pub async fn create() -> Self {
        let admin_url = database_url();
        let name = format!("vezha_sraw1_{}", Uuid::new_v4().simple());
        let url = url_for_database(&admin_url, &name);
        let mut admin = AsyncPgConnection::establish(&admin_url)
            .await
            .expect("the admin connection of the disposable server");
        admin
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .expect("create the test database");
        Self {
            name,
            admin_url,
            url,
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn admin_url(&self) -> &str {
        &self.admin_url
    }

    pub async fn connect(&self) -> AsyncPgConnection {
        AsyncPgConnection::establish(&self.url)
            .await
            .expect("a connection to the test database")
    }
}

impl Drop for EmptyDb {
    fn drop(&mut self) {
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

#[derive(Clone)]
struct Name(String);

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl MigrationName for Name {
    fn version(&self) -> MigrationVersion<'_> {
        MigrationVersion::from(self.0.split('_').next().expect("a version").to_string())
    }
}

/// One migration written in Rust: the SQL of its `up` and `down`, and whether it runs in a transaction.
#[derive(Clone)]
pub struct TestMigration {
    name: Name,
    up: String,
    down: String,
    in_transaction: bool,
}

impl TestMigration {
    pub fn new(name: &str, up: &str, down: &str, in_transaction: bool) -> Self {
        Self {
            name: Name(name.to_string()),
            up: up.to_string(),
            down: down.to_string(),
            in_transaction,
        }
    }
}

impl MigrationMetadata for TestMigration {
    fn run_in_transaction(&self) -> bool {
        self.in_transaction
    }
}

impl Migration<Pg> for TestMigration {
    fn run(&self, conn: &mut dyn BoxableConnection<Pg>) -> diesel::migration::Result<()> {
        conn.batch_execute(&self.up)?;
        Ok(())
    }

    fn revert(&self, conn: &mut dyn BoxableConnection<Pg>) -> diesel::migration::Result<()> {
        conn.batch_execute(&self.down)?;
        Ok(())
    }

    fn metadata(&self) -> &dyn MigrationMetadata {
        self
    }

    fn name(&self) -> &dyn MigrationName {
        &self.name
    }
}

/// A set of [`TestMigration`]s (the order is the order of the names).
#[derive(Clone)]
pub struct TestSource(pub Vec<TestMigration>);

impl MigrationSource<Pg> for TestSource {
    fn migrations(&self) -> diesel::migration::Result<Vec<Box<dyn Migration<Pg>>>> {
        Ok(self
            .0
            .iter()
            .cloned()
            .map(|m| Box::new(m) as Box<dyn Migration<Pg>>)
            .collect())
    }
}

#[derive(QueryableByName)]
struct Line {
    #[diesel(sql_type = Text)]
    line: String,
}

/// Everything the schema of a database is, as sorted text lines, without the facility's own bookkeeping and without anything a database
/// gets from its name or its time of creation: the columns (table, position, name, type, default, nullability), the indexes (their
/// definitions), the constraints (their definitions), the triggers, the functions (their definitions) and the sequences. Two databases
/// whose fingerprints are equal are column-for-column, index-for-index and constraint-for-constraint equal.
pub async fn fingerprint(conn: &mut AsyncPgConnection) -> Vec<String> {
    let queries = [
        "SELECT 'column ' || table_name || ' ' || lpad(ordinal_position::text, 3, '0') || ' ' || column_name || ' ' || data_type || ' ' \
         || coalesce(character_maximum_length::text, '-') || ' ' || is_nullable || ' ' || coalesce(column_default, '-') || ' ' \
         || coalesce(is_generated, '-') || ' ' || coalesce(generation_expression, '-') AS line \
         FROM information_schema.columns WHERE table_schema = 'public' AND table_name <> '__diesel_schema_migrations'",
        "SELECT 'index ' || indexdef AS line FROM pg_indexes WHERE schemaname = 'public' AND tablename <> '__diesel_schema_migrations'",
        "SELECT 'constraint ' || c.conrelid::regclass::text || ' ' || c.conname || ' ' || pg_get_constraintdef(c.oid) AS line \
         FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace \
         WHERE n.nspname = 'public' AND c.conrelid <> 0 AND c.conrelid::regclass::text <> '__diesel_schema_migrations'",
        "SELECT 'trigger ' || pg_get_triggerdef(t.oid) AS line FROM pg_trigger t WHERE NOT t.tgisinternal",
        "SELECT 'function ' || pg_get_functiondef(p.oid) AS line FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'public' AND p.prokind = 'f'",
        "SELECT 'sequence ' || sequencename AS line FROM pg_sequences WHERE schemaname = 'public'",
        "SELECT 'table ' || tablename AS line FROM pg_tables WHERE schemaname = 'public' AND tablename <> '__diesel_schema_migrations'",
    ];
    let mut lines = Vec::new();
    for q in queries {
        let rows: Vec<Line> = diesel::sql_query(q)
            .load(conn)
            .await
            .unwrap_or_else(|e| panic!("`{q}`: {e}"));
        lines.extend(rows.into_iter().map(|r| r.line));
    }
    lines.sort();
    lines
}

/// Is this line of a [`fingerprint`] one that the migrations AFTER the baseline add to what the old start-up built: the helper function
/// (migration 9), the two columns of each of the three views of the customers list (10), the four foreign-key indexes (11 to 14)? There are
/// 1 + 6 + 4 such lines in a migrated database (VEZHA-29 S-RAW-9b).
pub fn added_by_a_migration(line: &str) -> bool {
    let views = [
        "vezha_cluster_counts",
        "vezha_server_counts",
        "vezha_license_counts",
    ];
    let indexes = [
        "idx_clusters_owner_id",
        "idx_servers_cluster_id",
        "idx_licenses_customer_id",
        "idx_alert_rules_cluster_id",
    ];
    line.contains("vezha_interval_secs")
        || views
            .iter()
            .any(|v| line.starts_with(&format!("column {v} ")))
        || (line.starts_with("index ")
            && indexes
                .iter()
                .any(|i| line.contains(&format!(" INDEX {i} "))))
}

/// How many of the relations NAMED (a view, an index, a table: `pg_class` holds them all) the database has: the typed catalogue, no SQL text
/// (VEZHA-29 S-RAW-9b).
pub async fn relations_named(conn: &mut AsyncPgConnection, names: &[&str]) -> i64 {
    use diesel::{ExpressionMethods, QueryDsl};
    use vezha_adapter_postgres::catalog::pg_class;
    pg_class::table
        .filter(pg_class::relname.eq_any(names))
        .count()
        .get_result::<i64>(conn)
        .await
        .expect("the catalogue")
}

/// The versions recorded in the facility's table, sorted.
pub async fn recorded_versions(conn: &mut AsyncPgConnection) -> Vec<String> {
    let rows: Vec<Line> = diesel::sql_query(
        "SELECT version::text AS line FROM __diesel_schema_migrations ORDER BY version",
    )
    .load(conn)
    .await
    .expect("the bookkeeping table");
    rows.into_iter().map(|r| r.line).collect()
}

/// One text value of a one-row query.
pub async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<Line> = diesel::sql_query(sql)
        .load(conn)
        .await
        .unwrap_or_else(|e| panic!("`{sql}`: {e}"));
    rows.into_iter().next().map(|r| r.line).unwrap_or_default()
}

pub async fn exec(conn: &mut AsyncPgConnection, sql: &str) {
    conn.batch_execute(sql)
        .await
        .unwrap_or_else(|e| panic!("`{}`: {e}", &sql[..sql.len().min(100)]));
}
