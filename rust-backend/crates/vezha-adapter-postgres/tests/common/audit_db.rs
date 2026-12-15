//! VEZHA-29 S-RAW-13: the fixtures of the audit contract suites over the REAL tables (`AuditFixture` of the audit log,
//! `RetentionFixture` of the retention), on a database of the test's own (`FavoritesDb`, the baseline schema).
//!
//! Test code: the plants (a failing trigger, a renamed table) are plain SQL on the test's own connection, as in every other fixture of
//! this directory; nothing here is the application's code.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use diesel::dsl::now;
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::sql_types::Timestamptz;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::PgAuditRetention;
use vezha_adapter_postgres::schema::{app_users, audit_log, clusters};
use vezha_application::audit_retention::{AuditRetention, RetentionRun, RunBounds};
use vezha_application::testing::{AuditFixture, RetentionFixture, StoredAudit};

macro_rules! ago {
    ($secs:expr) => {
        now.into_sql::<Timestamptz>() - PgInterval::from_microseconds($secs * 1_000_000)
    };
}

async fn user_row(conn: &mut AsyncPgConnection, id: Uuid, email: &str) {
    diesel::insert_into(app_users::table)
        .values((
            app_users::id.eq(id),
            app_users::email.eq(email),
            app_users::password.eq("x"),
            app_users::name.eq("audit"),
        ))
        .execute(conn)
        .await
        .expect("insert a user");
}

async fn cluster_row(conn: &mut AsyncPgConnection, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    diesel::insert_into(clusters::table)
        .values((
            clusters::id.eq(id),
            clusters::owner_id.eq(owner),
            clusters::name.eq("audit"),
            clusters::offline_threshold_seconds.eq(60),
        ))
        .execute(conn)
        .await
        .expect("insert a cluster");
    id
}

const FAIL_INSERT: &str = "CREATE FUNCTION sraw13_fail_ins() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
     CREATE TRIGGER sraw13_fail_ins BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw13_fail_ins();";
const REPAIR_INSERT: &str =
    "DROP TRIGGER sraw13_fail_ins ON audit_log; DROP FUNCTION sraw13_fail_ins();";
const FAIL_DELETE: &str = "CREATE FUNCTION sraw13_fail_del() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
     CREATE TRIGGER sraw13_fail_del BEFORE DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw13_fail_del();";
const REPAIR_DELETE: &str =
    "DROP TRIGGER sraw13_fail_del ON audit_log; DROP FUNCTION sraw13_fail_del();";

/// The audit log fixture over the real tables.
pub struct RealAuditFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
    owner: Uuid,
}

impl RealAuditFixture {
    pub async fn connect(url: &str) -> Self {
        let mut conn = AsyncPgConnection::establish(url)
            .await
            .expect("the fixture's connection");
        let owner = Uuid::new_v4();
        user_row(&mut conn, owner, &format!("{owner}@audit.test")).await;
        Self {
            conn: tokio::sync::Mutex::new(conn),
            owner,
        }
    }
}

#[async_trait]
impl AuditFixture for RealAuditFixture {
    async fn id(&self) -> Uuid {
        Uuid::new_v4()
    }

    async fn cluster(&self) -> Uuid {
        let mut conn = self.conn.lock().await;
        cluster_row(&mut conn, self.owner).await
    }

    async fn user(&self, email: &str) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        user_row(&mut conn, id, email).await;
        id
    }

    async fn remove_user(&self, user: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::delete(app_users::table.filter(app_users::id.eq(user)))
            .execute(&mut *conn)
            .await
            .expect("delete a user");
    }

    async fn stored(&self, cluster: Uuid) -> Vec<StoredAudit> {
        let mut conn = self.conn.lock().await;
        let rows: Vec<(
            String,
            Uuid,
            String,
            String,
            Option<Uuid>,
            Option<serde_json::Value>,
            Option<String>,
        )> = audit_log::table
            .filter(audit_log::cluster_id.eq(cluster))
            .select((
                audit_log::actor_type,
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
                |(actor_type, actor_id, action, resource_type, resource_id, metadata, ip)| {
                    StoredAudit {
                        actor_type,
                        actor_id,
                        action,
                        resource_type,
                        resource_id,
                        metadata: metadata.map(|m| m.to_string()),
                        ip,
                    }
                },
            )
            .collect()
    }

    async fn insert_row(
        &self,
        cluster: Uuid,
        actor_type: &str,
        actor: Uuid,
        action: &str,
        metadata: Option<&str>,
        secs_ago: i64,
    ) {
        let metadata: Option<serde_json::Value> =
            metadata.map(|m| serde_json::from_str(m).expect("JSON"));
        let mut conn = self.conn.lock().await;
        diesel::insert_into(audit_log::table)
            .values((
                audit_log::cluster_id.eq(cluster),
                audit_log::actor_type.eq(actor_type),
                audit_log::actor_id.eq(actor),
                audit_log::action.eq(action),
                audit_log::resource_type.eq("McpToken"),
                audit_log::metadata.eq(metadata),
                audit_log::created_at.eq(ago!(secs_ago)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a row");
    }

    async fn shift(&self, cluster: Uuid, action: &str, secs_ago: i64) {
        let mut conn = self.conn.lock().await;
        diesel::update(
            audit_log::table
                .filter(audit_log::cluster_id.eq(cluster))
                .filter(audit_log::action.eq(action)),
        )
        .set(audit_log::created_at.eq(ago!(secs_ago)))
        .execute(&mut *conn)
        .await
        .expect("shift the rows");
    }

    async fn tick(&self) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    async fn set_table_present(&self, present: bool) {
        let mut conn = self.conn.lock().await;
        let sql = if present {
            "ALTER TABLE qa_audit_gone RENAME TO audit_log"
        } else {
            "ALTER TABLE audit_log RENAME TO qa_audit_gone"
        };
        conn.batch_execute(sql).await.expect("rename the table");
    }

    async fn set_inserts_fail(&self, fail: bool) {
        let mut conn = self.conn.lock().await;
        conn.batch_execute(if fail { FAIL_INSERT } else { REPAIR_INSERT })
            .await
            .expect("plant or repair");
    }
}

/// A retention store whose database can be made unreachable (the contract's `set_unreachable`): the good store, and one that dials a port
/// nobody listens on.
pub struct SwitchableRetention {
    good: PgAuditRetention,
    dead: PgAuditRetention,
    unreachable: Arc<AtomicBool>,
}

impl SwitchableRetention {
    pub fn new(url: &str) -> (Self, Arc<AtomicBool>) {
        let good = PgAuditRetention::new(&super::config(url, 1)).expect("the store");
        let dead = PgAuditRetention::new(&super::config(
            "postgres://postgres@127.0.0.1:1/postgres",
            1,
        ))
        .expect("the dead store");
        let unreachable = Arc::new(AtomicBool::new(false));
        (
            Self {
                good,
                dead,
                unreachable: unreachable.clone(),
            },
            unreachable,
        )
    }
}

#[async_trait]
impl AuditRetention for SwitchableRetention {
    async fn open_run(&self, bounds: RunBounds) -> Result<Box<dyn RetentionRun>, String> {
        if self.unreachable.load(Ordering::SeqCst) {
            self.dead.open_run(bounds).await
        } else {
            self.good.open_run(bounds).await
        }
    }
}

/// The retention fixture over the real tables.
pub struct RealRetentionFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
    holder: tokio::sync::Mutex<Option<AsyncPgConnection>>,
    url: String,
    cluster: Uuid,
    owner: Uuid,
    unreachable: Arc<AtomicBool>,
}

impl RealRetentionFixture {
    pub async fn connect(url: &str, unreachable: Arc<AtomicBool>) -> Self {
        let mut conn = AsyncPgConnection::establish(url)
            .await
            .expect("the fixture's connection");
        let owner = Uuid::new_v4();
        user_row(&mut conn, owner, &format!("{owner}@retention.test")).await;
        let cluster = cluster_row(&mut conn, owner).await;
        Self {
            conn: tokio::sync::Mutex::new(conn),
            holder: tokio::sync::Mutex::new(None),
            url: url.to_string(),
            cluster,
            owner,
            unreachable,
        }
    }

    /// The cluster and the account the fixture's rows belong to.
    pub fn cluster_and_owner(&self) -> (Uuid, Uuid) {
        (self.cluster, self.owner)
    }

    /// Inserts `n` ordinary rows older than `age_secs` in one statement (a bulk fixture for the plan tests).
    pub async fn add_many(&self, action: &str, n: i64, age_secs: i64) {
        let mut conn = self.conn.lock().await;
        conn.batch_execute(&format!(
            "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, created_at) \
             SELECT gen_random_uuid(), '{}', 'User', '{}', '{action}', 'Server', now() - make_interval(secs => {age_secs} + g) \
             FROM generate_series(1, {n}) g",
            self.cluster, self.owner
        ))
        .await
        .expect("bulk insert");
    }
}

#[async_trait]
impl RetentionFixture for RealRetentionFixture {
    async fn clear(&self) {
        let mut conn = self.conn.lock().await;
        diesel::delete(audit_log::table)
            .execute(&mut *conn)
            .await
            .expect("clear");
    }

    async fn add(&self, action: &str, age_secs: i64) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(audit_log::table)
            .values((
                audit_log::id.eq(id),
                audit_log::cluster_id.eq(self.cluster),
                audit_log::actor_id.eq(self.owner),
                audit_log::action.eq(action),
                audit_log::resource_type.eq("Server"),
                audit_log::created_at.eq(ago!(age_secs)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a row");
        id
    }

    async fn remaining(&self) -> Vec<Uuid> {
        let mut conn = self.conn.lock().await;
        audit_log::table
            .select(audit_log::id)
            .load(&mut *conn)
            .await
            .expect("read the ids")
    }

    async fn hold(&self, id: Uuid) {
        let mut other = AsyncPgConnection::establish(&self.url)
            .await
            .expect("the holder's connection");
        other.batch_execute("BEGIN").await.expect("begin");
        let _: Vec<Uuid> = audit_log::table
            .filter(audit_log::id.eq(id))
            .select(audit_log::id)
            .for_update()
            .load(&mut other)
            .await
            .expect("lock the row");
        *self.holder.lock().await = Some(other);
    }

    async fn release(&self) {
        if let Some(mut other) = self.holder.lock().await.take() {
            other.batch_execute("ROLLBACK").await.expect("rollback");
        }
    }

    async fn set_unreachable(&self, unreachable: bool) {
        self.unreachable.store(unreachable, Ordering::SeqCst);
    }

    async fn set_deletes_fail(&self, fail: bool) {
        let mut conn = self.conn.lock().await;
        conn.batch_execute(if fail { FAIL_DELETE } else { REPAIR_DELETE })
            .await
            .expect("plant or repair");
    }
}
