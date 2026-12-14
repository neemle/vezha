//! The [`AdminReadFixture`] of the platform-admin read contract suite over the REAL tables (VEZHA-29 S-RAW-9): the accounts, clusters,
//! servers, licences, assignments, incidents, rules and geo blocks the port only reads, and the metric samples of a second database that
//! stands for the metrics one. Typed DSL throughout: the fixture adds no SQL string (the one `CREATE TABLE` of the metrics stand-in is
//! test setup, in test code).

use async_trait::async_trait;
use diesel::dsl::{now, today as db_today};
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::sql_types::Timestamptz;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;
use vezha_adapter_postgres::schema::{
    alert_rules, app_users, clusters, geo_blocks, global_geo_blocks, incidents, licenses,
    metric_samples, server_license_assignments, servers,
};
use vezha_application::testing::{
    AdminAccountSpec, AdminClusterSpec, AdminLicenceSpec, AdminReadFixture, AdminServerSpec,
    at_minutes,
};
use vezha_domain::datetime::{self, Day, Timestamp};

/// The fixture over a connection of its own to the business database and, when there is one, a connection to the metrics database.
pub struct RealAdminReadFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
    metrics: Option<tokio::sync::Mutex<AsyncPgConnection>>,
}

/// The database's instant for the domain's (the suite writes instants as minutes after its base).
fn instant(at: Timestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(datetime::unix_secs(at)).expect("an instant in range")
}

fn minutes(m: i64) -> OffsetDateTime {
    instant(at_minutes(m))
}

impl RealAdminReadFixture {
    /// The fixture over the business database at `url`; `metrics_url` is the metrics stand-in (a database in which the `metric_samples`
    /// table is made here), or `None` for a process that has none.
    pub async fn connect(url: &str, metrics_url: Option<&str>) -> Self {
        let conn = AsyncPgConnection::establish(url)
            .await
            .expect("the fixture's connection");
        let metrics = match metrics_url {
            Some(url) => {
                let mut conn = AsyncPgConnection::establish(url)
                    .await
                    .expect("the metrics fixture's connection");
                conn.batch_execute(
                    "CREATE TABLE IF NOT EXISTS metric_samples (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, \
                     metric_value DOUBLE PRECISION NOT NULL, recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
                     labels_json TEXT NOT NULL DEFAULT '')",
                )
                .await
                .expect("the metrics stand-in");
                Some(tokio::sync::Mutex::new(conn))
            }
            None => None,
        };
        Self {
            conn: tokio::sync::Mutex::new(conn),
            metrics,
        }
    }

    async fn today_date(&self) -> Date {
        let mut conn = self.conn.lock().await;
        diesel::select(db_today)
            .get_result::<Date>(&mut *conn)
            .await
            .expect("the store's today")
    }
}

#[async_trait]
impl AdminReadFixture for RealAdminReadFixture {
    async fn tag(&self) -> String {
        Uuid::new_v4().simple().to_string()[..12].to_string()
    }

    async fn today(&self) -> Day {
        Day::from_date(self.today_date().await).expect("a day in range")
    }

    async fn account(&self, tag: &str, spec: &AdminAccountSpec) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(app_users::table)
            .values((
                app_users::id.eq(id),
                app_users::email.eq(format!("{}.{tag}@admin-read.test", spec.local)),
                app_users::password.eq("x"),
                app_users::name.eq(&spec.name),
                app_users::is_admin.eq(spec.is_admin),
                app_users::created_at.eq(minutes(spec.created_minutes)),
                app_users::license_level.eq(&spec.level),
                app_users::license_expires_at.eq(spec.expires.then(|| minutes(2_000_000))),
                app_users::platform_paused.eq(spec.paused),
                app_users::ip_mismatch_policy.eq(&spec.policy),
                app_users::blocked_at.eq(spec.blocked.then(|| minutes(1_000_000))),
                app_users::deleted_at.eq(spec.deleted.then(|| minutes(1_000_001))),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an account");
        id
    }

    async fn cluster(&self, owner: Uuid, spec: &AdminClusterSpec) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(clusters::table)
            .values((
                clusters::id.eq(id),
                clusters::owner_id.eq(owner),
                clusters::name.eq(&spec.name),
                clusters::offline_threshold_seconds.eq(60),
                clusters::created_at.eq(minutes(spec.created_minutes)),
                clusters::selected_charts_json.eq(spec.charts.clone()),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a cluster");
        id
    }

    async fn server(&self, cluster: Uuid, spec: &AdminServerSpec) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(servers::table)
            .values((
                servers::id.eq(id),
                servers::cluster_id.eq(cluster),
                servers::name.eq(&spec.name),
                servers::created_at.eq(minutes(spec.created_minutes)),
                servers::hostname.eq(spec.hostname.clone()),
                servers::os.eq(spec.os.clone()),
                servers::pinned_ip.eq(spec.pinned_ip.clone()),
                servers::platform_paused.eq(spec.paused),
                servers::ingest_mode.eq(&spec.ingest_mode),
                servers::alias.eq(spec.alias.clone()),
                servers::ip_stick_mode.eq(spec.ip_stick),
                servers::last_seen_at.eq(spec.last_seen_minutes.map(minutes)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a server");
        id
    }

    async fn licence(&self, customer: Uuid, spec: &AdminLicenceSpec) -> Uuid {
        let id = Uuid::new_v4();
        let today = self.today_date().await;
        let mut conn = self.conn.lock().await;
        diesel::insert_into(licenses::table)
            .values((
                licenses::id.eq(id),
                licenses::customer_id.eq(customer),
                licenses::level.eq(&spec.level),
                licenses::start_date.eq(today + Duration::days(spec.start)),
                licenses::duration_months.eq(12),
                licenses::end_date.eq(today + Duration::days(spec.end)),
                licenses::paused_at.eq(spec.paused.then(|| minutes(1_000_000))),
                licenses::pause_reason.eq(spec.paused.then(|| "paused".to_string())),
                licenses::created_by_user_id.eq(customer),
                licenses::created_at.eq(minutes(spec.created_minutes)),
                licenses::is_active.eq(!spec.cancelled),
                licenses::cancelled_at.eq(spec.cancelled.then(|| minutes(1_000_000))),
                licenses::cancel_reason.eq(spec.cancelled.then(|| "cancelled".to_string())),
                licenses::cancel_comment.eq(spec.cancelled.then(|| "comment".to_string())),
                licenses::deleted_at.eq(spec.deleted.then(|| minutes(1_000_001))),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a licence");
        id
    }

    async fn assign(
        &self,
        server: Uuid,
        licence: Uuid,
        activates: i64,
        deactivated: Option<i64>,
        created_minutes: i64,
    ) {
        let today = self.today_date().await;
        let mut conn = self.conn.lock().await;
        diesel::insert_into(server_license_assignments::table)
            .values((
                server_license_assignments::id.eq(Uuid::new_v4()),
                server_license_assignments::server_id.eq(server),
                server_license_assignments::license_id.eq(licence),
                server_license_assignments::activates_at.eq(today + Duration::days(activates)),
                server_license_assignments::deactivated_at
                    .eq(deactivated.map(|d| today + Duration::days(d))),
                server_license_assignments::created_at.eq(minutes(created_minutes)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an assignment");
    }

    async fn incident(
        &self,
        cluster: Uuid,
        title: &str,
        created_minutes: i64,
        started_minutes: Option<i64>,
        ended_minutes: Option<i64>,
    ) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(incidents::table)
            .values((
                incidents::id.eq(Uuid::new_v4()),
                incidents::cluster_id.eq(cluster),
                incidents::title.eq(title),
                incidents::created_at.eq(minutes(created_minutes)),
                incidents::started_at.eq(started_minutes.map(minutes)),
                incidents::ended_at.eq(ended_minutes.map(minutes)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an incident");
    }

    async fn alert_rule(&self, cluster: Uuid, user: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(alert_rules::table)
            .values((
                alert_rules::id.eq(Uuid::new_v4()),
                alert_rules::user_id.eq(user),
                alert_rules::cluster_id.eq(cluster),
                alert_rules::metric_key.eq("cpu.total"),
                alert_rules::comparator.eq(">"),
                alert_rules::warn_enabled.eq(true),
                alert_rules::warn_threshold.eq(70),
                alert_rules::crit_enabled.eq(true),
                alert_rules::crit_threshold.eq(90),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an alert rule");
    }

    async fn geo_block(&self, customer: Uuid, level: &str, code: &str, created_minutes: i64) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(geo_blocks::table)
            .values((
                geo_blocks::id.eq(Uuid::new_v4()),
                geo_blocks::customer_id.eq(customer),
                geo_blocks::level.eq(level),
                geo_blocks::code.eq(code),
                geo_blocks::created_at.eq(minutes(created_minutes)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a geo block");
    }

    async fn global_geo_block(
        &self,
        level: &str,
        code: &str,
        block_type: &str,
        created_minutes: i64,
    ) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(global_geo_blocks::table)
            .values((
                global_geo_blocks::id.eq(Uuid::new_v4()),
                global_geo_blocks::level.eq(level),
                global_geo_blocks::code.eq(code),
                global_geo_blocks::block_type.eq(block_type),
                global_geo_blocks::created_at.eq(minutes(created_minutes)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a global geo block");
    }

    async fn metric_sample(&self, server_key: &str, secs_ago: i64) -> bool {
        let Some(metrics) = &self.metrics else {
            return false;
        };
        let mut conn = metrics.lock().await;
        diesel::insert_into(metric_samples::table)
            .values((
                metric_samples::server_id.eq(server_key),
                metric_samples::metric_key.eq("cpu.total"),
                metric_samples::metric_value.eq(1.0),
                metric_samples::recorded_at.eq(now.into_sql::<Timestamptz>()
                    - PgInterval::from_microseconds(secs_ago * 1_000_000)),
                metric_samples::labels_json.eq(""),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a metric sample");
        true
    }

    fn has_metrics(&self) -> bool {
        self.metrics.is_some()
    }
}
