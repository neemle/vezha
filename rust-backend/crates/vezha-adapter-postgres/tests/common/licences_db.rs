//! The [`LicenceFixture`] of the licences contract suite over the REAL tables (VEZHA-29 S-RAW-11): the accounts, servers, licences and
//! assignments the port cannot make, the audit rows and the marks it does not return, the ingest mode, the removal of a server and the
//! legacy log table. Typed DSL throughout (the one exception: the legacy table does not exist in the baseline, so the test makes it and
//! fills it with a script of its own, as the backend's own tests do). "Today" is the DATABASE's day in its own zone (the first statement of
//! the transaction that reads it resets the session's zone, as the adapter's units do).

use async_trait::async_trait;
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use time::Date;
use uuid::Uuid;
use vezha_adapter_postgres::schema::{
    app_users, audit_log, clusters, licenses, server_license_assignments, servers,
};
use vezha_adapter_postgres::set_config;
use vezha_application::testing::{
    HeldAssignment, LicenceAuditEntry, LicenceFixture, LicenceMarks, LicenceServerRef,
    LifecycleLicenceSpec, day_after,
};
use vezha_domain::datetime::{self, Day};

/// The fixture over one connection of its own.
pub struct RealLicenceFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
}

impl RealLicenceFixture {
    pub async fn connect(url: &str) -> Self {
        Self {
            conn: tokio::sync::Mutex::new(
                AsyncPgConnection::establish(url)
                    .await
                    .expect("the fixture's connection"),
            ),
        }
    }

    async fn today_of(conn: &mut AsyncPgConnection) -> Day {
        let date = conn
            .transaction::<Date, diesel::result::Error, _>(async |tx: &mut AsyncPgConnection| {
                diesel::select(set_config("TimeZone", None::<String>, true))
                    .execute(tx)
                    .await?;
                diesel::select(diesel::dsl::today)
                    .get_result::<Date>(tx)
                    .await
            })
            .await
            .expect("the database's today");
        Day::from_date(date).expect("a supported day")
    }
}

#[async_trait]
impl LicenceFixture for RealLicenceFixture {
    async fn today(&self) -> Day {
        let mut conn = self.conn.lock().await;
        Self::today_of(&mut conn).await
    }

    async fn account(&self) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(app_users::table)
            .values((
                app_users::id.eq(id),
                app_users::email.eq(format!("{id}@sraw11.test")),
                app_users::password.eq("x"),
                app_users::name.eq("sraw11"),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an account");
        id
    }

    async fn server(&self) -> LicenceServerRef {
        let owner = self.account().await;
        let (cluster, server) = (Uuid::new_v4(), Uuid::new_v4());
        let mut conn = self.conn.lock().await;
        diesel::insert_into(clusters::table)
            .values((
                clusters::id.eq(cluster),
                clusters::owner_id.eq(owner),
                clusters::name.eq("sraw11"),
                clusters::offline_threshold_seconds.eq(60),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a cluster");
        diesel::insert_into(servers::table)
            .values((
                servers::id.eq(server),
                servers::cluster_id.eq(cluster),
                servers::name.eq(format!("server-{server}")),
                servers::ingest_mode.eq("Passive"),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a server");
        LicenceServerRef { cluster, server }
    }

    async fn licence(&self, spec: LifecycleLicenceSpec) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        let today = Self::today_of(&mut conn).await;
        let now = time::OffsetDateTime::now_utc();
        diesel::insert_into(licenses::table)
            .values((
                licenses::id.eq(id),
                licenses::customer_id.eq(spec.customer),
                licenses::level.eq(spec.level),
                licenses::start_date.eq(day_after(today, spec.start).as_date()),
                licenses::duration_months.eq(12),
                licenses::end_date.eq(day_after(today, spec.end).as_date()),
                licenses::paused_at.eq(spec.paused.then_some(now)),
                licenses::pause_reason.eq(spec.paused.then_some("planted")),
                licenses::created_by_user_id.eq(spec.customer),
                licenses::is_active.eq(!spec.cancelled),
                licenses::cancelled_at.eq(spec.cancelled.then_some(now)),
                licenses::cancel_reason.eq(spec.cancelled.then_some("planted")),
                licenses::deleted_at.eq(spec.deleted.then_some(now)),
                licenses::is_trial.eq(spec.trial),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a licence");
        id
    }

    async fn assignment(
        &self,
        server: Uuid,
        licence: Uuid,
        activates: i64,
        deactivated: Option<i64>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        let today = Self::today_of(&mut conn).await;
        diesel::insert_into(server_license_assignments::table)
            .values((
                server_license_assignments::id.eq(id),
                server_license_assignments::server_id.eq(server),
                server_license_assignments::license_id.eq(licence),
                server_license_assignments::activates_at.eq(day_after(today, activates).as_date()),
                server_license_assignments::deactivated_at
                    .eq(deactivated.map(|d| day_after(today, d).as_date())),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an assignment");
        id
    }

    async fn held(&self, server: Uuid) -> Vec<HeldAssignment> {
        let mut conn = self.conn.lock().await;
        let today = Self::today_of(&mut conn).await;
        let offset =
            |date: Date| datetime::days_between(Day::from_date(date).expect("a day"), today);
        let rows = server_license_assignments::table
            .filter(server_license_assignments::server_id.eq(server))
            .order((
                server_license_assignments::activates_at.asc(),
                server_license_assignments::id.asc(),
            ))
            .select((
                server_license_assignments::id,
                server_license_assignments::license_id,
                server_license_assignments::activates_at,
                server_license_assignments::deactivated_at,
            ))
            .load::<(Uuid, Uuid, Date, Option<Date>)>(&mut *conn)
            .await
            .expect("read the assignments");
        rows.into_iter()
            .map(|(id, licence, activates, deactivated)| HeldAssignment {
                id,
                licence,
                activates: offset(activates),
                deactivated: deactivated.map(offset),
            })
            .collect()
    }

    async fn marks(&self, licence: Uuid) -> Option<LicenceMarks> {
        let mut conn = self.conn.lock().await;
        licenses::table
            .filter(licenses::id.eq(licence))
            .select((
                licenses::is_active,
                licenses::paused_at.is_not_null(),
                licenses::cancelled_at.is_not_null(),
                licenses::deleted_at.is_not_null(),
                licenses::pause_reason,
            ))
            .first::<(bool, bool, bool, bool, Option<String>)>(&mut *conn)
            .await
            .optional()
            .expect("read the marks")
            .map(
                |(is_active, paused, cancelled, deleted, pause_reason)| LicenceMarks {
                    is_active,
                    paused,
                    cancelled,
                    deleted,
                    pause_reason,
                },
            )
    }

    async fn audit_of(&self, cluster: Uuid) -> Vec<LicenceAuditEntry> {
        let mut conn = self.conn.lock().await;
        let rows = audit_log::table
            .filter(audit_log::cluster_id.eq(cluster))
            .order((audit_log::created_at.asc(), audit_log::action.asc()))
            .select((
                audit_log::action,
                audit_log::actor_id,
                audit_log::resource_type,
                audit_log::resource_id,
                audit_log::metadata,
                audit_log::ip,
            ))
            .load::<(
                String,
                Uuid,
                String,
                Option<Uuid>,
                Option<serde_json::Value>,
                Option<String>,
            )>(&mut *conn)
            .await
            .expect("read the audit rows");
        rows.into_iter()
            .map(|(action, actor, resource_type, resource, metadata, ip)| {
                let mut pairs: Vec<(String, String)> = match metadata {
                    Some(serde_json::Value::Object(map)) => map
                        .into_iter()
                        .map(|(k, v)| (k, v.as_str().expect("a string value").to_string()))
                        .collect(),
                    _ => Vec::new(),
                };
                pairs.sort();
                LicenceAuditEntry {
                    action,
                    actor,
                    resource_type,
                    resource,
                    metadata: pairs,
                    ip,
                }
            })
            .collect()
    }

    async fn ingest_active(&self, server: Uuid) -> bool {
        let mut conn = self.conn.lock().await;
        servers::table
            .filter(servers::id.eq(server))
            .select(servers::ingest_mode)
            .first::<String>(&mut *conn)
            .await
            .optional()
            .expect("read the ingest mode")
            .is_some_and(|mode| mode == "Active")
    }

    async fn remove_server(&self, server: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::delete(servers::table.filter(servers::id.eq(server)))
            .execute(&mut *conn)
            .await
            .expect("remove a server");
    }

    async fn legacy_log(&self, rows: &[(Uuid, Option<Uuid>, i64, &'static str)]) {
        let mut conn = self.conn.lock().await;
        let today = Self::today_of(&mut conn).await;
        let mut script = String::from(
            "CREATE TABLE IF NOT EXISTS daily_license_logs (id uuid PRIMARY KEY, server_id uuid NOT NULL, license_id uuid NULL, \
             date date NOT NULL, level text NOT NULL);",
        );
        for (server, licence, offset, level) in rows {
            script.push_str(&format!(
                "INSERT INTO daily_license_logs (id, server_id, license_id, date, level) VALUES ('{}', '{}', {}, '{}', '{}');",
                Uuid::new_v4(),
                server,
                licence.map_or("NULL".to_string(), |l| format!("'{l}'")),
                day_after(today, *offset).as_date(),
                level
            ));
        }
        conn.batch_execute(&script)
            .await
            .expect("make and fill the legacy log table");
    }
}
