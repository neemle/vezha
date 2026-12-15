//! The fixtures of the two S-RAW-7 contract suites over the REAL tables (VEZHA-29 S-RAW-7): [`RealRegistryFixture`] (clusters, servers,
//! incidents, codes, the legacy table, the planted triggers of the atomicity proof) and [`RealAgentFixture`] (accounts, servers, licences,
//! geo blocks, the passing of time). Typed DSL for every row; the only SQL texts are the DDL of the legacy table and of the planted
//! triggers (test code: the atomicity proof needs a trigger that refuses one step of the delete).

use async_trait::async_trait;
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use time::{Date, Duration as TimeDuration, OffsetDateTime};
use uuid::Uuid;
use vezha_adapter_postgres::schema::{
    app_users, bootstrap_tokens, clusters, geo_blocks, global_geo_blocks, incident_events,
    incidents, licenses, otps, server_license_assignments, server_reconnect_otps, servers,
};
use vezha_application::testing::{
    AccountMark, AgentFixture, DeleteStep, Held, Marks, RegistryFixture,
};
use vezha_domain::datetime::{self, Day};

mod legacy {
    diesel::table! {
        enrollment_otps (id) {
            id -> Uuid,
            server_id -> Nullable<Uuid>,
        }
    }
}

const REFUSE: &str = "CREATE OR REPLACE FUNCTION sraw7_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'sraw7 refuses' USING ERRCODE = 'P0001'; END $$;";

async fn owner_account(conn: &mut AsyncPgConnection) -> Uuid {
    let id = Uuid::new_v4();
    diesel::insert_into(app_users::table)
        .values((
            app_users::id.eq(id),
            app_users::email.eq(format!("{id}@sraw7.test")),
            app_users::password.eq("x"),
            app_users::name.eq("sraw7"),
        ))
        .execute(conn)
        .await
        .expect("insert an account");
    id
}

async fn new_cluster(conn: &mut AsyncPgConnection, owner: Uuid, collectors: Option<&str>) -> Uuid {
    let id = Uuid::new_v4();
    diesel::insert_into(clusters::table)
        .values((
            clusters::id.eq(id),
            clusters::owner_id.eq(owner),
            clusters::name.eq("sraw7"),
            clusters::offline_threshold_seconds.eq(60),
            clusters::enabled_collectors_json.eq(collectors),
        ))
        .execute(conn)
        .await
        .expect("insert a cluster");
    id
}

async fn new_server(conn: &mut AsyncPgConnection, cluster: Uuid, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    diesel::insert_into(servers::table)
        .values((
            servers::id.eq(id),
            servers::cluster_id.eq(cluster),
            servers::name.eq(name),
        ))
        .execute(conn)
        .await
        .expect("insert a server");
    id
}

// ---------------------------------------------------------------------------------------------------------------------------------

/// The registry fixture over one connection of its own.
pub struct RealRegistryFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
}

impl RealRegistryFixture {
    pub async fn connect(url: &str) -> Self {
        Self {
            conn: tokio::sync::Mutex::new(
                AsyncPgConnection::establish(url)
                    .await
                    .expect("the fixture's connection"),
            ),
        }
    }
}

#[async_trait]
impl RegistryFixture for RealRegistryFixture {
    async fn cluster(&self) -> Uuid {
        let mut conn = self.conn.lock().await;
        let owner = owner_account(&mut conn).await;
        new_cluster(&mut conn, owner, None).await
    }

    async fn server(&self, cluster: Uuid, name: &str) -> Uuid {
        let mut conn = self.conn.lock().await;
        let id = new_server(&mut conn, cluster, name).await;
        // two servers made one after the other differ in `created_at` (the default is `now()` of the statement: separate statements)
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        id
    }

    async fn incident(&self, server: Uuid, events: usize) {
        let mut conn = self.conn.lock().await;
        let cluster: Uuid = servers::table
            .find(server)
            .select(servers::cluster_id)
            .first(&mut *conn)
            .await
            .expect("the server's cluster");
        let id = Uuid::new_v4();
        diesel::insert_into(incidents::table)
            .values((
                incidents::id.eq(id),
                incidents::cluster_id.eq(cluster),
                incidents::title.eq("sraw7"),
                incidents::server_id.eq(Some(server)),
                incidents::type_.eq("Alert"),
                incidents::severity.eq("warning"),
                incidents::is_global.eq(false),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an incident");
        for n in 0..events {
            diesel::insert_into(incident_events::table)
                .values((
                    incident_events::id.eq(Uuid::new_v4()),
                    incident_events::incident_id.eq(id),
                    incident_events::event_type.eq("Opened"),
                    incident_events::message.eq(format!("event {n}")),
                ))
                .execute(&mut *conn)
                .await
                .expect("insert an event");
        }
    }

    async fn reconnect_code(&self, server: Uuid) {
        let mut conn = self.conn.lock().await;
        let later = OffsetDateTime::now_utc() + TimeDuration::hours(1);
        diesel::insert_into(server_reconnect_otps::table)
            .values((
                server_reconnect_otps::server_id.eq(server),
                server_reconnect_otps::otp.eq("123456"),
                server_reconnect_otps::expires_at.eq(later),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert the per-table code");
        diesel::insert_into(otps::table)
            .values((
                otps::otp_type.eq("server_reconnect"),
                otps::subject_id.eq(server),
                otps::otp.eq("123456"),
                otps::expires_at.eq(later),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert the unified code");
    }

    async fn legacy_row(&self, server: Uuid) {
        let mut conn = self.conn.lock().await;
        conn.batch_execute(
            "CREATE TABLE IF NOT EXISTS enrollment_otps (id UUID PRIMARY KEY, server_id UUID REFERENCES servers(id))",
        )
        .await
        .expect("the legacy table");
        diesel::insert_into(legacy::enrollment_otps::table)
            .values((
                legacy::enrollment_otps::id.eq(Uuid::new_v4()),
                legacy::enrollment_otps::server_id.eq(Some(server)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a legacy row");
    }

    async fn held(&self, server: Uuid) -> Held {
        let mut conn = self.conn.lock().await;
        let present = servers::table
            .find(server)
            .select(servers::id)
            .first::<Uuid>(&mut *conn)
            .await
            .optional()
            .expect("the server")
            .is_some();
        let ids: Vec<Uuid> = incidents::table
            .filter(incidents::server_id.eq(Some(server)))
            .select(incidents::id)
            .load(&mut *conn)
            .await
            .expect("incidents");
        let events: i64 = incident_events::table
            .filter(incident_events::incident_id.eq_any(&ids))
            .count()
            .get_result(&mut *conn)
            .await
            .expect("events");
        let codes: i64 = otps::table
            .filter(otps::otp_type.eq("server_reconnect"))
            .filter(otps::subject_id.eq(server))
            .count()
            .get_result(&mut *conn)
            .await
            .expect("codes");
        let legacy_rows: i64 = legacy::enrollment_otps::table
            .filter(legacy::enrollment_otps::server_id.eq(Some(server)))
            .count()
            .get_result(&mut *conn)
            .await
            .unwrap_or(0);
        Held {
            server: present,
            incidents: ids.len(),
            events: events as usize,
            codes: codes as usize,
            legacy: legacy_rows as usize,
        }
    }

    async fn break_step(&self, step: DeleteStep) {
        let (table, event) = match step {
            DeleteStep::Events => ("incident_events", "DELETE"),
            DeleteStep::Incidents => ("incidents", "DELETE"),
            DeleteStep::Code => ("otps", "DELETE"),
            DeleteStep::Server => ("servers", "DELETE"),
        };
        let mut conn = self.conn.lock().await;
        conn.batch_execute(&format!(
            "{REFUSE} CREATE TRIGGER sraw7_refuse_step BEFORE {event} ON {table} FOR EACH ROW EXECUTE FUNCTION sraw7_refuse();"
        ))
        .await
        .expect("plant the trigger");
    }

    async fn repair(&self) {
        let mut conn = self.conn.lock().await;
        for table in ["incident_events", "incidents", "otps", "servers"] {
            conn.batch_execute(&format!(
                "DROP TRIGGER IF EXISTS sraw7_refuse_step ON {table};"
            ))
            .await
            .expect("remove the trigger");
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------

/// The agent fixture over one connection of its own.
pub struct RealAgentFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
}

impl RealAgentFixture {
    pub async fn connect(url: &str) -> Self {
        Self {
            conn: tokio::sync::Mutex::new(
                AsyncPgConnection::establish(url)
                    .await
                    .expect("the fixture's connection"),
            ),
        }
    }
}

fn day_of(date: Date) -> Day {
    Day::from_date(date).expect("a day in range")
}

#[async_trait]
impl AgentFixture for RealAgentFixture {
    async fn account(&self, mark: AccountMark, policy: &str) -> Uuid {
        let mut conn = self.conn.lock().await;
        let id = owner_account(&mut conn).await;
        let at = OffsetDateTime::now_utc();
        diesel::update(app_users::table.find(id))
            .set((
                app_users::ip_mismatch_policy.eq(policy),
                app_users::deleted_at.eq((mark == AccountMark::Deleted).then_some(at)),
                app_users::blocked_at.eq((mark == AccountMark::Blocked).then_some(at)),
                app_users::platform_paused.eq(mark == AccountMark::Paused),
            ))
            .execute(&mut *conn)
            .await
            .expect("mark the account");
        id
    }

    async fn cluster(&self, owner: Uuid, collectors: Option<&str>) -> Uuid {
        let mut conn = self.conn.lock().await;
        new_cluster(&mut conn, owner, collectors).await
    }

    async fn server(&self, cluster: Uuid) -> Uuid {
        let mut conn = self.conn.lock().await;
        new_server(&mut conn, cluster, "sraw7-agent").await
    }

    async fn mark_server(
        &self,
        server: Uuid,
        paused: bool,
        ingest: &str,
        pinned: Option<&str>,
        stick: bool,
    ) {
        let mut conn = self.conn.lock().await;
        diesel::update(servers::table.find(server))
            .set((
                servers::platform_paused.eq(paused),
                servers::ingest_mode.eq(ingest),
                servers::pinned_ip.eq(pinned),
                servers::ip_stick_mode.eq(stick),
            ))
            .execute(&mut *conn)
            .await
            .expect("mark the server");
    }

    async fn licence(
        &self,
        server: Uuid,
        level: &str,
        start: i64,
        end: i64,
        activates: i64,
        flags: (bool, bool, bool, bool),
    ) {
        let mut conn = self.conn.lock().await;
        let today: Date = diesel::select(diesel::dsl::today)
            .get_result(&mut *conn)
            .await
            .expect("today");
        let at = |days: i64| today + TimeDuration::days(days);
        let customer: Uuid = clusters::table
            .inner_join(servers::table.on(servers::cluster_id.eq(clusters::id)))
            .filter(servers::id.eq(server))
            .select(clusters::owner_id)
            .first(&mut *conn)
            .await
            .expect("the owner");
        let (active, paused, deleted, deactivated) = flags;
        let now = OffsetDateTime::now_utc();
        let licence = Uuid::new_v4();
        diesel::insert_into(licenses::table)
            .values((
                licenses::id.eq(licence),
                licenses::customer_id.eq(customer),
                licenses::level.eq(level),
                licenses::start_date.eq(at(start)),
                licenses::duration_months.eq(1),
                licenses::end_date.eq(at(end)),
                licenses::created_by_user_id.eq(customer),
                licenses::is_active.eq(active),
                licenses::paused_at.eq(paused.then_some(now)),
                licenses::deleted_at.eq(deleted.then_some(now)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a licence");
        diesel::insert_into(server_license_assignments::table)
            .values((
                server_license_assignments::id.eq(Uuid::new_v4()),
                server_license_assignments::server_id.eq(server),
                server_license_assignments::license_id.eq(licence),
                server_license_assignments::activates_at.eq(at(activates)),
                server_license_assignments::deactivated_at.eq(deactivated.then_some(today)),
            ))
            .execute(&mut *conn)
            .await
            .expect("assign the licence");
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    }

    async fn geo_block(&self, owner: Option<Uuid>, level: &str, code: &str, block_type: &str) {
        let mut conn = self.conn.lock().await;
        match owner {
            Some(owner) => {
                diesel::insert_into(geo_blocks::table)
                    .values((
                        geo_blocks::id.eq(Uuid::new_v4()),
                        geo_blocks::customer_id.eq(owner),
                        geo_blocks::level.eq(level),
                        geo_blocks::code.eq(code),
                    ))
                    .execute(&mut *conn)
                    .await
                    .expect("insert a geo block");
            }
            None => {
                diesel::insert_into(global_geo_blocks::table)
                    .values((
                        global_geo_blocks::id.eq(Uuid::new_v4()),
                        global_geo_blocks::level.eq(level),
                        global_geo_blocks::code.eq(code),
                        global_geo_blocks::block_type.eq(block_type),
                    ))
                    .execute(&mut *conn)
                    .await
                    .expect("insert a global geo block");
            }
        }
    }

    async fn marks(&self, server: Uuid) -> Marks {
        let mut conn = self.conn.lock().await;
        let long_ago = OffsetDateTime::UNIX_EPOCH + TimeDuration::days(365 * 31);
        type Row = (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<bool>,
            Option<OffsetDateTime>,
            Option<String>,
            bool,
        );
        let row: Row = servers::table
            .find(server)
            .select((
                servers::agent_version,
                servers::arch,
                servers::last_ip,
                servers::has_gui,
                servers::last_seen_at,
                servers::pinned_ip,
                servers::ip_stick_mode,
            ))
            .first(&mut *conn)
            .await
            .expect("the server's marks");
        Marks {
            agent_version: row.0,
            arch: row.1,
            last_ip: row.2,
            has_gui: row.3,
            seen: row.4.is_some_and(|t| t > long_ago),
            pinned_ip: row.5,
            stick: row.6,
        }
    }

    async fn seen_long_ago(&self, server: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::update(servers::table.find(server))
            .set(servers::last_seen_at.eq(Some(OffsetDateTime::UNIX_EPOCH)))
            .execute(&mut *conn)
            .await
            .expect("age the stamp");
    }

    async fn bootstrap_rows(&self, server: Uuid) -> usize {
        let mut conn = self.conn.lock().await;
        bootstrap_tokens::table
            .filter(bootstrap_tokens::server_id.eq(server))
            .count()
            .get_result::<i64>(&mut *conn)
            .await
            .expect("count the tokens") as usize
    }

    async fn age(&self, secs: i64) {
        // the database's clock cannot be set: every expiry moves back instead
        let mut conn = self.conn.lock().await;
        let by = PgInterval::from_microseconds(secs.saturating_mul(1_000_000));
        diesel::update(bootstrap_tokens::table)
            .set(bootstrap_tokens::expires_at.eq(bootstrap_tokens::expires_at - by))
            .execute(&mut *conn)
            .await
            .expect("age the tokens");
    }

    async fn today(&self) -> Day {
        let mut conn = self.conn.lock().await;
        let today: Date = diesel::select(diesel::dsl::today)
            .get_result(&mut *conn)
            .await
            .expect("today");
        day_of(today)
    }
}

#[allow(dead_code)]
fn _unused(_: datetime::Timestamp) {}
