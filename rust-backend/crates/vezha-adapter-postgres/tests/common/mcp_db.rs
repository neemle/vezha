//! The [`McpFixture`] of the MCP store contract suite over the REAL tables (VEZHA-29 S-RAW-3): the accounts, clusters, members, servers,
//! grants and settings rows the port cannot make, the audit rows and the token marks it does not return, and the passing of time (the
//! database's clock cannot be set, so every instant stored is moved back instead). Typed DSL throughout: the fixture adds no SQL string.

use async_trait::async_trait;
use diesel::dsl::now;
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::sql_types::Timestamptz;
use diesel::upsert::excluded;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_adapter_postgres::schema::{
    app_users, audit_log, cluster_members, clusters, mcp_token_grants, mcp_tokens,
    server_mcp_settings, servers,
};
use vezha_application::testing::{
    McpAuditEntry, McpFixture, McpIdentity, McpServerSpec, TokenMarks,
};

/// The fixture over one connection of its own.
pub struct RealMcpFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
}

impl RealMcpFixture {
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

macro_rules! clock {
    () => {
        now.into_sql::<Timestamptz>()
    };
}

fn identity_bytes(identity: &McpIdentity) -> Option<Vec<u8>> {
    match identity {
        McpIdentity::Null => None,
        McpIdentity::Secret(bytes) => Some(bytes.clone()),
    }
}

#[async_trait]
impl McpFixture for RealMcpFixture {
    async fn id(&self) -> Uuid {
        Uuid::new_v4()
    }

    async fn user(&self) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(app_users::table)
            .values((
                app_users::id.eq(id),
                app_users::email.eq(format!("{id}@sraw3.test")),
                app_users::password.eq("x"),
                app_users::name.eq("sraw3"),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a user");
        id
    }

    async fn set_marks(&self, user: Uuid, deleted: bool, blocked: bool, paused: bool) {
        let at = OffsetDateTime::now_utc();
        let mut conn = self.conn.lock().await;
        diesel::update(app_users::table.filter(app_users::id.eq(user)))
            .set((
                app_users::deleted_at.eq(deleted.then_some(at)),
                app_users::blocked_at.eq(blocked.then_some(at)),
                app_users::platform_paused.eq(paused),
            ))
            .execute(&mut *conn)
            .await
            .expect("set the marks of an account");
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(clusters::table)
            .values((
                clusters::id.eq(id),
                clusters::owner_id.eq(owner),
                clusters::name.eq("sraw3"),
                clusters::offline_threshold_seconds.eq(60),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a cluster");
        id
    }

    async fn set_owner(&self, cluster: Uuid, owner: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::update(clusters::table.filter(clusters::id.eq(cluster)))
            .set(clusters::owner_id.eq(owner))
            .execute(&mut *conn)
            .await
            .expect("change the owner");
    }

    async fn set_member(&self, cluster: Uuid, user: Uuid, role: &str) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(cluster_members::table)
            .values((
                cluster_members::cluster_id.eq(cluster),
                cluster_members::user_id.eq(user),
                cluster_members::role.eq(role),
            ))
            .on_conflict((cluster_members::cluster_id, cluster_members::user_id))
            .do_update()
            .set(cluster_members::role.eq(excluded(cluster_members::role)))
            .execute(&mut *conn)
            .await
            .expect("set a member");
    }

    async fn remove_member(&self, cluster: Uuid, user: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::delete(
            cluster_members::table
                .filter(cluster_members::cluster_id.eq(cluster))
                .filter(cluster_members::user_id.eq(user)),
        )
        .execute(&mut *conn)
        .await
        .expect("remove a member");
    }

    async fn server(&self, cluster: Uuid, spec: &McpServerSpec) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(servers::table)
            .values((
                servers::id.eq(id),
                servers::cluster_id.eq(cluster),
                servers::name.eq(&spec.name),
                servers::hostname.eq(&spec.hostname),
                servers::os.eq(&spec.os),
                servers::platform_paused.eq(spec.paused),
                servers::identity_secret.eq(identity_bytes(&spec.identity)),
                servers::agent_capabilities.eq(&spec.capabilities),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a server");
        id
    }

    async fn rewrite_server(&self, server: Uuid, spec: &McpServerSpec) {
        let mut conn = self.conn.lock().await;
        diesel::update(servers::table.filter(servers::id.eq(server)))
            .set((
                servers::name.eq(&spec.name),
                servers::hostname.eq(&spec.hostname),
                servers::os.eq(&spec.os),
                servers::platform_paused.eq(spec.paused),
                servers::identity_secret.eq(identity_bytes(&spec.identity)),
                servers::agent_capabilities.eq(&spec.capabilities),
            ))
            .execute(&mut *conn)
            .await
            .expect("rewrite a server");
    }

    async fn remove_server(&self, server: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::delete(servers::table.filter(servers::id.eq(server)))
            .execute(&mut *conn)
            .await
            .expect("remove a server");
    }

    async fn grant(&self, token: Uuid, server: Uuid, level: &str, requires_approval: bool) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(mcp_token_grants::table)
            .values((
                mcp_token_grants::token_id.eq(token),
                mcp_token_grants::server_id.eq(server),
                mcp_token_grants::level.eq(level),
                mcp_token_grants::requires_approval.eq(requires_approval),
            ))
            .on_conflict((mcp_token_grants::token_id, mcp_token_grants::server_id))
            .do_update()
            .set((
                mcp_token_grants::level.eq(excluded(mcp_token_grants::level)),
                mcp_token_grants::requires_approval
                    .eq(excluded(mcp_token_grants::requires_approval)),
            ))
            .execute(&mut *conn)
            .await
            .expect("write a grant");
    }

    async fn settings_row(
        &self,
        server: Uuid,
        mode: &str,
        full_for_secs: Option<i64>,
        roots_json: &str,
    ) {
        let roots: serde_json::Value = serde_json::from_str(roots_json).expect("a JSON array");
        let mut conn = self.conn.lock().await;
        // (two statements, not a CASE: this is the fixture, the adapter's own upsert is under test elsewhere)
        diesel::delete(
            server_mcp_settings::table.filter(server_mcp_settings::server_id.eq(server)),
        )
        .execute(&mut *conn)
        .await
        .expect("clear the settings row");
        match full_for_secs {
            Some(secs) => {
                diesel::insert_into(server_mcp_settings::table)
                    .values((
                        server_mcp_settings::server_id.eq(server),
                        server_mcp_settings::mode.eq(mode),
                        server_mcp_settings::full_until
                            .eq((clock!() + PgInterval::from_microseconds(secs * 1_000_000))
                                .nullable()),
                        server_mcp_settings::roots.eq(roots),
                    ))
                    .execute(&mut *conn)
                    .await
                    .expect("write the settings row")
            }
            None => diesel::insert_into(server_mcp_settings::table)
                .values((
                    server_mcp_settings::server_id.eq(server),
                    server_mcp_settings::mode.eq(mode),
                    server_mcp_settings::roots.eq(roots),
                ))
                .execute(&mut *conn)
                .await
                .expect("write the settings row"),
        };
    }

    async fn age(&self, secs: i64) {
        let by = PgInterval::from_microseconds(secs * 1_000_000);
        let mut conn = self.conn.lock().await;
        let conn = &mut *conn;
        // (every instant the contract can see moves back by the same amount: what the database's clock reads is then `secs` later)
        diesel::update(mcp_tokens::table)
            .set((
                mcp_tokens::created_at.eq(mcp_tokens::created_at - by),
                mcp_tokens::expires_at.eq(mcp_tokens::expires_at - by),
            ))
            .execute(conn)
            .await
            .expect("age the tokens");
        diesel::update(mcp_tokens::table.filter(mcp_tokens::revoked_at.is_not_null()))
            .set(
                mcp_tokens::revoked_at
                    .eq((mcp_tokens::revoked_at.assume_not_null() - by).nullable()),
            )
            .execute(conn)
            .await
            .expect("age the revokes");
        diesel::update(mcp_tokens::table.filter(mcp_tokens::last_used_at.is_not_null()))
            .set(
                mcp_tokens::last_used_at
                    .eq((mcp_tokens::last_used_at.assume_not_null() - by).nullable()),
            )
            .execute(conn)
            .await
            .expect("age the uses");
        diesel::update(server_mcp_settings::table)
            .set(server_mcp_settings::updated_at.eq(server_mcp_settings::updated_at - by))
            .execute(conn)
            .await
            .expect("age the settings");
        diesel::update(
            server_mcp_settings::table.filter(server_mcp_settings::full_until.is_not_null()),
        )
        .set(
            server_mcp_settings::full_until
                .eq((server_mcp_settings::full_until.assume_not_null() - by).nullable()),
        )
        .execute(conn)
        .await
        .expect("age the time boxes");
        diesel::update(audit_log::table)
            .set(audit_log::created_at.eq(audit_log::created_at - by))
            .execute(conn)
            .await
            .expect("age the audit rows");
    }

    async fn audit(&self, cluster: Uuid) -> Vec<McpAuditEntry> {
        let mut conn = self.conn.lock().await;
        let rows: Vec<(
            String,
            Uuid,
            String,
            String,
            Option<Uuid>,
            Option<String>,
            Option<String>,
        )> = audit_log::table
            .filter(audit_log::cluster_id.eq(cluster))
            .order((audit_log::created_at.asc(), audit_log::action.asc()))
            .select((
                audit_log::actor_type,
                audit_log::actor_id,
                audit_log::action,
                audit_log::resource_type,
                audit_log::resource_id,
                audit_log::metadata.retrieve_as_text("status"),
                audit_log::ip,
            ))
            .load(&mut *conn)
            .await
            .expect("read the audit rows");
        rows.into_iter()
            .map(
                |(actor_type, actor_id, action, resource_type, resource_id, status, ip)| {
                    McpAuditEntry {
                        actor_type,
                        actor_id,
                        action,
                        resource_type,
                        resource_id,
                        status,
                        ip,
                    }
                },
            )
            .collect()
    }

    async fn token_marks(&self, token: Uuid) -> Option<TokenMarks> {
        let mut conn = self.conn.lock().await;
        mcp_tokens::table
            .filter(mcp_tokens::id.eq(token))
            .select((
                mcp_tokens::revoked_by,
                mcp_tokens::revoked_reason,
                mcp_tokens::token_hash,
            ))
            .first::<(Option<Uuid>, Option<String>, Vec<u8>)>(&mut *conn)
            .await
            .optional()
            .expect("read a token row")
            .map(|(revoked_by, revoked_reason, stored_hash)| TokenMarks {
                revoked_by,
                revoked_reason,
                stored_hash,
            })
    }

    async fn stored_capabilities(&self, server: Uuid) -> Option<Vec<String>> {
        let mut conn = self.conn.lock().await;
        servers::table
            .filter(servers::id.eq(server))
            .select(servers::agent_capabilities)
            .first::<Vec<String>>(&mut *conn)
            .await
            .optional()
            .expect("read a server row")
    }
}
