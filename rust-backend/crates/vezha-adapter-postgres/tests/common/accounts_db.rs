//! The [`AccountFixture`] of the accounts contract suite over the REAL tables (VEZHA-29 S-RAW-11): accounts in every standing, clusters,
//! memberships, invitations (the port only consumes them), the means to read memberships and pending invitations back, and the legacy
//! `users` / `customers` tables (made by a script of the test's own: they are not in the baseline). Typed DSL otherwise.

use std::sync::atomic::{AtomicI64, Ordering};

use async_trait::async_trait;
use diesel::prelude::*;
use diesel::upsert::excluded;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_adapter_postgres::schema::{app_users, cluster_invitations, cluster_members, clusters};
use vezha_application::testing::{AccountFixture, AccountSpec, LegacyUser, StoredAccount};
use vezha_domain::datetime::{self, Timestamp};

/// The fixture over one connection of its own.
pub struct RealAccountFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
    /// Every invitation is made one microsecond after the one before: "created after every earlier one".
    tick: AtomicI64,
}

impl RealAccountFixture {
    pub async fn connect(url: &str) -> Self {
        Self {
            conn: tokio::sync::Mutex::new(
                AsyncPgConnection::establish(url)
                    .await
                    .expect("the fixture's connection"),
            ),
            tick: AtomicI64::new(0),
        }
    }
}

/// A text as the literal of a script (the legacy tables are made and filled by a script: they are not in the baseline).
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

#[async_trait]
impl AccountFixture for RealAccountFixture {
    async fn now(&self) -> Timestamp {
        let now = OffsetDateTime::now_utc();
        datetime::from_unix(now.unix_timestamp(), now.nanosecond()).expect("an instant")
    }

    async fn fresh_id(&self) -> Uuid {
        Uuid::new_v4()
    }

    async fn account(&self, spec: AccountSpec) -> Uuid {
        let id = Uuid::new_v4();
        let at = OffsetDateTime::now_utc();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(app_users::table)
            .values((
                app_users::id.eq(id),
                app_users::email.eq(&spec.email),
                app_users::password.eq("oidc:x"),
                app_users::name.eq(&spec.name),
                app_users::is_admin.eq(spec.admin),
                app_users::blocked_at.eq(spec.blocked.then_some(at)),
                app_users::deleted_at.eq(spec.deleted.then_some(at)),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an account");
        id
    }

    async fn stored(&self, id: Uuid) -> Option<StoredAccount> {
        let mut conn = self.conn.lock().await;
        app_users::table
            .filter(app_users::id.eq(id))
            .select((
                app_users::email,
                app_users::name,
                app_users::password,
                app_users::is_admin,
                app_users::deleted_at.is_not_null(),
            ))
            .first::<(String, String, String, bool, bool)>(&mut *conn)
            .await
            .optional()
            .expect("read the account")
            .map(|(email, name, password, is_admin, deleted)| StoredAccount {
                email,
                name,
                password,
                is_admin,
                deleted,
            })
    }

    async fn cluster(&self) -> Uuid {
        let owner = self
            .account(AccountSpec::live(&format!(
                "{}@sraw11-owner.test",
                Uuid::new_v4()
            )))
            .await;
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(clusters::table)
            .values((
                clusters::id.eq(id),
                clusters::owner_id.eq(owner),
                clusters::name.eq("sraw11"),
                clusters::offline_threshold_seconds.eq(60),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a cluster");
        id
    }

    async fn member(&self, cluster: Uuid, user: Uuid, role: &str) {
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

    async fn invite(&self, cluster: Uuid, email: &str, role: &str) -> Uuid {
        let id = Uuid::new_v4();
        let n = self.tick.fetch_add(1, Ordering::SeqCst) + 1;
        let created = OffsetDateTime::now_utc() + time::Duration::microseconds(n);
        let mut conn = self.conn.lock().await;
        let owner = clusters::table
            .filter(clusters::id.eq(cluster))
            .select(clusters::owner_id)
            .first::<Uuid>(&mut *conn)
            .await
            .expect("the cluster's owner");
        diesel::insert_into(cluster_invitations::table)
            .values((
                cluster_invitations::id.eq(id),
                cluster_invitations::cluster_id.eq(cluster),
                cluster_invitations::email.eq(email),
                cluster_invitations::role.eq(role),
                cluster_invitations::invited_by_user_id.eq(owner),
                cluster_invitations::created_at.eq(created),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert an invitation");
        id
    }

    async fn roles_of(&self, user: Uuid) -> Vec<(Uuid, String)> {
        let mut conn = self.conn.lock().await;
        let mut rows = cluster_members::table
            .filter(cluster_members::user_id.eq(user))
            .select((cluster_members::cluster_id, cluster_members::role))
            .load::<(Uuid, String)>(&mut *conn)
            .await
            .expect("read the memberships");
        rows.sort();
        rows
    }

    async fn pending_of(&self, lower_email: &str) -> Vec<(Uuid, String)> {
        let mut conn = self.conn.lock().await;
        let mut rows = cluster_invitations::table
            .select((
                cluster_invitations::cluster_id,
                cluster_invitations::role,
                cluster_invitations::email,
            ))
            .load::<(Uuid, String, String)>(&mut *conn)
            .await
            .expect("read the invitations")
            .into_iter()
            .filter(|(_, _, email)| email.to_lowercase() == lower_email)
            .map(|(cluster, role, _)| (cluster, role))
            .collect::<Vec<_>>();
        rows.sort();
        rows
    }

    async fn legacy(&self, rows: &[LegacyUser]) {
        let mut script = String::from(
            "CREATE TABLE IF NOT EXISTS customers (id uuid PRIMARY KEY, license_level text NOT NULL, \
               license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
             CREATE TABLE IF NOT EXISTS users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text NOT NULL, \
               password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, \
               created_at timestamptz NOT NULL DEFAULT now());",
        );
        for row in rows {
            script.push_str(&format!(
                "INSERT INTO customers (id, license_level, platform_paused) VALUES ('{}', {}, {}); \
                 INSERT INTO users (id, customer_id, email, password_hash, name, is_platform_admin) VALUES ('{}', '{}', {}, {}, {}, {});",
                row.customer,
                quoted(&row.level),
                row.paused,
                row.id,
                row.customer,
                quoted(&row.email),
                quoted(&row.password_hash),
                quoted(&row.name),
                row.admin,
            ));
        }
        let mut conn = self.conn.lock().await;
        conn.batch_execute(&script)
            .await
            .expect("make and fill the legacy tables");
    }
}
