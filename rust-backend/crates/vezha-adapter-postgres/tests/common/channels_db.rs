//! The fixture of the channel repository contract over the real tables (VEZHA-208 S7b-1): the favourites fixture's users, clusters and
//! cluster deletion (one way of making a user), plus what the channel contract adds: what is STORED of a channel (the raw columns, to
//! see that a secret was sealed), the audit rows of the channel actions, and a row as the OLD handlers write it.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;
use vezha_adapter_postgres::PgChannels;
use vezha_adapter_postgres::schema::{audit_log, notification_channels};
use vezha_application::testing::{
    ChannelAuditEntry, ChannelFixture, FavoritesFixture, RawChannel, TestCipher, contract_registry,
};
use vezha_application::{ChannelConfig, ChannelRegistry, SecretCipher};

use super::favorites_db::{FavoritesDb, RealFavoritesFixture};

/// The fixture over a database made by [`FavoritesDb::create`].
pub struct RealChannelFixture {
    base: RealFavoritesFixture,
    conn: tokio::sync::Mutex<AsyncPgConnection>,
}

impl RealChannelFixture {
    pub async fn new(db: &FavoritesDb) -> Self {
        Self {
            base: db.fixture().await,
            conn: tokio::sync::Mutex::new(db.connection().await),
        }
    }
}

/// The repository over a pool of `db`, with the contract registry and a test cipher under `key`.
pub fn channels(db: &FavoritesDb, max_size: usize, key: u64) -> Arc<PgChannels> {
    channels_with(
        db,
        max_size,
        contract_registry(),
        Arc::new(TestCipher::new(key)),
    )
}

/// The repository over a pool of `db`, with the given registry and cipher.
pub fn channels_with(
    db: &FavoritesDb,
    max_size: usize,
    registry: Arc<ChannelRegistry>,
    cipher: Arc<dyn SecretCipher>,
) -> Arc<PgChannels> {
    Arc::new(PgChannels::new(db.pool(max_size), registry, cipher))
}

#[async_trait]
impl ChannelFixture for RealChannelFixture {
    async fn id(&self) -> Uuid {
        FavoritesFixture::id(&self.base).await
    }

    async fn user(&self) -> Uuid {
        FavoritesFixture::user(&self.base).await
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        FavoritesFixture::cluster(&self.base, owner).await
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        FavoritesFixture::remove_cluster(&self.base, cluster).await;
    }

    async fn remove_user(&self, user: Uuid) {
        let mut conn = self.conn.lock().await;
        diesel::delete(
            vezha_adapter_postgres::schema::app_users::table
                .filter(vezha_adapter_postgres::schema::app_users::id.eq(user)),
        )
        .execute(&mut *conn)
        .await
        .expect("delete an account");
    }

    async fn audit(&self, cluster: Uuid) -> Vec<ChannelAuditEntry> {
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
            .order((audit_log::created_at.asc(), audit_log::id.asc()))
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
                |(actor_id, action, resource_type, resource_id, metadata, ip)| {
                    let field = |name: &str| {
                        metadata
                            .as_ref()
                            .and_then(|m| m.get(name))
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                    };
                    ChannelAuditEntry {
                        actor_id,
                        action,
                        resource_type,
                        resource_id,
                        name: field("name"),
                        kind: field("kind"),
                        changed: metadata
                            .as_ref()
                            .and_then(|m| m.get("changed"))
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default(),
                        client_ip: ip,
                        metadata_text: metadata.map(|m| m.to_string()).unwrap_or_default(),
                    }
                },
            )
            .collect()
    }

    async fn raw(&self, id: Uuid) -> Option<RawChannel> {
        let mut conn = self.conn.lock().await;
        let row: Option<(String, Option<String>, String, Option<String>)> =
            notification_channels::table
                .find(id)
                .select((
                    notification_channels::type_,
                    notification_channels::kind,
                    notification_channels::config_json,
                    notification_channels::secrets_sealed,
                ))
                .first(&mut *conn)
                .await
                .optional()
                .expect("read the raw row");
        row.map(|(channel_type, kind, config_text, sealed)| RawChannel {
            channel_type,
            kind,
            config_text,
            sealed: sealed
                .map(|text| {
                    serde_json::from_str::<std::collections::BTreeMap<String, String>>(&text)
                        .expect("the sealed column is an object of strings")
                })
                .unwrap_or_default(),
        })
    }

    async fn add_legacy(
        &self,
        user: Uuid,
        legacy_type: &str,
        config_json: &str,
        _config: ChannelConfig,
        verified: bool,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(notification_channels::table)
            .values((
                notification_channels::id.eq(id),
                notification_channels::user_id.eq(user),
                notification_channels::type_.eq(legacy_type),
                notification_channels::config_json.eq(config_json),
                notification_channels::verified.eq(verified),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a legacy row");
        id
    }

    async fn settle(&self) {
        // `created_at` is the database's `now()` (microseconds): a later transaction has a later one after any pause
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}
