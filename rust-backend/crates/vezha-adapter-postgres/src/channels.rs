//! The Postgres implementation of the channel repository port (VEZHA-208 S7b-1) and, in `deliveries.rs`, of the delivery log port: the
//! notification channels of the clusters with their secrets SEALED, the legacy personal channels read as they are, and the log of the
//! delivery attempts. The new repository of the crate that is NOT on the access pool or the favourites pool: see `repositories.rs`
//! (`PgNotificationRepositories`, a pool of its own, and the accounting in `rust-backend/TESTING.md`, `## VEZHA-208 S7b-1`).
//!
//! | method | what it runs |
//! |---|---|
//! | `list_for_cluster` | `SELECT .. FROM notification_channels WHERE cluster_id = $1 ORDER BY created_at, id` (no sealed value is opened) |
//! | `list_for_user` | `.. WHERE user_id = $1 AND kind IS NULL AND cluster_id IS NULL ORDER BY created_at, id`: the LEGACY rows, `type` mapped to its lowercase kind |
//! | `get` | `.. WHERE id = $1`, no sealed value opened |
//! | `open` | the same row, then every sealed secret OPENED for `(cluster, channel, field)`; one that does not open fails the whole call |
//! | `create` | ONE transaction: `SELECT id FROM clusters WHERE id = $1 FOR NO KEY UPDATE` (it serialises the creates of a cluster and is the existence check), `SELECT count(*)` of the cluster's channels (the limit), the `INSERT .. RETURNING` of the row, the audit row |
//! | `update` | ONE transaction: `SELECT .. WHERE id = $1 AND kind IS NOT NULL FOR UPDATE`, the version compared with the caller's, the old secrets opened (to say what changed, by name), `UPDATE .. SET .., version = version + 1 .. RETURNING`, the audit row |
//! | `delete` | ONE transaction: `DELETE .. WHERE id = $1 AND cluster_id = $2 AND kind IS NOT NULL RETURNING cluster_id, display_name, kind` (scoped by the cluster, no sealed column read) and, only when it deleted a row, the audit row |
//!
//! # Sealing
//!
//! The adapter splits a config by the secret fields the registry names for the kind (`vezha_application::seal_config`, the one
//! implementation the double uses too): the non-secret fields go to `config_json` as an object of strings, each secret field is sealed
//! through the [`SecretCipher`] for the context `cluster/<cluster>/channel/<id>/<field>` and goes to `secrets_sealed` as `{field: envelope}`. A secret is
//! in no other column, no audit row, no error text. Reading never opens a sealed value except [`ChannelRepo::open`].
//!
//! # Legacy rows
//!
//! A row with `kind` NULL belongs to the old handlers (`http/notifications.rs`): it is read (kind = `lower(type)`, the config read
//! leniently by [`crate::channel_json::parse_config`]) and never written. `update` and `delete` only touch rows with `kind` set.
//!
//! One connection per port call, and no raw `diesel::result::Error` outlives a method (every statement's error becomes [`RepoError`] at
//! the boundary and from there the port's error).

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::channel_repo::{
    AUDIT_CREATE_CHANNEL, AUDIT_DELETE_CHANNEL, AUDIT_RESOURCE_NOTIFICATION_CHANNEL,
    AUDIT_UPDATE_CHANNEL, ChannelCreateOutcome, ChannelRepo, ChannelScope, ChannelStoreError,
    ChannelUpdate, ChannelUpdateOutcome, MAX_CHANNELS_PER_CLUSTER, MinSeverity, NewChannel,
    OpenChannel, RetryPolicy, SplitConfig, StoredChannel, audit_name, changed_fields, open_config,
    seal_config,
};
use vezha_application::{ChannelRegistry, SecretCipher, SecretError};

use crate::call::{checkout, finish};
use crate::channel_json::{legacy_kind, parse_config, parse_sealed, plain_to_json, sealed_to_json};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::pool::{Conn, PgPool, PooledConn};
use crate::schema::{audit_log, clusters, notification_channels};
use crate::tx::{TxOptions, set_local_timeouts};

diesel::define_sql_function! {
    /// `now()`: the database's clock, as a `timestamptz`.
    #[sql_name = "now"]
    fn db_now() -> diesel::sql_types::Timestamptz;
}

/// A stored row as the database returns it (every column the port reads; `verify_failures` and `verify_locked_until` belong to the
/// legacy verification flow and are not read).
#[derive(Queryable, Selectable)]
#[diesel(table_name = notification_channels)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct ChannelRow {
    id: Uuid,
    user_id: Option<Uuid>,
    type_: String,
    config_json: String,
    created_at: OffsetDateTime,
    display_name: Option<String>,
    verified: bool,
    cluster_id: Option<Uuid>,
    kind: Option<String>,
    secrets_sealed: Option<String>,
    enabled: bool,
    min_severity: String,
    retry_max_attempts: i32,
    retry_backoff_seconds: i32,
    created_by: Option<Uuid>,
    updated_by: Option<Uuid>,
    updated_at: Option<OffsetDateTime>,
    version: i64,
}

/// A cluster channel to insert (`created_at` and `verified` are the table's defaults).
#[derive(Insertable)]
#[diesel(table_name = notification_channels)]
struct NewChannelRow<'a> {
    id: Uuid,
    user_id: Option<Uuid>,
    #[diesel(column_name = type_)]
    channel_type: &'a str,
    config_json: &'a str,
    display_name: Option<&'a str>,
    cluster_id: Uuid,
    kind: &'a str,
    secrets_sealed: &'a str,
    enabled: bool,
    min_severity: &'a str,
    retry_max_attempts: i32,
    retry_backoff_seconds: i32,
    created_by: Uuid,
}

/// An audit row to insert: `id`, `actor_type` (`'User'`) and `created_at` are the table's defaults.
#[derive(Insertable)]
#[diesel(table_name = audit_log)]
struct NewAuditRow<'a> {
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &'a str,
    resource_type: &'a str,
    resource_id: Option<Uuid>,
    metadata: Option<serde_json::Value>,
    ip: Option<&'a str>,
}

/// Why a transaction of this repository failed: the database, or something the sealing said (which is not a database failure: the
/// connection is fine and the transaction is rolled back).
#[derive(Debug)]
enum TxFail {
    Db(RepoError),
    Secret(SecretError),
    UnknownKind,
    Store(ChannelStoreError),
}

impl From<diesel::result::Error> for TxFail {
    fn from(error: diesel::result::Error) -> Self {
        TxFail::Db(RepoError::from(error))
    }
}

impl From<RepoError> for TxFail {
    fn from(error: RepoError) -> Self {
        TxFail::Db(error)
    }
}

impl From<SecretError> for TxFail {
    fn from(error: SecretError) -> Self {
        TxFail::Secret(error)
    }
}

impl From<ChannelStoreError> for TxFail {
    fn from(error: ChannelStoreError) -> Self {
        match error {
            ChannelStoreError::Secret(e) => TxFail::Secret(e),
            ChannelStoreError::UnknownKind => TxFail::UnknownKind,
            other => TxFail::Store(other),
        }
    }
}

/// Ends a call: the connection goes back to the pool unless the error says it is unusable, and the failure leaves as the port's.
fn end<T>(conn: PooledConn, result: Result<T, TxFail>) -> Result<T, ChannelStoreError> {
    match result {
        Ok(value) => finish(conn, Ok(value)).map_err(ChannelStoreError::from),
        Err(TxFail::Db(error)) => finish::<T>(conn, Err(error)).map_err(ChannelStoreError::from),
        Err(other) => {
            // not the database's failure: the transaction was rolled back and the connection is as good as before
            finish(conn, Ok(()))?;
            Err(match other {
                TxFail::Secret(e) => ChannelStoreError::Secret(e),
                TxFail::UnknownKind => ChannelStoreError::UnknownKind,
                TxFail::Store(e) => e,
                TxFail::Db(_) => unreachable!("handled above"),
            })
        }
    }
}

fn fk(name: &str) -> RepoError {
    RepoError::ForeignKeyViolation {
        constraint: Some(name.to_string()),
    }
}

impl ChannelRow {
    /// The port's view: no sealed value in it, a legacy `type` mapped to its lowercase kind.
    fn into_stored(self) -> Result<StoredChannel, ChannelStoreError> {
        let legacy = self.kind.is_none();
        let sealed = parse_sealed(self.secrets_sealed.as_deref())?;
        let min_severity = MinSeverity::parse(&self.min_severity)
            .ok_or_else(|| RepoError::Internal("an unknown minimum severity".into()))
            .map_err(vezha_application::RepoError::from)?;
        let retry = RetryPolicy {
            max_attempts: u32::try_from(self.retry_max_attempts).unwrap_or(0),
            backoff_seconds: u32::try_from(self.retry_backoff_seconds).unwrap_or(0),
        };
        let created_at =
            to_timestamp(self.created_at).map_err(vezha_application::RepoError::from)?;
        let updated_at = self
            .updated_at
            .map(to_timestamp)
            .transpose()
            .map_err(vezha_application::RepoError::from)?;
        Ok(StoredChannel {
            id: self.id,
            scope: match self.cluster_id {
                Some(cluster) => ChannelScope::Cluster(cluster),
                // (a legacy row always has its user: the owner constraint of the table says a row has a user or a cluster)
                None => ChannelScope::Personal(self.user_id.unwrap_or_default()),
            },
            kind: self.kind.unwrap_or_else(|| legacy_kind(&self.type_)),
            legacy,
            display_name: self.display_name,
            config: parse_config(&self.config_json),
            secrets_set: sealed.keys().cloned().collect::<BTreeSet<_>>(),
            enabled: self.enabled,
            min_severity,
            retry,
            verified: self.verified,
            created_by: self.created_by,
            updated_by: self.updated_by,
            created_at,
            updated_at,
            version: self.version,
        })
    }
}

/// The channels and the delivery log on Postgres.
#[derive(Clone)]
pub struct PgChannels {
    pub(crate) pool: PgPool,
    registry: Arc<ChannelRegistry>,
    cipher: Arc<dyn SecretCipher>,
}

impl PgChannels {
    /// The repository over `pool`, splitting configs by the secret fields `registry` names and sealing them with `cipher` (a process
    /// with no key passes [`vezha_application::DisabledSecretCipher`]: a channel with a secret field is then refused, never stored in
    /// clear). The pool is the notification pool of the process, see [`crate::PgNotificationRepositories`]; there is no constructor
    /// here that builds one.
    pub fn new(
        pool: PgPool,
        registry: Arc<ChannelRegistry>,
        cipher: Arc<dyn SecretCipher>,
    ) -> Self {
        Self {
            pool,
            registry,
            cipher,
        }
    }
}

fn audit_detail(
    name: Option<String>,
    kind: &str,
    changed: Option<&[&'static str]>,
) -> serde_json::Value {
    let mut detail = serde_json::json!({ "name": name, "kind": kind });
    if let (Some(changed), Some(map)) = (changed, detail.as_object_mut()) {
        map.insert("changed".to_string(), serde_json::json!(changed));
    }
    detail
}

#[async_trait]
impl ChannelRepo for PgChannels {
    fn secrets_storable(&self) -> bool {
        self.cipher.is_configured()
    }

    async fn list_for_cluster(
        &self,
        cluster: Uuid,
    ) -> Result<Vec<StoredChannel>, ChannelStoreError> {
        let mut conn = checkout(&self.pool).await?;
        let result = rows_of_cluster(&mut conn, cluster).await;
        end(conn, result.map_err(TxFail::Db))?
            .into_iter()
            .map(ChannelRow::into_stored)
            .collect()
    }

    async fn list_for_user(&self, user: Uuid) -> Result<Vec<StoredChannel>, ChannelStoreError> {
        let mut conn = checkout(&self.pool).await?;
        let result = rows_of_user(&mut conn, user).await;
        end(conn, result.map_err(TxFail::Db))?
            .into_iter()
            .map(ChannelRow::into_stored)
            .collect()
    }

    async fn get(&self, id: Uuid) -> Result<Option<StoredChannel>, ChannelStoreError> {
        let mut conn = checkout(&self.pool).await?;
        let result = row_of(&mut conn, id).await;
        end(conn, result.map_err(TxFail::Db))?
            .map(ChannelRow::into_stored)
            .transpose()
    }

    async fn open(&self, id: Uuid) -> Result<Option<OpenChannel>, ChannelStoreError> {
        let mut conn = checkout(&self.pool).await?;
        let result = row_of(&mut conn, id).await;
        let Some(row) = end(conn, result.map_err(TxFail::Db))? else {
            return Ok(None);
        };
        let sealed = parse_sealed(row.secrets_sealed.as_deref())?;
        let cluster = row.cluster_id.unwrap_or_default();
        let stored = row.into_stored()?;
        let config = open_config(self.cipher.as_ref(), cluster, id, &stored.config, &sealed)?;
        Ok(Some(OpenChannel {
            channel: stored,
            config,
        }))
    }

    async fn create(
        &self,
        new: NewChannel,
        client_ip: Option<&str>,
    ) -> Result<ChannelCreateOutcome, ChannelStoreError> {
        let split = seal_config(
            &self.registry,
            self.cipher.as_ref(),
            new.cluster_id,
            new.id,
            &new.kind,
            &new.config,
        )?;
        let mut conn = checkout(&self.pool).await?;
        let result = create_channel(&mut conn, &new, &split, client_ip).await;
        match end(conn, result)? {
            Some(row) => Ok(ChannelCreateOutcome::Created(Box::new(row.into_stored()?))),
            None => Ok(ChannelCreateOutcome::LimitReached),
        }
    }

    async fn update(
        &self,
        id: Uuid,
        update: ChannelUpdate,
        client_ip: Option<&str>,
    ) -> Result<ChannelUpdateOutcome, ChannelStoreError> {
        let mut conn = checkout(&self.pool).await?;
        let result = update_channel(
            &mut conn,
            self.registry.as_ref(),
            self.cipher.as_ref(),
            id,
            &update,
            client_ip,
        )
        .await;
        match end(conn, result)? {
            UpdateRows::Updated(row) => {
                Ok(ChannelUpdateOutcome::Updated(Box::new(row.into_stored()?)))
            }
            UpdateRows::Conflict(current) => Ok(ChannelUpdateOutcome::VersionConflict { current }),
            UpdateRows::NotFound => Ok(ChannelUpdateOutcome::NotFound),
        }
    }

    async fn delete(
        &self,
        cluster: Uuid,
        id: Uuid,
        actor: Uuid,
        client_ip: Option<&str>,
    ) -> Result<bool, ChannelStoreError> {
        let mut conn = checkout(&self.pool).await?;
        let result = delete_channel(&mut conn, cluster, id, actor, client_ip).await;
        end(conn, result)
    }
}

async fn rows_of_cluster(conn: &mut Conn, cluster: Uuid) -> Result<Vec<ChannelRow>, RepoError> {
    Ok(notification_channels::table
        .filter(notification_channels::cluster_id.eq(cluster))
        .order((
            notification_channels::created_at.asc(),
            notification_channels::id.asc(),
        ))
        .select(ChannelRow::as_select())
        .load(conn)
        .await?)
}

async fn rows_of_user(conn: &mut Conn, user: Uuid) -> Result<Vec<ChannelRow>, RepoError> {
    Ok(notification_channels::table
        .filter(notification_channels::user_id.eq(user))
        .filter(notification_channels::kind.is_null())
        .filter(notification_channels::cluster_id.is_null())
        .order((
            notification_channels::created_at.asc(),
            notification_channels::id.asc(),
        ))
        .select(ChannelRow::as_select())
        .load(conn)
        .await?)
}

async fn row_of(conn: &mut Conn, id: Uuid) -> Result<Option<ChannelRow>, RepoError> {
    Ok(notification_channels::table
        .find(id)
        .select(ChannelRow::as_select())
        .first(conn)
        .await
        .optional()?)
}

fn to_i32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

/// The cluster lock, the limit, the insert and its audit row, in one transaction. `None`: the cluster is full.
async fn create_channel(
    conn: &mut Conn,
    new: &NewChannel,
    split: &SplitConfig,
    client_ip: Option<&str>,
) -> Result<Option<ChannelRow>, TxFail> {
    let config_json = plain_to_json(&split.plain);
    let sealed_json = sealed_to_json(&split.sealed);
    conn.transaction::<Option<ChannelRow>, TxFail, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;

        // the cluster row, locked: it serialises the creates of one cluster (the limit below is then exact), and a cluster that is not
        // there is the foreign key's refusal, said before an insert is tried
        let locked = clusters::table
            .find(new.cluster_id)
            .select(clusters::id)
            .for_no_key_update()
            .first::<Uuid>(tx)
            .await
            .optional()?;
        if locked.is_none() {
            return Err(TxFail::Db(fk("notification_channels_cluster_id_fkey")));
        }
        let held: i64 = notification_channels::table
            .filter(notification_channels::cluster_id.eq(new.cluster_id))
            .count()
            .get_result(tx)
            .await?;
        if usize::try_from(held).unwrap_or(usize::MAX) >= MAX_CHANNELS_PER_CLUSTER {
            return Ok(None);
        }

        let row = NewChannelRow {
            id: new.id,
            // S7b-2: a cluster channel belongs to its cluster, not to a user: the creator is `created_by` (forgotten when the account
            // goes), and the legacy `user_id` column (which cascades) stays empty
            user_id: None,
            channel_type: &new.kind,
            config_json: &config_json,
            display_name: new.display_name.as_deref(),
            cluster_id: new.cluster_id,
            kind: &new.kind,
            secrets_sealed: &sealed_json,
            enabled: new.enabled,
            min_severity: new.min_severity.as_str(),
            retry_max_attempts: to_i32(new.retry.max_attempts),
            retry_backoff_seconds: to_i32(new.retry.backoff_seconds),
            created_by: new.created_by,
        };
        // an id that exists is the primary key's refusal (a unique violation, the port's Conflict)
        let stored = diesel::insert_into(notification_channels::table)
            .values(&row)
            .returning(ChannelRow::as_returning())
            .get_result(tx)
            .await?;

        // VEZHA-106: the audit row is part of the write: the same transaction
        diesel::insert_into(audit_log::table)
            .values(&NewAuditRow {
                cluster_id: new.cluster_id,
                actor_id: new.created_by,
                action: AUDIT_CREATE_CHANNEL,
                resource_type: AUDIT_RESOURCE_NOTIFICATION_CHANNEL,
                resource_id: Some(new.id),
                metadata: Some(audit_detail(
                    audit_name(new.display_name.as_deref()),
                    &new.kind,
                    None,
                )),
                ip: client_ip,
            })
            .execute(tx)
            .await?;
        Ok(Some(stored))
    })
    .await
}

/// What an update came to, before the row is turned into the port's view.
enum UpdateRows {
    Updated(Box<ChannelRow>),
    Conflict(i64),
    NotFound,
}

/// The row lock, the version check, the update and its audit row, in one transaction.
async fn update_channel(
    conn: &mut Conn,
    registry: &ChannelRegistry,
    cipher: &dyn SecretCipher,
    id: Uuid,
    update: &ChannelUpdate,
    client_ip: Option<&str>,
) -> Result<UpdateRows, TxFail> {
    conn.transaction::<UpdateRows, TxFail, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;

        // the row of a cluster channel, locked: two updates of one version are then one after the other, and the second one sees the
        // version the first one wrote
        let current = notification_channels::table
            .filter(notification_channels::id.eq(id))
            .filter(notification_channels::kind.is_not_null())
            .filter(notification_channels::cluster_id.is_not_null())
            .select(ChannelRow::as_select())
            .for_update()
            .first(tx)
            .await
            .optional()?;
        let Some(current) = current else {
            return Ok(UpdateRows::NotFound);
        };
        if current.version != update.expected_version {
            return Ok(UpdateRows::Conflict(current.version));
        }
        let (Some(kind), Some(cluster)) = (current.kind.clone(), current.cluster_id) else {
            return Ok(UpdateRows::NotFound);
        };
        let secret_fields = registry
            .get(&kind)
            .ok_or(TxFail::UnknownKind)?
            .secret_fields();

        // what changes, by name: the old secrets are opened to compare with the new ones (nothing of it is written anywhere)
        let old_sealed = parse_sealed(current.secrets_sealed.as_deref())?;
        let old_channel = current.into_stored()?;
        let old = OpenChannel {
            config: open_config(cipher, cluster, id, &old_channel.config, &old_sealed)?,
            channel: old_channel,
        };
        let changed = changed_fields(secret_fields, &old, update);

        let split = seal_config(registry, cipher, cluster, id, &kind, &update.config)?;
        let stored = diesel::update(notification_channels::table.find(id))
            .set((
                notification_channels::display_name.eq(update.display_name.as_deref()),
                notification_channels::config_json.eq(plain_to_json(&split.plain)),
                notification_channels::secrets_sealed.eq(Some(sealed_to_json(&split.sealed))),
                notification_channels::enabled.eq(update.enabled),
                notification_channels::min_severity.eq(update.min_severity.as_str()),
                notification_channels::retry_max_attempts.eq(to_i32(update.retry.max_attempts)),
                notification_channels::retry_backoff_seconds
                    .eq(to_i32(update.retry.backoff_seconds)),
                notification_channels::updated_by.eq(Some(update.updated_by)),
                notification_channels::updated_at.eq(db_now().nullable()),
                notification_channels::version.eq(notification_channels::version + 1),
            ))
            .returning(ChannelRow::as_returning())
            .get_result(tx)
            .await?;

        diesel::insert_into(audit_log::table)
            .values(&NewAuditRow {
                cluster_id: cluster,
                actor_id: update.updated_by,
                action: AUDIT_UPDATE_CHANNEL,
                resource_type: AUDIT_RESOURCE_NOTIFICATION_CHANNEL,
                resource_id: Some(id),
                metadata: Some(audit_detail(
                    audit_name(update.display_name.as_deref()),
                    &kind,
                    Some(&changed),
                )),
                ip: client_ip,
            })
            .execute(tx)
            .await?;
        Ok(UpdateRows::Updated(Box::new(stored)))
    })
    .await
}

/// The delete and its audit row, in one transaction.
async fn delete_channel(
    conn: &mut Conn,
    cluster: Uuid,
    id: Uuid,
    actor: Uuid,
    client_ip: Option<&str>,
) -> Result<bool, TxFail> {
    conn.transaction::<bool, TxFail, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        // S7b-2 (S7b-1 QA F-10): scoped by the cluster, reads no sealed column and opens nothing
        let deleted = diesel::delete(
            notification_channels::table
                .filter(notification_channels::id.eq(id))
                .filter(notification_channels::kind.is_not_null())
                .filter(notification_channels::cluster_id.eq(cluster)),
        )
        .returning((
            notification_channels::cluster_id,
            notification_channels::display_name,
            notification_channels::kind,
        ))
        .get_result::<(Option<Uuid>, Option<String>, Option<String>)>(tx)
        .await
        .optional()?;
        // a delete that finds nothing (the second of a pair, an id that was never there, a legacy row) writes nothing
        let Some((Some(cluster), name, Some(kind))) = deleted else {
            return Ok(false);
        };
        diesel::insert_into(audit_log::table)
            .values(&NewAuditRow {
                cluster_id: cluster,
                actor_id: actor,
                action: AUDIT_DELETE_CHANNEL,
                resource_type: AUDIT_RESOURCE_NOTIFICATION_CHANNEL,
                resource_id: Some(id),
                metadata: Some(audit_detail(audit_name(name.as_deref()), &kind, None)),
                ip: client_ip,
            })
            .execute(tx)
            .await?;
        Ok(true)
    })
    .await
}
