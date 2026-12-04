//! The channel repository and delivery log double (VEZHA-208 S7b-1): the rules of [`ChannelRepo`] and [`DeliveryLog`] over plain
//! collections, with the same sealing as the real adapter (it calls the same [`seal_config`] / [`open_config`]), the same audit rows and
//! the same bounds. A user and a cluster are made by the test (the real tables have foreign keys to them), the clock stamps the rows
//! (the real column is the database's), and `fail_with` scripts a failing store.
//!
//! The double also plays the [`ChannelFixture`] of the contract suite for itself.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use super::clock::ManualClock;
use super::contract_channel_repo::{ChannelAuditEntry, ChannelFixture, RawChannel};
use crate::channel_repo::{
    AUDIT_CREATE_CHANNEL, AUDIT_DELETE_CHANNEL, AUDIT_RESOURCE_NOTIFICATION_CHANNEL,
    AUDIT_UPDATE_CHANNEL, ChannelCreateOutcome, ChannelRepo, ChannelScope, ChannelStoreError,
    ChannelUpdate, ChannelUpdateOutcome, MAX_CHANNELS_PER_CLUSTER, MinSeverity, NewChannel,
    OpenChannel, RetryPolicy, StoredChannel, audit_name, changed_fields, open_config, seal_config,
};
use crate::clock::Clock;
use crate::delivery_log::{
    DeliveryLog, DeliveryOrigin, DeliveryRecord, LogCursor, MAX_LIST_LIMIT, NewDelivery,
    clip_dedupe_key, safe_error_text,
};
use crate::notification::{ChannelConfig, ChannelRegistry};
use crate::repo::RepoError;
use crate::secret_cipher::SecretCipher;

/// A stored row, as the table would hold it.
#[derive(Clone)]
struct Row {
    id: Uuid,
    cluster: Option<Uuid>,
    user: Uuid,
    channel_type: String,
    kind: Option<String>,
    display_name: Option<String>,
    plain: ChannelConfig,
    sealed: BTreeMap<String, String>,
    enabled: bool,
    min_severity: MinSeverity,
    retry: RetryPolicy,
    verified: bool,
    created_by: Option<Uuid>,
    updated_by: Option<Uuid>,
    created_at: Timestamp,
    updated_at: Option<Timestamp>,
    version: i64,
}

impl Row {
    fn legacy(&self) -> bool {
        self.kind.is_none()
    }

    fn stored(&self) -> StoredChannel {
        StoredChannel {
            id: self.id,
            scope: match self.cluster {
                Some(cluster) => ChannelScope::Cluster(cluster),
                None => ChannelScope::Personal(self.user),
            },
            kind: self
                .kind
                .clone()
                .unwrap_or_else(|| self.channel_type.to_ascii_lowercase()),
            legacy: self.legacy(),
            display_name: self.display_name.clone(),
            config: self.plain.clone(),
            secrets_set: self.sealed.keys().cloned().collect::<BTreeSet<_>>(),
            enabled: self.enabled,
            min_severity: self.min_severity,
            retry: self.retry,
            verified: self.verified,
            created_by: self.created_by,
            updated_by: self.updated_by,
            created_at: self.created_at,
            updated_at: self.updated_at,
            version: self.version,
        }
    }
}

#[derive(Default)]
struct State {
    users: BTreeSet<Uuid>,
    clusters: BTreeSet<Uuid>,
    /// in insertion order
    rows: Vec<Row>,
    /// `(cluster, entry)` in write order
    audit: Vec<(Uuid, ChannelAuditEntry)>,
    deliveries: Vec<DeliveryRecord>,
    next_delivery: i64,
    failing: Option<RepoError>,
    /// ids the fixture has handed out
    issued: u128,
}

/// The in-memory channels and delivery log.
pub struct InMemoryChannels {
    clock: Arc<ManualClock>,
    registry: Arc<ChannelRegistry>,
    cipher: Arc<dyn SecretCipher>,
    state: Mutex<State>,
}

impl InMemoryChannels {
    /// An empty store stamping rows with `clock`, sealing with `cipher` the secret fields `registry` names.
    pub fn new(
        clock: Arc<ManualClock>,
        registry: Arc<ChannelRegistry>,
        cipher: Arc<dyn SecretCipher>,
    ) -> Self {
        InMemoryChannels {
            clock,
            registry,
            cipher,
            state: Mutex::new(State::default()),
        }
    }

    /// `Some(error)`: every call fails with it until called again with `None`; nothing is changed by a failing call.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    /// The cluster channels `user` created (for the tests that build a flawed repository over the double).
    pub fn cluster_rows_created_by(&self, user: Uuid) -> Vec<StoredChannel> {
        self.lock()
            .rows
            .iter()
            .filter(|r| r.created_by == Some(user))
            .map(Row::stored)
            .collect()
    }

    /// How many delivery rows are stored.
    pub fn deliveries_stored(&self) -> usize {
        self.lock().deliveries.len()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn up(&self) -> Result<MutexGuard<'_, State>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state),
        }
    }

    fn open_row(&self, row: &Row) -> Result<OpenChannel, ChannelStoreError> {
        let config = open_config(
            self.cipher.as_ref(),
            row.cluster.unwrap_or_default(),
            row.id,
            &row.plain,
            &row.sealed,
        )?;
        Ok(OpenChannel {
            channel: row.stored(),
            config,
        })
    }
}

/// The audit row of a channel action, as the real table would hold it (`changed` is only for an update).
fn audit_entry(
    actor: Uuid,
    action: &str,
    resource: Uuid,
    name: Option<String>,
    kind: &str,
    changed: Option<Vec<&'static str>>,
    ip: Option<&str>,
) -> ChannelAuditEntry {
    let changed_text = changed
        .as_ref()
        .map(|c| format!(",changed={c:?}"))
        .unwrap_or_default();
    ChannelAuditEntry {
        actor_id: actor,
        action: action.to_string(),
        resource_type: AUDIT_RESOURCE_NOTIFICATION_CHANNEL.to_string(),
        resource_id: Some(resource),
        metadata_text: format!("name={name:?},kind={kind:?}{changed_text}"),
        name,
        kind: Some(kind.to_string()),
        changed: changed
            .unwrap_or_default()
            .into_iter()
            .map(str::to_string)
            .collect(),
        client_ip: ip.map(str::to_string),
    }
}

fn by_age(rows: &mut [StoredChannel]) {
    rows.sort_by_key(|c| (c.created_at, c.id));
}

#[async_trait]
impl ChannelRepo for InMemoryChannels {
    fn secrets_storable(&self) -> bool {
        self.cipher.is_configured()
    }

    async fn list_for_cluster(
        &self,
        cluster: Uuid,
    ) -> Result<Vec<StoredChannel>, ChannelStoreError> {
        let state = self.up()?;
        let mut rows: Vec<StoredChannel> = state
            .rows
            .iter()
            .filter(|r| r.cluster == Some(cluster))
            .map(Row::stored)
            .collect();
        by_age(&mut rows);
        Ok(rows)
    }

    async fn list_for_user(&self, user: Uuid) -> Result<Vec<StoredChannel>, ChannelStoreError> {
        let state = self.up()?;
        let mut rows: Vec<StoredChannel> = state
            .rows
            .iter()
            .filter(|r| r.legacy() && r.user == user)
            .map(Row::stored)
            .collect();
        by_age(&mut rows);
        Ok(rows)
    }

    async fn get(&self, id: Uuid) -> Result<Option<StoredChannel>, ChannelStoreError> {
        Ok(self.up()?.rows.iter().find(|r| r.id == id).map(Row::stored))
    }

    async fn open(&self, id: Uuid) -> Result<Option<OpenChannel>, ChannelStoreError> {
        let state = self.up()?;
        state
            .rows
            .iter()
            .find(|r| r.id == id)
            .map(|row| self.open_row(row))
            .transpose()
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
        let mut state = self.up()?;
        if !state.clusters.contains(&new.cluster_id) {
            return Err(RepoError::Reference {
                constraint: Some("notification_channels_cluster_id_fkey".into()),
            }
            .into());
        }
        if state
            .rows
            .iter()
            .filter(|r| r.cluster == Some(new.cluster_id))
            .count()
            >= MAX_CHANNELS_PER_CLUSTER
        {
            return Ok(ChannelCreateOutcome::LimitReached);
        }
        if state.rows.iter().any(|r| r.id == new.id) {
            return Err(RepoError::Conflict {
                constraint: Some("notification_channels_pkey".into()),
            }
            .into());
        }
        let row = Row {
            id: new.id,
            cluster: Some(new.cluster_id),
            // a cluster channel belongs to its cluster, not to a user: the creator is `created_by`, and the legacy `user_id` column is
            // empty for it (S7b-2: cluster-owned), so the creator's account can go without taking the channel
            user: Uuid::nil(),
            channel_type: new.kind.clone(),
            kind: Some(new.kind.clone()),
            display_name: new.display_name,
            plain: split.plain,
            sealed: split.sealed,
            enabled: new.enabled,
            min_severity: new.min_severity,
            retry: new.retry,
            verified: false,
            created_by: Some(new.created_by),
            updated_by: None,
            created_at: self.clock.now(),
            updated_at: None,
            version: 1,
        };
        let stored = row.stored();
        let entry = audit_entry(
            new.created_by,
            AUDIT_CREATE_CHANNEL,
            new.id,
            audit_name(row.display_name.as_deref()),
            &new.kind,
            None,
            client_ip,
        );
        state.audit.push((new.cluster_id, entry));
        state.rows.push(row);
        Ok(ChannelCreateOutcome::Created(Box::new(stored)))
    }

    async fn update(
        &self,
        id: Uuid,
        update: ChannelUpdate,
        client_ip: Option<&str>,
    ) -> Result<ChannelUpdateOutcome, ChannelStoreError> {
        let mut state = self.up()?;
        let Some(at) = state
            .rows
            .iter()
            .position(|r| r.id == id && !r.legacy() && r.cluster.is_some())
        else {
            return Ok(ChannelUpdateOutcome::NotFound);
        };
        let current = state.rows[at].version;
        if current != update.expected_version {
            return Ok(ChannelUpdateOutcome::VersionConflict { current });
        }
        let kind = state.rows[at].kind.clone().unwrap_or_default();
        let old = self.open_row(&state.rows[at])?;
        let secret_fields = self
            .registry
            .get(&kind)
            .ok_or(ChannelStoreError::UnknownKind)?
            .secret_fields();
        let changed = changed_fields(secret_fields, &old, &update);
        let cluster = state.rows[at].cluster.unwrap_or_default();
        let split = seal_config(
            &self.registry,
            self.cipher.as_ref(),
            cluster,
            id,
            &kind,
            &update.config,
        )?;
        let now = self.clock.now();
        let row = &mut state.rows[at];
        row.display_name = update.display_name;
        row.plain = split.plain;
        row.sealed = split.sealed;
        row.enabled = update.enabled;
        row.min_severity = update.min_severity;
        row.retry = update.retry;
        row.updated_by = Some(update.updated_by);
        row.updated_at = Some(now);
        row.version += 1;
        let stored = row.stored();
        let name = audit_name(row.display_name.as_deref());
        let entry = audit_entry(
            update.updated_by,
            AUDIT_UPDATE_CHANNEL,
            id,
            name,
            &kind,
            Some(changed),
            client_ip,
        );
        state.audit.push((cluster, entry));
        Ok(ChannelUpdateOutcome::Updated(Box::new(stored)))
    }

    async fn delete(
        &self,
        cluster: Uuid,
        id: Uuid,
        actor: Uuid,
        client_ip: Option<&str>,
    ) -> Result<bool, ChannelStoreError> {
        let mut state = self.up()?;
        let Some(at) = state
            .rows
            .iter()
            .position(|r| r.id == id && !r.legacy() && r.cluster == Some(cluster))
        else {
            return Ok(false);
        };
        let row = state.rows.remove(at);
        let entry = audit_entry(
            actor,
            AUDIT_DELETE_CHANNEL,
            id,
            audit_name(row.display_name.as_deref()),
            row.kind.as_deref().unwrap_or_default(),
            None,
            client_ip,
        );
        state.audit.push((row.cluster.unwrap_or_default(), entry));
        Ok(true)
    }
}

#[async_trait]
impl DeliveryLog for InMemoryChannels {
    async fn append(&self, entry: NewDelivery) -> Result<i64, RepoError> {
        let mut state = self.up()?;
        state.next_delivery += 1;
        let id = state.next_delivery;
        let mut entry = entry;
        entry.dedupe_key = clip_dedupe_key(&entry.dedupe_key);
        entry.error_text = entry
            .error_text
            .as_deref()
            .and_then(|text| safe_error_text(text, &[]));
        entry.retry_after = entry.retry_after.map(|d| Duration::from_secs(d.as_secs()));
        state.deliveries.push(DeliveryRecord { id, entry });
        Ok(id)
    }

    async fn list(
        &self,
        cluster: Uuid,
        channel: Uuid,
        before_id: Option<i64>,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        let state = self.up()?;
        let mut rows: Vec<DeliveryRecord> = state
            .deliveries
            .iter()
            .filter(|r| {
                r.entry.cluster_id == Some(cluster)
                    && r.entry.channel_id == channel
                    && before_id.is_none_or(|b| r.id < b)
            })
            .cloned()
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.id));
        rows.truncate(limit.clamp(1, MAX_LIST_LIMIT) as usize);
        Ok(rows)
    }

    async fn count_since(
        &self,
        cluster: Uuid,
        channel: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError> {
        let state = self.up()?;
        let count = state
            .deliveries
            .iter()
            .filter(|r| {
                r.entry.cluster_id == Some(cluster)
                    && r.entry.channel_id == channel
                    && r.entry.origin == origin
                    && r.entry.at >= since
            })
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn count_cluster_since(
        &self,
        cluster: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError> {
        let state = self.up()?;
        let count = state
            .deliveries
            .iter()
            .filter(|r| {
                r.entry.cluster_id == Some(cluster)
                    && r.entry.origin == origin
                    && r.entry.at >= since
            })
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn prune(&self, before: Timestamp, limit: u32) -> Result<u64, RepoError> {
        let mut state = self.up()?;
        let mut candidates: Vec<(Timestamp, i64)> = state
            .deliveries
            .iter()
            .filter(|r| r.entry.at < before)
            .map(|r| (r.entry.at, r.id))
            .collect();
        candidates.sort();
        candidates.truncate(limit as usize);
        let doomed: BTreeSet<i64> = candidates.into_iter().map(|(_, id)| id).collect();
        state.deliveries.retain(|r| !doomed.contains(&r.id));
        Ok(doomed.len() as u64)
    }

    async fn last_per_channel(&self, cluster: Uuid) -> Result<Vec<DeliveryRecord>, RepoError> {
        let state = self.up()?;
        let mut newest: Vec<DeliveryRecord> = Vec::new();
        for channel in state
            .rows
            .iter()
            .filter(|r| r.cluster == Some(cluster) && !r.legacy())
        {
            if let Some(row) = state
                .deliveries
                .iter()
                .filter(|d| d.entry.cluster_id == Some(cluster) && d.entry.channel_id == channel.id)
                .max_by_key(|d| d.id)
            {
                newest.push(row.clone());
            }
        }
        Ok(newest)
    }

    async fn list_cluster(
        &self,
        cluster: Uuid,
        channel: Option<Uuid>,
        cursor: LogCursor,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        let state = self.up()?;
        let mut rows: Vec<DeliveryRecord> = state
            .deliveries
            .iter()
            .filter(|r| {
                r.entry.cluster_id == Some(cluster)
                    && channel.is_none_or(|c| r.entry.channel_id == c)
                    && match cursor {
                        LogCursor::Newest => true,
                        LogCursor::Before(id) => r.id < id,
                        LogCursor::After(id) => r.id > id,
                    }
            })
            .cloned()
            .collect();
        let take = limit.clamp(1, MAX_LIST_LIMIT) as usize;
        match cursor {
            // the rows right after the cursor: the OLDEST of the newer ones, answered newest first
            LogCursor::After(_) => {
                rows.sort_by_key(|r| r.id);
                rows.truncate(take);
                rows.reverse();
            }
            _ => {
                rows.sort_by_key(|r| std::cmp::Reverse(r.id));
                rows.truncate(take);
            }
        }
        Ok(rows)
    }
}

#[async_trait]
impl ChannelFixture for InMemoryChannels {
    async fn id(&self) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        Uuid::from_u128(0xc4a0_0000_0000_0000_0000_0000_0000_0000 + state.issued)
    }

    async fn user(&self) -> Uuid {
        let id = self.id().await;
        self.lock().users.insert(id);
        id
    }

    async fn cluster(&self, _owner: Uuid) -> Uuid {
        let id = self.id().await;
        self.lock().clusters.insert(id);
        id
    }

    async fn remove_user(&self, user: Uuid) {
        let mut state = self.lock();
        state.users.remove(&user);
        // the legacy rows of the account go with it (ON DELETE CASCADE of `user_id`); a cluster channel stays, with the creator and the
        // updater forgotten (ON DELETE SET NULL of `created_by` and `updated_by`)
        state.rows.retain(|r| !(r.legacy() && r.user == user));
        for row in &mut state.rows {
            if row.created_by == Some(user) {
                row.created_by = None;
            }
            if row.updated_by == Some(user) {
                row.updated_by = None;
            }
        }
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        let mut state = self.lock();
        state.clusters.remove(&cluster);
        state.rows.retain(|r| r.cluster != Some(cluster));
        state.audit.retain(|(c, _)| *c != cluster);
    }

    async fn audit(&self, cluster: Uuid) -> Vec<ChannelAuditEntry> {
        self.lock()
            .audit
            .iter()
            .filter(|(c, _)| *c == cluster)
            .map(|(_, e)| e.clone())
            .collect()
    }

    async fn raw(&self, id: Uuid) -> Option<RawChannel> {
        self.lock()
            .rows
            .iter()
            .find(|r| r.id == id)
            .map(|r| RawChannel {
                channel_type: r.channel_type.clone(),
                kind: r.kind.clone(),
                config_text: r
                    .plain
                    .names()
                    .map(|n| format!("\"{n}\":\"{}\"", r.plain.get(n).unwrap_or_default()))
                    .collect::<Vec<_>>()
                    .join(","),
                sealed: r.sealed.clone(),
            })
    }

    async fn add_legacy(
        &self,
        user: Uuid,
        legacy_type: &str,
        _config_json: &str,
        config: ChannelConfig,
        verified: bool,
    ) -> Uuid {
        let id = self.id().await;
        let now = self.clock.now();
        self.lock().rows.push(Row {
            id,
            cluster: None,
            user,
            channel_type: legacy_type.to_string(),
            kind: None,
            display_name: None,
            plain: config,
            sealed: BTreeMap::new(),
            enabled: true,
            min_severity: MinSeverity::Warning,
            retry: RetryPolicy::DEFAULT,
            verified,
            created_by: None,
            updated_by: None,
            created_at: now,
            updated_at: None,
            version: 1,
        });
        id
    }

    async fn settle(&self) {
        self.clock.advance_seconds(1);
    }
}
