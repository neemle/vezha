//! The tests of the channel repository port, its double, the sealing helpers and the three contract suites (VEZHA-208 S7b-1), and the
//! proof that the suites go RED on deliberately flawed implementations (a repository that stores a secret in clear, one that returns
//! a secret in a list, one that loses an update, a delivery log that overwrites, a prune that deletes too much).

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::channel_repo::{
    ChannelCreateOutcome, ChannelRepo, ChannelScope, ChannelStoreError, ChannelUpdate,
    ChannelUpdateOutcome, MinSeverity, NewChannel, OpenChannel, REDACTED_SECRET, RETRY_DELAY_CAP,
    RetryPolicy, StoredChannel, audit_name, backoff_after, changed_fields, open_config,
    seal_config, secret_context,
};
use crate::delivery_log::{DeliveryLog, DeliveryOrigin, DeliveryRecord, NewDelivery};
use crate::notification::ChannelConfig;
use crate::repo::RepoError;
use crate::secret_cipher::{DisabledSecretCipher, SecretCipher, SecretError};
use crate::testing::{
    CANARY_TOKEN, CANARY_URL, ChannelAuditEntry, ChannelFixture, IdentityCipher, InMemoryChannels,
    KIND_OPEN, KIND_VAULT, ManualClock, RawChannel, TestCipher, block_on, contract_registry,
    port_contract_channel_repo, port_contract_delivery_log, port_contract_delivery_log_cluster,
    port_contract_last_delivery, port_contract_secret_cipher,
};

fn world_with(cipher: Arc<dyn SecretCipher>) -> (Arc<ManualClock>, Arc<InMemoryChannels>) {
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let store = Arc::new(InMemoryChannels::new(
        clock.clone(),
        contract_registry(),
        cipher,
    ));
    (clock, store)
}

fn world() -> (Arc<ManualClock>, Arc<InMemoryChannels>) {
    world_with(Arc::new(TestCipher::new(7)))
}

/// The panic text of a suite run that went red (empty when it did not).
fn red_text<F: std::future::Future<Output = ()>>(run: F) -> String {
    match catch_unwind(AssertUnwindSafe(|| block_on(run))) {
        Ok(()) => String::new(),
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "a panic with no text".to_string()),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the double and the suites
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_double_passes_the_channel_repo_contract() {
    let (_, store) = world();
    block_on(port_contract_channel_repo(store.as_ref(), store.as_ref()));
}

#[test]
fn the_double_passes_the_delivery_log_contract() {
    let (_, store) = world();
    block_on(port_contract_delivery_log(store.as_ref()));
}

#[test]
fn the_double_passes_the_cluster_log_and_last_delivery_contracts() {
    let (_, store) = world();
    block_on(port_contract_delivery_log_cluster(store.as_ref()));
    let (_, store) = world();
    block_on(port_contract_last_delivery(
        store.as_ref(),
        store.as_ref(),
        store.as_ref(),
    ));
}

#[test]
fn the_test_cipher_passes_the_cipher_contract() {
    port_contract_secret_cipher(&TestCipher::new(1), &TestCipher::new(2));
}

#[test]
fn a_cipher_that_returns_the_plaintext_fails_the_cipher_contract() {
    let text = red_text(async {
        port_contract_secret_cipher(&IdentityCipher, &IdentityCipher);
    });
    assert!(text.contains("does not contain the plaintext"), "{text}");
}

/// A cipher that ignores the context it is given (so an envelope can be moved to another channel or field).
struct NoContext(TestCipher);

impl SecretCipher for NoContext {
    fn seal(&self, _context: &str, plaintext: &str) -> Result<String, SecretError> {
        self.0.seal("", plaintext)
    }

    fn open(&self, _context: &str, sealed: &str) -> Result<String, SecretError> {
        self.0.open("", sealed)
    }
}

/// A cipher that does not use a fresh nonce: two seals of one value are equal.
struct FixedNonce {
    key: u64,
}

impl SecretCipher for FixedNonce {
    fn seal(&self, context: &str, plaintext: &str) -> Result<String, SecretError> {
        TestCipher::new(self.key).seal(context, plaintext)
    }

    fn open(&self, context: &str, sealed: &str) -> Result<String, SecretError> {
        TestCipher::new(self.key).open(context, sealed)
    }
}

/// A cipher that opens an envelope whatever has been done to its last character.
struct IgnoresTheTag(TestCipher);

impl SecretCipher for IgnoresTheTag {
    fn seal(&self, context: &str, plaintext: &str) -> Result<String, SecretError> {
        self.0.seal(context, plaintext)
    }

    fn open(&self, context: &str, sealed: &str) -> Result<String, SecretError> {
        let mut text = sealed.to_string();
        if let Some(cut) = text.rfind('.') {
            // forget the tag: re-seal nothing, just open the body under a tag recomputed for it
            text.truncate(cut);
        }
        match self.0.open(context, sealed) {
            Ok(v) => Ok(v),
            Err(_) if sealed.len() > 5 => Ok("x".to_string()),
            Err(e) => Err(e),
        }
    }
}

#[test]
fn the_cipher_suite_is_red_on_three_flawed_ciphers() {
    let one = red_text(async {
        port_contract_secret_cipher(
            &NoContext(TestCipher::new(1)),
            &NoContext(TestCipher::new(2)),
        );
    });
    assert!(one.contains("another context"), "{one}");
    // two seals of one value in one context are the same: a nonce that is not fresh
    let two = red_text(async {
        port_contract_secret_cipher(&FixedNonce { key: 1 }, &FixedNonce { key: 2 });
    });
    assert!(two.contains("two seals of one value"), "{two}");
    // a tampered envelope that still opens
    let three = red_text(async {
        port_contract_secret_cipher(
            &IgnoresTheTag(TestCipher::new(1)),
            &IgnoresTheTag(TestCipher::new(2)),
        );
    });
    assert!(
        !three.is_empty(),
        "a cipher that opens anything must fail the suite"
    );
}

#[test]
fn a_secret_stored_in_clear_is_caught_by_the_repo_suite() {
    let (_, store) = world_with(Arc::new(IdentityCipher));
    let text = red_text(port_contract_channel_repo(store.as_ref(), store.as_ref()));
    assert!(
        text.contains("a secret value is in a stored envelope"),
        "the suite must go red on a repository that stores the secret: {text}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// flawed repositories
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RepoFlaw {
    /// `list_for_cluster` returns the unsealed config in the row
    ListLeaksSecrets,
    /// `get` returns the unsealed config in the row
    GetLeaksSecrets,
    /// `update` applies whatever version the caller read
    LostUpdate,
    /// `list_for_user` returns the cluster channels of the user too
    ListsClusterChannelsForUser,
    /// `update` of a legacy row works
    UpdatesLegacyRows,
    /// the audit of an update names nothing
    NoChangedFields,
    /// `delete` removes a channel of any cluster by its id (S7b-2: the delete is scoped by the cluster)
    DeleteIgnoresCluster,
    /// the account of the creator takes the channels it made along (S7b-2: a channel is the cluster's)
    CreatorTakesTheChannelsAlong,
}

struct FlawedRepo {
    inner: Arc<InMemoryChannels>,
    flaw: RepoFlaw,
}

impl FlawedRepo {
    fn leak(&self, mut row: StoredChannel, open: Option<OpenChannel>) -> StoredChannel {
        if let Some(open) = open {
            row.config = open.config;
        }
        row
    }
}

#[async_trait]
impl ChannelRepo for FlawedRepo {
    fn secrets_storable(&self) -> bool {
        self.inner.secrets_storable()
    }

    async fn list_for_cluster(
        &self,
        cluster: Uuid,
    ) -> Result<Vec<StoredChannel>, ChannelStoreError> {
        let rows = self.inner.list_for_cluster(cluster).await?;
        if self.flaw != RepoFlaw::ListLeaksSecrets {
            return Ok(rows);
        }
        let mut out = Vec::new();
        for row in rows {
            let open = self.inner.open(row.id).await?;
            out.push(self.leak(row, open));
        }
        Ok(out)
    }

    async fn list_for_user(&self, user: Uuid) -> Result<Vec<StoredChannel>, ChannelStoreError> {
        let mut rows = self.inner.list_for_user(user).await?;
        if self.flaw == RepoFlaw::ListsClusterChannelsForUser {
            // every cluster channel the user made
            for cluster_row in self.inner.cluster_rows_created_by(user) {
                rows.push(cluster_row);
            }
        }
        Ok(rows)
    }

    async fn get(&self, id: Uuid) -> Result<Option<StoredChannel>, ChannelStoreError> {
        let row = self.inner.get(id).await?;
        match (self.flaw, row) {
            (RepoFlaw::GetLeaksSecrets, Some(row)) => {
                let open = self.inner.open(id).await?;
                Ok(Some(self.leak(row, open)))
            }
            (_, row) => Ok(row),
        }
    }

    async fn open(&self, id: Uuid) -> Result<Option<OpenChannel>, ChannelStoreError> {
        self.inner.open(id).await
    }

    async fn create(
        &self,
        new: NewChannel,
        client_ip: Option<&str>,
    ) -> Result<ChannelCreateOutcome, ChannelStoreError> {
        self.inner.create(new, client_ip).await
    }

    async fn update(
        &self,
        id: Uuid,
        mut update: ChannelUpdate,
        client_ip: Option<&str>,
    ) -> Result<ChannelUpdateOutcome, ChannelStoreError> {
        if self.flaw == RepoFlaw::LostUpdate
            && let Some(current) = self.inner.get(id).await?
        {
            update.expected_version = current.version;
        }
        let out = self.inner.update(id, update.clone(), client_ip).await?;
        if self.flaw == RepoFlaw::UpdatesLegacyRows
            && out == ChannelUpdateOutcome::NotFound
            && let Some(row) = self.inner.get(id).await?
        {
            return Ok(ChannelUpdateOutcome::Updated(Box::new(row)));
        }
        Ok(out)
    }

    async fn delete(
        &self,
        cluster: Uuid,
        id: Uuid,
        actor: Uuid,
        client_ip: Option<&str>,
    ) -> Result<bool, ChannelStoreError> {
        if self.flaw == RepoFlaw::DeleteIgnoresCluster
            && let Some(row) = self.inner.get(id).await?
            && let ChannelScope::Cluster(real) = row.scope
        {
            return self.inner.delete(real, id, actor, client_ip).await;
        }
        self.inner.delete(cluster, id, actor, client_ip).await
    }
}

#[async_trait]
impl ChannelFixture for FlawedRepo {
    async fn id(&self) -> Uuid {
        self.inner.id().await
    }

    async fn user(&self) -> Uuid {
        self.inner.user().await
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        self.inner.cluster(owner).await
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        self.inner.remove_cluster(cluster).await;
    }

    async fn remove_user(&self, user: Uuid) {
        if self.flaw == RepoFlaw::CreatorTakesTheChannelsAlong {
            // the flaw: the channels the account created go with it (the cascade of the old `user_id` column)
            for channel in self.inner.cluster_rows_created_by(user) {
                if let ChannelScope::Cluster(cluster) = channel.scope {
                    let _ = self.inner.delete(cluster, channel.id, user, None).await;
                }
            }
        }
        self.inner.remove_user(user).await;
    }

    async fn audit(&self, cluster: Uuid) -> Vec<ChannelAuditEntry> {
        let mut rows = self.inner.audit(cluster).await;
        if self.flaw == RepoFlaw::NoChangedFields {
            for row in &mut rows {
                row.changed.clear();
            }
        }
        rows
    }

    async fn raw(&self, id: Uuid) -> Option<RawChannel> {
        self.inner.raw(id).await
    }

    async fn add_legacy(
        &self,
        user: Uuid,
        legacy_type: &str,
        config_json: &str,
        config: ChannelConfig,
        verified: bool,
    ) -> Uuid {
        self.inner
            .add_legacy(user, legacy_type, config_json, config, verified)
            .await
    }

    async fn settle(&self) {
        self.inner.settle().await;
    }
}

fn flawed(flaw: RepoFlaw) -> FlawedRepo {
    let (_, store) = world();
    FlawedRepo { inner: store, flaw }
}

#[test]
fn the_repo_suite_is_red_on_each_flaw_and_for_its_reason() {
    let cases = [
        (
            RepoFlaw::NoChangedFields,
            "the audit row of an update names what changed",
        ),
        (
            RepoFlaw::ListLeaksSecrets,
            "holds the non-secret fields only",
        ),
        (
            RepoFlaw::GetLeaksSecrets,
            "holds the non-secret fields only",
        ),
        (
            RepoFlaw::LostUpdate,
            "an update at an old version is a VersionConflict",
        ),
        (
            RepoFlaw::ListsClusterChannelsForUser,
            "is in no user's legacy list",
        ),
        (
            RepoFlaw::UpdatesLegacyRows,
            "a legacy row is not updated through this port",
        ),
        (
            RepoFlaw::DeleteIgnoresCluster,
            "a channel is not deleted through another cluster",
        ),
        (
            RepoFlaw::CreatorTakesTheChannelsAlong,
            "a cluster channel survives the account of its creator",
        ),
    ];
    for (flaw, expect) in cases {
        let repo = flawed(flaw);
        let text = red_text(port_contract_channel_repo(&repo, &repo));
        assert!(
            text.contains(expect),
            "{flaw:?}: the suite must go red for the right reason ({expect}), it said: {text}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// flawed delivery logs
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogFlaw {
    /// a new attempt with the same (channel, notification, attempt) replaces the row
    Overwrites,
    /// `prune` deletes the rows AT the cutoff too
    PruneInclusive,
    /// `prune` ignores its limit
    PruneIgnoresLimit,
    /// `prune` takes the lowest ids first, not the oldest rows
    PruneByIdOrder,
    /// `prune` deletes everything of the channels that have a row before the cutoff
    PruneWholeChannels,
    /// `count_since` leaves out a row at the instant
    CountExclusive,
    /// `count_since` ignores the origin
    CountIgnoresOrigin,
    /// `list` reads a channel's rows whatever cluster they were written for (S7b-1 QA F-9)
    ListIgnoresCluster,
    /// `count_since` counts a channel's rows whatever cluster they were written for
    CountIgnoresCluster,
    /// `count_cluster_since` counts the rows of every cluster
    ClusterCountIgnoresCluster,
    /// `count_cluster_since` counts every origin
    ClusterCountIgnoresOrigin,
    /// `list` is oldest first
    ListOldestFirst,
    /// `list` ignores `before_id`
    ListIgnoresPaging,
    /// the error text is kept as given
    KeepsTheText,
    /// `list_cluster` reads the rows of every cluster (S7d-1)
    ClusterListIgnoresCluster,
    /// `list_cluster` also reads the rows that have no cluster
    ClusterListTakesRowsWithNoCluster,
    /// `list_cluster` ignores the channel filter
    ClusterListIgnoresChannel,
    /// `list_cluster` with `Before` is inclusive
    ClusterListBeforeInclusive,
    /// `list_cluster` with `After` is inclusive
    ClusterListAfterInclusive,
    /// `list_cluster` with `After` answers the newest rows of all, not the ones that follow the cursor
    ClusterListAfterTakesTheNewest,
    /// `list_cluster` with `After` answers oldest first
    ClusterListAfterOldestFirst,
    /// `list_cluster` is oldest first
    ClusterListOldestFirst,
    /// `list_cluster` has no upper bound on the limit
    ClusterListNoClamp,
    /// `list_cluster` answers an empty page for a limit of 0
    ClusterListZeroIsEmpty,
    /// `last_per_channel` answers the OLDEST row of a channel
    LastIsOldest,
    /// `last_per_channel` answers the row with the latest instant, not the highest id
    LastByTime,
    /// `last_per_channel` takes a row written for another cluster
    LastIgnoresCluster,
    /// `last_per_channel` reads the channels from the rows of the log, not from the channel table (a deleted or legacy channel appears)
    LastReadsChannelsFromTheLog,
    /// `last_per_channel` also answers the row of a LEGACY personal channel the log names
    LastIncludesLegacy,
    /// `last_per_channel` also answers the row of a channel that was deleted
    LastIncludesDeleted,
    /// `last_per_channel` answers every row of a channel
    LastAnswersEveryRow,
    /// `last_per_channel` leaves out the channel that has the most rows
    LastDropsABusyChannel,
}

struct FlawedLog {
    flaw: LogFlaw,
    rows: std::sync::Mutex<(i64, Vec<DeliveryRecord>)>,
    /// the channel table `last_per_channel` reads (the double the contract's repository is)
    channels: Option<Arc<InMemoryChannels>>,
}

impl FlawedLog {
    fn new(flaw: LogFlaw) -> Self {
        FlawedLog {
            flaw,
            rows: std::sync::Mutex::new((0, Vec::new())),
            channels: None,
        }
    }

    fn over(flaw: LogFlaw, channels: Arc<InMemoryChannels>) -> Self {
        FlawedLog {
            channels: Some(channels),
            ..Self::new(flaw)
        }
    }
}

#[async_trait]
impl DeliveryLog for FlawedLog {
    async fn append(&self, mut entry: NewDelivery) -> Result<i64, RepoError> {
        let mut guard = self.rows.lock().unwrap();
        let (next, rows) = &mut *guard;
        if self.flaw == LogFlaw::Overwrites {
            rows.retain(|r| {
                !(r.entry.channel_id == entry.channel_id
                    && r.entry.message_id == entry.message_id
                    && r.entry.attempt == entry.attempt)
            });
        }
        if self.flaw != LogFlaw::KeepsTheText {
            entry.dedupe_key = crate::delivery_log::clip_dedupe_key(&entry.dedupe_key);
            entry.error_text = entry
                .error_text
                .as_deref()
                .and_then(|t| crate::delivery_log::safe_error_text(t, &[]));
        }
        *next += 1;
        rows.push(DeliveryRecord { id: *next, entry });
        Ok(*next)
    }

    async fn list(
        &self,
        cluster: Uuid,
        channel: Uuid,
        before_id: Option<i64>,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        let guard = self.rows.lock().unwrap();
        let mut rows: Vec<DeliveryRecord> = guard
            .1
            .iter()
            .filter(|r| {
                r.entry.channel_id == channel
                    && (self.flaw == LogFlaw::ListIgnoresCluster
                        || r.entry.cluster_id == Some(cluster))
                    && (self.flaw == LogFlaw::ListIgnoresPaging
                        || before_id.is_none_or(|b| r.id < b))
            })
            .cloned()
            .collect();
        rows.sort_by_key(|r| r.id);
        if self.flaw != LogFlaw::ListOldestFirst {
            rows.reverse();
        }
        rows.truncate(limit.clamp(1, 200) as usize);
        Ok(rows)
    }

    async fn count_cluster_since(
        &self,
        cluster: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError> {
        let guard = self.rows.lock().unwrap();
        Ok(guard
            .1
            .iter()
            .filter(|r| {
                (self.flaw == LogFlaw::ClusterCountIgnoresCluster
                    || r.entry.cluster_id == Some(cluster))
                    && (self.flaw == LogFlaw::ClusterCountIgnoresOrigin || r.entry.origin == origin)
                    && r.entry.at >= since
            })
            .count() as u32)
    }

    async fn count_since(
        &self,
        cluster: Uuid,
        channel: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError> {
        let guard = self.rows.lock().unwrap();
        Ok(guard
            .1
            .iter()
            .filter(|r| {
                r.entry.channel_id == channel
                    && (self.flaw == LogFlaw::CountIgnoresCluster
                        || r.entry.cluster_id == Some(cluster))
                    && (self.flaw == LogFlaw::CountIgnoresOrigin || r.entry.origin == origin)
                    && if self.flaw == LogFlaw::CountExclusive {
                        r.entry.at > since
                    } else {
                        r.entry.at >= since
                    }
            })
            .count() as u32)
    }

    async fn prune(&self, before: Timestamp, limit: u32) -> Result<u64, RepoError> {
        let mut guard = self.rows.lock().unwrap();
        let rows = &mut guard.1;
        let mut doomed: Vec<(Timestamp, i64, Uuid)> = rows
            .iter()
            .filter(|r| {
                if self.flaw == LogFlaw::PruneInclusive {
                    r.entry.at <= before
                } else {
                    r.entry.at < before
                }
            })
            .map(|r| (r.entry.at, r.id, r.entry.channel_id))
            .collect();
        if self.flaw == LogFlaw::PruneByIdOrder {
            doomed.sort_by_key(|(_, id, _)| *id);
        } else {
            doomed.sort();
        }
        if self.flaw != LogFlaw::PruneIgnoresLimit {
            doomed.truncate(limit as usize);
        }
        let mut ids: Vec<i64> = doomed.iter().map(|(_, id, _)| *id).collect();
        if self.flaw == LogFlaw::PruneWholeChannels {
            let channels: Vec<Uuid> = doomed.iter().map(|(_, _, c)| *c).collect();
            ids = rows
                .iter()
                .filter(|r| channels.contains(&r.entry.channel_id))
                .map(|r| r.id)
                .collect();
        }
        let before_len = rows.len();
        rows.retain(|r| !ids.contains(&r.id));
        Ok((before_len - rows.len()) as u64)
    }

    async fn last_per_channel(&self, cluster: Uuid) -> Result<Vec<DeliveryRecord>, RepoError> {
        // the channels of the cluster, from the channel table the repository of the contract is
        let channel_ids: Vec<Uuid> = match &self.channels {
            Some(channels) => channels
                .list_for_cluster(cluster)
                .await
                .map_err(|_| RepoError::ConnectionLost)?
                .into_iter()
                .map(|c| c.id)
                .collect(),
            None => Vec::new(),
        };
        // the flaws that also take the channel ids of rows the channel table does not have as a channel of this cluster
        let mut channel_ids = channel_ids;
        if matches!(
            self.flaw,
            LogFlaw::LastIncludesLegacy | LogFlaw::LastIncludesDeleted
        ) && let Some(channels) = &self.channels
        {
            let named: Vec<Uuid> = {
                let guard = self.rows.lock().unwrap();
                let mut seen: Vec<Uuid> = Vec::new();
                for r in guard
                    .1
                    .iter()
                    .filter(|r| r.entry.cluster_id == Some(cluster))
                {
                    if !seen.contains(&r.entry.channel_id) {
                        seen.push(r.entry.channel_id);
                    }
                }
                seen
            };
            for id in named {
                match channels.get(id).await {
                    Ok(Some(stored))
                        if stored.legacy && self.flaw == LogFlaw::LastIncludesLegacy =>
                    {
                        channel_ids.push(id)
                    }
                    Ok(None) if self.flaw == LogFlaw::LastIncludesDeleted => channel_ids.push(id),
                    _ => {}
                }
            }
        }
        let guard = self.rows.lock().unwrap();
        let rows_of_cluster: Vec<&DeliveryRecord> = guard
            .1
            .iter()
            .filter(|r| {
                self.flaw == LogFlaw::LastIgnoresCluster || r.entry.cluster_id == Some(cluster)
            })
            .collect();
        let ids: Vec<Uuid> = if self.flaw == LogFlaw::LastReadsChannelsFromTheLog {
            let mut seen: Vec<Uuid> = Vec::new();
            for r in &rows_of_cluster {
                if !seen.contains(&r.entry.channel_id) {
                    seen.push(r.entry.channel_id);
                }
            }
            seen
        } else {
            channel_ids
        };
        let mut out: Vec<DeliveryRecord> = Vec::new();
        for id in ids {
            let mut mine: Vec<&&DeliveryRecord> = rows_of_cluster
                .iter()
                .filter(|r| r.entry.channel_id == id)
                .collect();
            if mine.is_empty() {
                continue;
            }
            match self.flaw {
                LogFlaw::LastAnswersEveryRow => out.extend(mine.iter().map(|r| (***r).clone())),
                LogFlaw::LastIsOldest => {
                    out.push((**mine.iter().min_by_key(|r| r.id).unwrap()).clone())
                }
                LogFlaw::LastByTime => {
                    mine.sort_by_key(|r| (r.entry.at, r.id));
                    out.push((**mine.last().unwrap()).clone());
                }
                _ => out.push((**mine.iter().max_by_key(|r| r.id).unwrap()).clone()),
            }
        }
        if self.flaw == LogFlaw::LastDropsABusyChannel
            && let Some(busiest) = out
                .iter()
                .map(|r| r.entry.channel_id)
                .max_by_key(|id| guard.1.iter().filter(|r| r.entry.channel_id == *id).count())
        {
            out.retain(|r| r.entry.channel_id != busiest);
        }
        Ok(out)
    }

    async fn list_cluster(
        &self,
        cluster: Uuid,
        channel: Option<Uuid>,
        cursor: crate::LogCursor,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        use crate::LogCursor;
        let guard = self.rows.lock().unwrap();
        let mut rows: Vec<DeliveryRecord> = guard
            .1
            .iter()
            .filter(|r| {
                (self.flaw == LogFlaw::ClusterListIgnoresCluster
                    || r.entry.cluster_id == Some(cluster)
                    || (self.flaw == LogFlaw::ClusterListTakesRowsWithNoCluster
                        && r.entry.cluster_id.is_none()))
                    && (self.flaw == LogFlaw::ClusterListIgnoresChannel
                        || channel.is_none_or(|c| r.entry.channel_id == c))
                    && match cursor {
                        LogCursor::Newest => true,
                        LogCursor::Before(b) => {
                            r.id < b
                                || (self.flaw == LogFlaw::ClusterListBeforeInclusive && r.id == b)
                        }
                        LogCursor::After(a) => {
                            r.id > a
                                || (self.flaw == LogFlaw::ClusterListAfterInclusive && r.id == a)
                        }
                    }
            })
            .cloned()
            .collect();
        rows.sort_by_key(|r| r.id);
        let after = matches!(cursor, LogCursor::After(_));
        // newest first, except the flaws
        let newest_first = match (after, self.flaw) {
            (_, LogFlaw::ClusterListOldestFirst) => false,
            (true, LogFlaw::ClusterListAfterTakesTheNewest) => true,
            (true, _) => false,
            (false, _) => true,
        };
        if newest_first {
            rows.reverse();
        }
        let take = match self.flaw {
            LogFlaw::ClusterListNoClamp => limit.max(1) as usize,
            LogFlaw::ClusterListZeroIsEmpty => limit as usize,
            _ => limit.clamp(1, 200) as usize,
        };
        rows.truncate(take);
        // an `After` page is taken oldest first (the rows that follow the cursor) and answered newest first
        if after && !newest_first && self.flaw != LogFlaw::ClusterListAfterOldestFirst {
            rows.reverse();
        }
        Ok(rows)
    }
}

#[test]
fn the_delivery_log_suite_is_green_on_a_correct_log_and_red_on_each_flaw() {
    // control: a flawed-log struct with a flaw that changes nothing the suite looks at would be green; the double is the control
    let cases = [
        (LogFlaw::Overwrites, "nothing is overwritten"),
        (
            LogFlaw::PruneInclusive,
            "only the row before the cutoff goes",
        ),
        (
            LogFlaw::PruneIgnoresLimit,
            "a prune deletes at most `limit` rows",
        ),
        (LogFlaw::PruneByIdOrder, "the OLDEST row by time goes first"),
        (
            LogFlaw::PruneWholeChannels,
            "a prune deletes at most `limit` rows",
        ),
        (
            LogFlaw::CountExclusive,
            "a row stamped at the instant is counted",
        ),
        (LogFlaw::CountIgnoresOrigin, "the origins are counted apart"),
        (LogFlaw::ListOldestFirst, "newest first"),
        (
            LogFlaw::ListIgnoresCluster,
            "a channel's history is not read through another cluster",
        ),
        (
            LogFlaw::CountIgnoresCluster,
            "a channel is not counted through another cluster",
        ),
        (
            LogFlaw::ClusterCountIgnoresCluster,
            "another cluster's rows are not counted",
        ),
        (
            LogFlaw::ClusterCountIgnoresOrigin,
            "the cluster's test sends are the sum over its channels",
        ),
        (LogFlaw::ListIgnoresPaging, "log:"),
        (LogFlaw::KeepsTheText, "log:"),
    ];
    for (flaw, expect) in cases {
        let log = FlawedLog::new(flaw);
        let text = red_text(port_contract_delivery_log(&log));
        assert!(
            text.contains(expect),
            "{flaw:?}: the suite must go red for the right reason ({expect}), it said: {text}"
        );
    }
}

#[test]
fn the_cluster_log_suite_is_green_on_a_correct_log_and_red_on_each_flaw() {
    // the control: the flawed log with no flaw the suite looks at (`KeepsTheText` only changes the text kept) is green
    block_on(port_contract_delivery_log_cluster(&FlawedLog::new(
        LogFlaw::KeepsTheText,
    )));
    let cases = [
        (
            LogFlaw::ClusterListIgnoresCluster,
            "cluster log: the cluster's rows only, newest first",
        ),
        (
            LogFlaw::ClusterListTakesRowsWithNoCluster,
            "cluster log: the cluster's rows only, newest first",
        ),
        (
            LogFlaw::ClusterListOldestFirst,
            "cluster log: the cluster's rows only, newest first",
        ),
        (
            LogFlaw::ClusterListIgnoresChannel,
            "cluster log: one channel's rows",
        ),
        (
            LogFlaw::ClusterListBeforeInclusive,
            "cluster log: the next page continues strictly below `before`",
        ),
        (
            LogFlaw::ClusterListAfterInclusive,
            "cluster log: the rows right after the cursor",
        ),
        (
            LogFlaw::ClusterListAfterTakesTheNewest,
            "cluster log: the rows right after the cursor",
        ),
        (
            LogFlaw::ClusterListAfterOldestFirst,
            "cluster log: the rows right after the cursor",
        ),
        (
            LogFlaw::ClusterListNoClamp,
            "cluster log: a page holds at most 200 rows however many are asked for",
        ),
        (
            LogFlaw::ClusterListZeroIsEmpty,
            "cluster log: a limit of 0 answers one row",
        ),
    ];
    for (flaw, expect) in cases {
        let log = FlawedLog::new(flaw);
        let text = red_text(port_contract_delivery_log_cluster(&log));
        assert!(
            text.contains(expect),
            "{flaw:?}: the suite must go red for the right reason ({expect}), it said: {text}"
        );
    }
}

#[test]
fn the_last_delivery_suite_is_green_on_a_correct_log_and_red_on_each_flaw() {
    let run = |flaw| {
        let (_, store) = world();
        let log = FlawedLog::over(flaw, store.clone());
        red_text(
            async move { port_contract_last_delivery(store.as_ref(), &log, store.as_ref()).await },
        )
    };
    // the control: no flaw the suite looks at
    assert_eq!(run(LogFlaw::KeepsTheText), "");
    let cases = [
        (
            LogFlaw::LastIsOldest,
            "last delivery: the newest row of each channel that has one",
        ),
        (
            LogFlaw::LastAnswersEveryRow,
            "last delivery: the newest row of each channel that has one",
        ),
        (
            LogFlaw::LastDropsABusyChannel,
            "last delivery: the newest row of each channel that has one",
        ),
        (
            LogFlaw::LastByTime,
            "last delivery: the newest row is the one with the highest id",
        ),
        (
            LogFlaw::LastIgnoresCluster,
            "last delivery: another cluster's row is not this cluster's last delivery",
        ),
        (
            LogFlaw::LastReadsChannelsFromTheLog,
            "last delivery: another cluster has its own channels only",
        ),
        (
            LogFlaw::LastIncludesLegacy,
            "last delivery: a legacy channel is not a channel of the cluster",
        ),
        (
            LogFlaw::LastIncludesDeleted,
            "last delivery: a deleted channel has no last delivery",
        ),
    ];
    for (flaw, expect) in cases {
        let text = run(flaw);
        assert!(
            text.contains(expect),
            "{flaw:?}: the suite must go red for the right reason ({expect}), it said: {text}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the double's own rules
// ---------------------------------------------------------------------------------------------------------------------

fn new_open(id: u128, cluster: Uuid, actor: Uuid) -> NewChannel {
    NewChannel {
        id: Uuid::from_u128(id),
        cluster_id: cluster,
        kind: KIND_OPEN.to_string(),
        display_name: None,
        config: ChannelConfig::new().with("target", "t"),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
        created_by: actor,
    }
}

#[test]
fn a_failing_store_fails_every_call_and_changes_nothing() {
    let (_, store) = world();
    let owner = block_on(store.user());
    let cluster = block_on(store.cluster(owner));
    store.fail_with(Some(RepoError::ConnectionLost));
    let down = Err(ChannelStoreError::Repo(RepoError::ConnectionLost));
    assert_eq!(
        block_on(store.create(new_open(9, cluster, owner), None)),
        down.clone().map(|_: ()| ChannelCreateOutcome::LimitReached)
    );
    assert_eq!(
        block_on(store.list_for_cluster(cluster)),
        down.clone().map(|_: ()| Vec::new())
    );
    assert_eq!(
        block_on(store.list_for_user(owner)),
        down.clone().map(|_: ()| Vec::new())
    );
    assert_eq!(
        block_on(store.get(Uuid::from_u128(9))),
        down.clone().map(|_: ()| None)
    );
    assert_eq!(
        block_on(store.open(Uuid::from_u128(9))),
        down.clone().map(|_: ()| None)
    );
    assert_eq!(
        block_on(store.delete(cluster, Uuid::from_u128(9), owner, None)),
        down.clone().map(|_: ()| true)
    );
    assert_eq!(
        block_on(DeliveryLog::list(
            store.as_ref(),
            cluster,
            Uuid::from_u128(9),
            None,
            5
        )),
        Err(RepoError::ConnectionLost)
    );
    assert_eq!(
        block_on(DeliveryLog::count_cluster_since(
            store.as_ref(),
            cluster,
            DeliveryOrigin::Test,
            vezha_domain::datetime::from_unix(0, 0).unwrap()
        )),
        Err(RepoError::ConnectionLost)
    );
    store.fail_with(None);
    assert!(
        block_on(store.list_for_cluster(cluster))
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.deliveries_stored(), 0);
}

#[test]
fn a_cipher_that_is_not_configured_refuses_a_channel_with_a_secret_and_takes_one_without() {
    let (_, store) = world_with(Arc::new(DisabledSecretCipher));
    let owner = block_on(store.user());
    let cluster = block_on(store.cluster(owner));
    let vault = NewChannel {
        kind: KIND_VAULT.to_string(),
        config: ChannelConfig::new()
            .with("url", CANARY_URL)
            .with("token", CANARY_TOKEN)
            .with("room", "r"),
        ..new_open(1, cluster, owner)
    };
    assert_eq!(
        block_on(store.create(vault, None)),
        Err(ChannelStoreError::Secret(SecretError::NotConfigured)),
        "no cipher, no secret stored"
    );
    assert!(
        block_on(store.list_for_cluster(cluster))
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        block_on(store.create(new_open(2, cluster, owner), None)),
        Ok(ChannelCreateOutcome::Created(_))
    ));
}

#[test]
fn the_placeholder_is_never_stored_as_a_secret() {
    let registry = contract_registry();
    let cipher = TestCipher::new(3);
    let config = ChannelConfig::new()
        .with("url", REDACTED_SECRET)
        .with("token", "t")
        .with("room", "r");
    assert_eq!(
        seal_config(
            &registry,
            &cipher,
            Uuid::from_u128(9),
            Uuid::from_u128(1),
            KIND_VAULT,
            &config
        ),
        Err(ChannelStoreError::Secret(SecretError::Failed))
    );
}

#[test]
fn an_empty_secret_is_not_set_and_a_plain_field_is_kept_even_when_empty() {
    let registry = contract_registry();
    let cipher = TestCipher::new(3);
    let config = ChannelConfig::new()
        .with("url", "")
        .with("token", "t")
        .with("room", "");
    let split = seal_config(
        &registry,
        &cipher,
        Uuid::from_u128(9),
        Uuid::from_u128(1),
        KIND_VAULT,
        &config,
    )
    .unwrap();
    assert_eq!(split.sealed.keys().collect::<Vec<_>>(), ["token"]);
    assert_eq!(split.plain.get("room"), Some(""));
    assert!(split.plain.get("url").is_none());
}

#[test]
fn an_unknown_kind_is_refused_by_the_split() {
    let registry = contract_registry();
    assert_eq!(
        seal_config(
            &registry,
            &TestCipher::new(3),
            Uuid::from_u128(9),
            Uuid::from_u128(1),
            "nothing",
            &ChannelConfig::new()
        ),
        Err(ChannelStoreError::UnknownKind)
    );
}

#[test]
fn open_config_needs_every_sealed_secret_to_open_and_returns_nothing_partial() {
    let registry = contract_registry();
    let cipher = TestCipher::new(3);
    let id = Uuid::from_u128(5);
    let cluster = Uuid::from_u128(0xc1);
    let config = ChannelConfig::new()
        .with("url", "u")
        .with("token", "t")
        .with("room", "r");
    let split = seal_config(&registry, &cipher, cluster, id, KIND_VAULT, &config).unwrap();
    assert_eq!(
        open_config(&cipher, cluster, id, &split.plain, &split.sealed),
        Ok(config)
    );
    // another channel's context: the envelope does not open
    assert_eq!(
        open_config(
            &cipher,
            cluster,
            Uuid::from_u128(6),
            &split.plain,
            &split.sealed
        ),
        Err(SecretError::Unreadable)
    );
    // another CLUSTER's context (S7b-1 QA F-11): a row moved by SQL to another cluster keeps its secrets closed
    assert_eq!(
        open_config(
            &cipher,
            Uuid::from_u128(0xc2),
            id,
            &split.plain,
            &split.sealed
        ),
        Err(SecretError::Unreadable)
    );
    // one tampered envelope fails the whole open
    let mut broken: BTreeMap<String, String> = split.sealed.clone();
    broken.insert(
        "token".into(),
        "tc1.0000000000000001.00.0000000000000000".into(),
    );
    assert_eq!(
        open_config(&cipher, cluster, id, &split.plain, &broken),
        Err(SecretError::Unreadable)
    );
    // an envelope moved from one field to the other does not open
    let swapped: BTreeMap<String, String> = [
        ("url".to_string(), split.sealed["token"].clone()),
        ("token".to_string(), split.sealed["url"].clone()),
    ]
    .into();
    assert_eq!(
        open_config(&cipher, cluster, id, &split.plain, &swapped),
        Err(SecretError::Unreadable)
    );
    assert_eq!(
        secret_context(cluster, id, "token"),
        format!("cluster/{cluster}/channel/{id}/token")
    );
}

#[test]
fn the_debug_of_every_channel_type_prints_lengths_not_values() {
    let new = NewChannel {
        kind: KIND_VAULT.to_string(),
        config: ChannelConfig::new()
            .with("url", CANARY_URL)
            .with("token", CANARY_TOKEN),
        ..new_open(1, Uuid::from_u128(2), Uuid::from_u128(3))
    };
    let update = ChannelUpdate {
        expected_version: 1,
        display_name: None,
        config: new.config.clone(),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
        updated_by: Uuid::from_u128(3),
    };
    let split = seal_config(
        &contract_registry(),
        &TestCipher::new(1),
        new.cluster_id,
        new.id,
        KIND_VAULT,
        &new.config,
    )
    .unwrap();
    let text = format!(
        "{new:?}{new:#?}{update:?}{:?}{:#?}",
        split.plain, new.config
    );
    assert!(
        !text.contains(CANARY_URL) && !text.contains(CANARY_TOKEN),
        "{text}"
    );
    let split_text = format!("{split:?}");
    assert!(
        !split_text.contains(CANARY_URL) && !split_text.contains("tc1."),
        "{split_text}"
    );
}

#[test]
fn changed_fields_names_what_changed_in_a_fixed_order() {
    let (_, store) = world();
    let owner = block_on(store.user());
    let cluster = block_on(store.cluster(owner));
    let id = Uuid::from_u128(40);
    let new = NewChannel {
        id,
        kind: KIND_VAULT.to_string(),
        config: ChannelConfig::new()
            .with("url", "u")
            .with("token", "t")
            .with("room", "r"),
        display_name: Some("a".into()),
        ..new_open(40, cluster, owner)
    };
    block_on(store.create(new, None)).unwrap();
    let old = block_on(store.open(id)).unwrap().unwrap();
    let fields: &[&str] = &["url", "token"];
    let base = ChannelUpdate {
        expected_version: 1,
        display_name: Some("a".into()),
        config: old.config.clone(),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
        updated_by: owner,
    };
    assert!(changed_fields(fields, &old, &base).is_empty());
    let name = ChannelUpdate {
        display_name: None,
        ..base.clone()
    };
    assert_eq!(changed_fields(fields, &old, &name), ["name"]);
    let plain = ChannelUpdate {
        config: old.config.clone().with("room", "other"),
        ..base.clone()
    };
    assert_eq!(changed_fields(fields, &old, &plain), ["config"]);
    let secret = ChannelUpdate {
        config: old.config.clone().with("token", "t2"),
        ..base.clone()
    };
    assert_eq!(changed_fields(fields, &old, &secret), ["secrets"]);
    let cleared = ChannelUpdate {
        config: old.config.clone().with("token", ""),
        ..base.clone()
    };
    assert_eq!(
        changed_fields(fields, &old, &cleared),
        ["secrets"],
        "an empty secret is a cleared one"
    );
    let flags = ChannelUpdate {
        enabled: false,
        min_severity: MinSeverity::Critical,
        retry: RetryPolicy {
            max_attempts: 2,
            backoff_seconds: 5,
        },
        ..base
    };
    assert_eq!(
        changed_fields(fields, &old, &flags),
        ["enabled", "min_severity", "retry"]
    );
    assert_eq!(
        audit_name(Some(&"é".repeat(100))).unwrap().chars().count(),
        64
    );
    assert_eq!(audit_name(None), None);
}

#[test]
fn the_backoff_doubles_and_is_capped() {
    let policy = RetryPolicy {
        max_attempts: 10,
        backoff_seconds: 30,
    };
    let seconds: Vec<u64> = (1..=9)
        .map(|a| backoff_after(policy, a).as_secs())
        .collect();
    assert_eq!(seconds, [30, 60, 120, 240, 480, 960, 1920, 3600, 3600]);
    assert_eq!(
        backoff_after(policy, 0),
        Duration::from_secs(30),
        "attempt 0 reads as the first"
    );
    assert_eq!(
        backoff_after(policy, u32::MAX),
        RETRY_DELAY_CAP,
        "no overflow"
    );
    assert_eq!(
        backoff_after(
            RetryPolicy {
                max_attempts: 1,
                backoff_seconds: 3600
            },
            5
        ),
        RETRY_DELAY_CAP
    );
}

#[test]
fn the_retry_policy_bounds() {
    for (attempts, backoff, ok) in [
        (1, 1, true),
        (10, 3600, true),
        (0, 30, false),
        (11, 30, false),
        (5, 0, false),
        (5, 3601, false),
    ] {
        assert_eq!(
            RetryPolicy {
                max_attempts: attempts,
                backoff_seconds: backoff
            }
            .is_valid(),
            ok,
            "{attempts} {backoff}"
        );
    }
    assert_eq!(MinSeverity::parse("warning"), Some(MinSeverity::Warning));
    assert_eq!(MinSeverity::parse("critical"), Some(MinSeverity::Critical));
    assert_eq!(MinSeverity::parse("clear"), None);
    assert_eq!(MinSeverity::parse("Warning"), None);
    assert_eq!(MinSeverity::Critical.as_str(), "critical");
}

#[test]
fn a_scope_tells_a_cluster_channel_from_a_personal_one() {
    let a = Uuid::from_u128(1);
    assert_ne!(ChannelScope::Cluster(a), ChannelScope::Personal(a));
}
