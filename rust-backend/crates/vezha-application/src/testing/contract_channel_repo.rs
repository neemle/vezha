//! The contract suites of the channel repository and the delivery log (VEZHA-208 S7b-1): `port_contract_channel_repo(repo, fixture)` and
//! `port_contract_delivery_log(log)`, the checks every implementation must pass. They run against the in-memory double in this crate's
//! tests and, unchanged, against the Postgres adapter on a disposable database (the adapter's `tests/channels_contract.rs`, database
//! tier): a double and an adapter that disagree on one line are a bug in one of them. Each is also run against deliberately FLAWED
//! implementations (`channel_repo_flawed_tests.rs`) to prove the suite goes red: a repository that stores a secret in clear, one that
//! returns a secret in a list, one that loses an update, a delivery log that overwrites, a prune that deletes too much.
//!
//! The repository suite needs what a channel points at (a user, a cluster: foreign keys), a way to read what is STORED (the port never
//! returns a secret, so the only way to see that it was sealed is to look at the row), the audit rows the port wrote, a legacy row
//! (made by the old handlers, which this port only reads) and a way to let time pass: the [`ChannelFixture`], one per implementation.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use super::exec::join2;
use super::notification::RecordingChannel;
use crate::channel_repo::{
    AUDIT_CREATE_CHANNEL, AUDIT_DELETE_CHANNEL, AUDIT_RESOURCE_NOTIFICATION_CHANNEL,
    AUDIT_UPDATE_CHANNEL, ChannelCreateOutcome, ChannelRepo, ChannelScope, ChannelStoreError,
    ChannelUpdate, ChannelUpdateOutcome, MAX_CHANNELS_PER_CLUSTER, MinSeverity, NewChannel,
    RetryPolicy, StoredChannel,
};
use crate::delivery_log::{
    DeliveryLog, DeliveryOrigin, LogCursor, MAX_DEDUPE_KEY_CHARACTERS, MAX_ERROR_TEXT_BYTES,
    MAX_LIST_LIMIT, NewDelivery,
};
use crate::notification::{ChannelConfig, ChannelRegistry, Severity};
use crate::repo::RepoError;

/// The kind with two secret fields (`url`, `token`) and one plain one (`room`).
pub const KIND_VAULT: &str = "vault";
/// The kind with no secret field (one plain field, `target`).
pub const KIND_OPEN: &str = "open";

/// A secret value that must appear in NO read, NO column, NO audit row, NO `Debug`.
pub const CANARY_URL: &str = "canary-url-7f3a91c2e5";
/// The same for the second secret field.
pub const CANARY_TOKEN: &str = "canary-token-b81d46f0aa";
/// A later value of the token.
pub const CANARY_TOKEN_2: &str = "canary-token2-0c55e1d9bb";

/// The registry the suites (and the Postgres adapter under test) use: [`KIND_VAULT`] and [`KIND_OPEN`].
pub fn contract_registry() -> Arc<ChannelRegistry> {
    Arc::new(
        ChannelRegistry::new(vec![
            Arc::new(RecordingChannel::with_fields(
                KIND_VAULT,
                &["url", "token"],
                &["room"],
            )),
            Arc::new(RecordingChannel::with_fields(KIND_OPEN, &[], &["target"])),
        ])
        .expect("two kinds"),
    )
}

/// What is STORED of a channel, as the fixture reads it from the table (the double from its rows).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawChannel {
    /// The stored `type` text.
    pub channel_type: String,
    /// The stored `kind` (`None` for a legacy row).
    pub kind: Option<String>,
    /// The stored config text (the non-secret fields).
    pub config_text: String,
    /// The stored sealed secrets, by field name.
    pub sealed: BTreeMap<String, String>,
}

/// One audit row as the contract reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelAuditEntry {
    /// Who did it.
    pub actor_id: Uuid,
    /// The action text.
    pub action: String,
    /// The resource type.
    pub resource_type: String,
    /// The target.
    pub resource_id: Option<Uuid>,
    /// `metadata.name`.
    pub name: Option<String>,
    /// `metadata.kind`.
    pub kind: Option<String>,
    /// `metadata.changed`.
    pub changed: Vec<String>,
    /// The client address.
    pub client_ip: Option<String>,
    /// The whole detail as text (the suite searches it for a secret).
    pub metadata_text: String,
}

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait ChannelFixture: Send + Sync {
    /// A fresh id (the port has no random source).
    async fn id(&self) -> Uuid;
    /// A user that exists, new on every call.
    async fn user(&self) -> Uuid;
    /// A cluster that exists, owned by `owner`, new on every call.
    async fn cluster(&self, owner: Uuid) -> Uuid;
    /// Deletes the cluster the way the application does: what hangs off it goes with it.
    async fn remove_cluster(&self, cluster: Uuid);
    /// Deletes the account of `user` the way the application does: the user's legacy personal channels go with it, a cluster channel the
    /// user made does not (it is the cluster's; the creator is forgotten).
    async fn remove_user(&self, user: Uuid);
    /// The audit rows of `cluster`, oldest first.
    async fn audit(&self, cluster: Uuid) -> Vec<ChannelAuditEntry>;
    /// What is stored of the channel `id`; `None` when there is no such row.
    async fn raw(&self, id: Uuid) -> Option<RawChannel>;
    /// A row as the OLD handlers write it (`type` as given, `config_json` as given, no `kind`, no cluster): the id. `config` is what a
    /// correct read of `config_json` makes of it (a fixture over a real table ignores it; the double stores it).
    async fn add_legacy(
        &self,
        user: Uuid,
        legacy_type: &str,
        config_json: &str,
        config: ChannelConfig,
        verified: bool,
    ) -> Uuid;
    /// Lets time pass so that a row stored after this call has a later `created_at` than one stored before it.
    async fn settle(&self);
}

const IP: &str = "198.51.100.7";
const IP_OF_THE_UPDATE: &str = "203.0.113.9";
const IP_OF_THE_DELETE: &str = "192.0.2.44";

fn vault_config(url: &str, token: &str, room: &str) -> ChannelConfig {
    ChannelConfig::new()
        .with("url", url)
        .with("token", token)
        .with("room", room)
}

fn new_vault(id: Uuid, cluster: Uuid, actor: Uuid, name: &str) -> NewChannel {
    NewChannel {
        id,
        cluster_id: cluster,
        kind: KIND_VAULT.to_string(),
        display_name: Some(name.to_string()),
        config: vault_config(CANARY_URL, CANARY_TOKEN, "ops"),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
        created_by: actor,
    }
}

fn new_open(id: Uuid, cluster: Uuid, actor: Uuid) -> NewChannel {
    NewChannel {
        id,
        cluster_id: cluster,
        kind: KIND_OPEN.to_string(),
        display_name: None,
        config: ChannelConfig::new().with("target", "plain-target"),
        enabled: true,
        min_severity: MinSeverity::Critical,
        retry: RetryPolicy::DEFAULT,
        created_by: actor,
    }
}

fn assert_no_canary(text: &str, what: &str) {
    for canary in [CANARY_URL, CANARY_TOKEN, CANARY_TOKEN_2] {
        assert!(
            !text.contains(canary),
            "channels: a secret value is in {what}"
        );
    }
}

/// A read holds no secret: no secret field of the vault kind in its config, no canary in any value.
fn assert_clean(row: &StoredChannel) {
    assert!(
        row.kind != KIND_VAULT
            || (row.config.get("url").is_none() && row.config.get("token").is_none()),
        "channels: a read holds the non-secret fields only (a secret field is in the config of {})",
        row.id
    );
    for name in row.config.names() {
        assert_no_canary(row.config.get(name).unwrap_or_default(), "a read");
    }
}

async fn created(repo: &dyn ChannelRepo, new: NewChannel, ip: Option<&str>) -> StoredChannel {
    let id = new.id;
    match repo
        .create(new, ip)
        .await
        .unwrap_or_else(|e| panic!("channels: create {id} failed: {e}"))
    {
        ChannelCreateOutcome::Created(row) => *row,
        ChannelCreateOutcome::LimitReached => panic!("channels: create {id} hit the limit"),
    }
}

async fn updated(
    repo: &dyn ChannelRepo,
    id: Uuid,
    update: ChannelUpdate,
    ip: Option<&str>,
) -> ChannelUpdateOutcome {
    repo.update(id, update, ip)
        .await
        .unwrap_or_else(|e| panic!("channels: update {id} failed: {e}"))
}

fn update_to(version: i64, actor: Uuid) -> ChannelUpdate {
    ChannelUpdate {
        expected_version: version,
        display_name: Some("Ops 2".to_string()),
        config: vault_config(CANARY_URL, CANARY_TOKEN_2, "ops2"),
        enabled: false,
        min_severity: MinSeverity::Critical,
        retry: RetryPolicy {
            max_attempts: 3,
            backoff_seconds: 10,
        },
        updated_by: actor,
    }
}

/// The channel repository contract.
pub async fn port_contract_channel_repo(repo: &dyn ChannelRepo, fx: &dyn ChannelFixture) {
    let owner = fx.user().await;
    let actor = fx.user().await;
    let actor2 = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let other_cluster = fx.cluster(owner).await;

    // an empty store
    assert!(
        repo.list_for_cluster(cluster)
            .await
            .expect("channels: list")
            .is_empty(),
        "channels: a cluster with no channel has an empty list"
    );
    let nobody = fx.id().await;
    assert_eq!(
        repo.get(nobody).await,
        Ok(None),
        "channels: no such channel is None"
    );
    assert_eq!(
        repo.open(nobody).await,
        Ok(None),
        "channels: open of no channel is None"
    );

    // a create with two secret fields: stored as given, version 1, no secret in what comes back
    let id1 = fx.id().await;
    let first = created(repo, new_vault(id1, cluster, actor, "Ops"), Some(IP)).await;
    assert_eq!(first.id, id1);
    assert_eq!(first.scope, ChannelScope::Cluster(cluster));
    assert_eq!(first.kind, KIND_VAULT);
    assert!(!first.legacy, "channels: a created channel is not legacy");
    assert_eq!(first.display_name.as_deref(), Some("Ops"));
    assert_eq!(
        first.config,
        ChannelConfig::new().with("room", "ops"),
        "channels: the config that comes back holds the non-secret fields only"
    );
    assert_eq!(
        first
            .secrets_set
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["token", "url"],
        "channels: the names of the secrets that are set come back, not their values"
    );
    assert!(first.enabled && !first.verified);
    assert_eq!(first.min_severity, MinSeverity::Warning);
    assert_eq!(first.retry, RetryPolicy::DEFAULT);
    assert_eq!(
        (
            first.created_by,
            first.updated_by,
            first.updated_at,
            first.version
        ),
        (Some(actor), None, None, 1),
        "channels: a new channel is at version 1, made by the creator, changed by nobody"
    );
    assert_no_canary(
        &format!("{first:?}{first:#?}"),
        "the Debug of a stored channel",
    );

    // what is STORED: the plain fields in the config, the secrets sealed, never in clear
    let raw = fx.raw(id1).await.expect("channels: the row is there");
    assert_eq!(raw.kind.as_deref(), Some(KIND_VAULT));
    assert_eq!(
        raw.channel_type, KIND_VAULT,
        "channels: `type` holds the kind of a new channel"
    );
    assert!(
        raw.config_text.contains("ops"),
        "channels: the plain field is stored"
    );
    assert_no_canary(&raw.config_text, "the stored config");
    assert_eq!(
        raw.sealed.keys().map(String::as_str).collect::<Vec<_>>(),
        ["token", "url"],
        "channels: exactly the secret fields are sealed"
    );
    for (name, envelope) in &raw.sealed {
        assert_no_canary(envelope, "a stored envelope");
        assert!(
            !raw.config_text.contains(&format!("\"{name}\"")),
            "channels: a secret field has no entry in the stored config"
        );
    }
    let before_sealed = raw.sealed.clone();

    // the unsealed config, for the send
    let opened = repo
        .open(id1)
        .await
        .expect("channels: open")
        .expect("channels: open finds it");
    assert_eq!(opened.channel, first);
    assert_eq!(
        opened.config,
        vault_config(CANARY_URL, CANARY_TOKEN, "ops"),
        "channels: open returns the whole config, secrets unsealed"
    );
    assert_no_canary(&format!("{opened:?}"), "the Debug of an opened channel");
    let got = repo.get(id1).await.expect("get");
    assert_clean(got.as_ref().expect("channels: get finds it"));
    assert_eq!(got, Some(first.clone()));

    // the audit row of the create
    let audit = fx.audit(cluster).await;
    assert_eq!(audit.len(), 1, "channels: a create writes one audit row");
    assert_eq!(audit[0].actor_id, actor);
    assert_eq!(audit[0].action, AUDIT_CREATE_CHANNEL);
    assert_eq!(audit[0].resource_type, AUDIT_RESOURCE_NOTIFICATION_CHANNEL);
    assert_eq!(audit[0].resource_id, Some(id1));
    assert_eq!(audit[0].name.as_deref(), Some("Ops"));
    assert_eq!(audit[0].kind.as_deref(), Some(KIND_VAULT));
    assert_eq!(audit[0].client_ip.as_deref(), Some(IP));
    assert_no_canary(&audit[0].metadata_text, "the audit row of a create");

    // a second channel of a kind with no secret, a third in another cluster; the list is the cluster's, oldest first
    fx.settle().await;
    let id2 = fx.id().await;
    let second = created(repo, new_open(id2, cluster, actor), None).await;
    assert!(second.secrets_set.is_empty());
    assert_eq!(
        second.config,
        ChannelConfig::new().with("target", "plain-target")
    );
    assert_eq!(second.min_severity, MinSeverity::Critical);
    assert_eq!(
        fx.raw(id2).await.expect("row").sealed.len(),
        0,
        "channels: a kind with no secret field seals nothing"
    );
    fx.settle().await;
    let id3 = fx.id().await;
    created(
        repo,
        new_vault(id3, other_cluster, actor, "Elsewhere"),
        None,
    )
    .await;
    let listed = repo.list_for_cluster(cluster).await.expect("list");
    assert_eq!(
        listed.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![id1, id2],
        "channels: the list holds the cluster's channels only, oldest first"
    );
    for row in &listed {
        assert_clean(row);
    }
    assert_eq!(
        fx.audit(cluster).await.len(),
        2,
        "channels: a create writes its audit row in its own cluster"
    );

    // a refused create writes nothing: a duplicate id, a cluster that does not exist, a kind nobody knows
    match repo.create(new_open(id1, cluster, actor), None).await {
        Err(ChannelStoreError::Repo(RepoError::Conflict { .. })) => {}
        other => panic!("channels: an id that exists is a Conflict, got {other:?}"),
    }
    assert_eq!(
        repo.get(id1).await.expect("get").map(|c| c.kind),
        Some(KIND_VAULT.to_string()),
        "channels: a refused create writes nothing"
    );
    let ghost_cluster = fx.id().await;
    match repo
        .create(new_open(fx.id().await, ghost_cluster, actor), None)
        .await
    {
        Err(ChannelStoreError::Repo(RepoError::Reference { .. })) => {}
        other => panic!("channels: a cluster that does not exist is a Reference, got {other:?}"),
    }
    let mut strange = new_open(fx.id().await, cluster, actor);
    strange.kind = "no_such_kind".to_string();
    assert_eq!(
        repo.create(strange, None).await,
        Err(ChannelStoreError::UnknownKind),
        "channels: a kind the registry does not know is refused"
    );
    assert_eq!(
        fx.audit(cluster).await.len(),
        2,
        "channels: a refused create writes no audit row"
    );

    // an update at the version the caller read
    fx.settle().await;
    let Some(ChannelUpdateOutcome::Updated(after)) =
        Some(updated(repo, id1, update_to(1, actor2), Some(IP_OF_THE_UPDATE)).await)
    else {
        panic!("channels: an update at the current version is stored");
    };
    assert_eq!(after.version, 2, "channels: an update bumps the version");
    assert_eq!(after.display_name.as_deref(), Some("Ops 2"));
    assert_eq!(after.config, ChannelConfig::new().with("room", "ops2"));
    assert!(!after.enabled);
    assert_eq!(after.min_severity, MinSeverity::Critical);
    assert_eq!(
        after.retry,
        RetryPolicy {
            max_attempts: 3,
            backoff_seconds: 10
        }
    );
    assert_eq!(
        after.updated_by,
        Some(actor2),
        "channels: the updater is stamped"
    );
    assert!(
        after.updated_at.is_some(),
        "channels: the time of the update is stamped"
    );
    assert_eq!(
        (
            after.created_by,
            after.created_at,
            after.kind.as_str(),
            after.scope
        ),
        (first.created_by, first.created_at, KIND_VAULT, first.scope),
        "channels: an update changes neither the maker, nor the creation time, nor the kind, nor the cluster"
    );
    let raw = fx.raw(id1).await.expect("row");
    assert_no_canary(&raw.config_text, "the stored config after an update");
    for envelope in raw.sealed.values() {
        assert_no_canary(envelope, "a stored envelope after an update");
    }
    assert_ne!(
        raw.sealed.get("token"),
        before_sealed.get("token"),
        "channels: an updated secret is sealed again"
    );
    let opened = repo.open(id1).await.expect("open").expect("found");
    assert_eq!(
        opened.config,
        vault_config(CANARY_URL, CANARY_TOKEN_2, "ops2"),
        "channels: the new token opens, the secret that did not change is still there"
    );
    let audit = fx.audit(cluster).await;
    let row = audit.last().expect("an audit row");
    assert_eq!(row.action, AUDIT_UPDATE_CHANNEL);
    assert_eq!(row.actor_id, actor2);
    assert_eq!(row.resource_id, Some(id1));
    assert_eq!(row.name.as_deref(), Some("Ops 2"));
    assert_eq!(row.kind.as_deref(), Some(KIND_VAULT));
    assert_eq!(row.client_ip.as_deref(), Some(IP_OF_THE_UPDATE));
    assert_eq!(
        row.changed,
        [
            "name",
            "config",
            "secrets",
            "enabled",
            "min_severity",
            "retry"
        ],
        "channels: the audit row of an update names what changed"
    );
    assert_no_canary(&row.metadata_text, "the audit row of an update");

    // a stale version loses and changes nothing; an unknown id is not found
    assert_eq!(
        updated(repo, id1, update_to(1, actor), None).await,
        ChannelUpdateOutcome::VersionConflict { current: 2 },
        "channels: an update at an old version is a VersionConflict naming the current one"
    );
    assert_eq!(
        repo.get(id1)
            .await
            .expect("get")
            .map(|c| (c.version, c.updated_by)),
        Some((2, Some(actor2))),
        "channels: a refused update changes nothing"
    );
    assert_eq!(
        updated(repo, fx.id().await, update_to(1, actor), None).await,
        ChannelUpdateOutcome::NotFound
    );
    assert_eq!(
        fx.audit(cluster).await.len(),
        3,
        "channels: a refused update writes no audit row"
    );

    // two updates of one version at once: exactly one wins
    let (a, b) = join2(
        updated(repo, id1, update_to(2, actor), None),
        updated(repo, id1, update_to(2, actor2), None),
    )
    .await;
    let wins = [&a, &b]
        .iter()
        .filter(|r| matches!(r, ChannelUpdateOutcome::Updated(_)))
        .count();
    let losses = [&a, &b]
        .iter()
        .filter(|r| matches!(r, ChannelUpdateOutcome::VersionConflict { current: 3 }))
        .count();
    assert_eq!(
        (wins, losses),
        (1, 1),
        "channels: of two updates of one version exactly one wins: {a:?} / {b:?}"
    );
    assert_eq!(
        repo.get(id1).await.expect("get").map(|c| c.version),
        Some(3)
    );

    // an update that changes nothing still bumps the version and says so
    let same = ChannelUpdate {
        expected_version: 3,
        display_name: Some("Ops 2".to_string()),
        config: vault_config(CANARY_URL, CANARY_TOKEN_2, "ops2"),
        enabled: false,
        min_severity: MinSeverity::Critical,
        retry: RetryPolicy {
            max_attempts: 3,
            backoff_seconds: 10,
        },
        updated_by: actor,
    };
    assert!(matches!(
        updated(repo, id1, same, None).await,
        ChannelUpdateOutcome::Updated(c) if c.version == 4
    ));
    assert_eq!(
        fx.audit(cluster).await.last().map(|r| r.changed.clone()),
        Some(Vec::new()),
        "channels: an update that changes nothing audits an empty list of changes"
    );

    // delete: the row and an audit row for the deleting actor, once
    let audit_before = fx.audit(cluster).await.len();
    // S7b-2: a delete is scoped by the cluster: the channel of another cluster is not deleted by naming it, and nothing is written
    assert_eq!(
        repo.delete(other_cluster, id2, actor2, Some(IP_OF_THE_DELETE))
            .await,
        Ok(false),
        "channels: a channel is not deleted through another cluster"
    );
    assert!(
        repo.get(id2).await.expect("get").is_some()
            && fx.audit(cluster).await.len() == audit_before,
        "channels: a delete through another cluster changes and audits nothing"
    );
    assert_eq!(
        repo.delete(cluster, id2, actor2, Some(IP_OF_THE_DELETE))
            .await,
        Ok(true),
        "channels: deleting a channel says so"
    );
    assert_eq!(repo.get(id2).await.expect("get"), None);
    let audit = fx.audit(cluster).await;
    assert_eq!(audit.len(), audit_before + 1);
    let row = audit.last().expect("row");
    assert_eq!(
        (
            row.action.as_str(),
            row.actor_id,
            row.resource_id,
            row.client_ip.as_deref()
        ),
        (
            AUDIT_DELETE_CHANNEL,
            actor2,
            Some(id2),
            Some(IP_OF_THE_DELETE)
        )
    );
    assert_eq!(row.kind.as_deref(), Some(KIND_OPEN));
    assert_eq!(
        repo.delete(cluster, id2, actor2, None).await,
        Ok(false),
        "channels: deleting it again is false, not an error"
    );
    assert_eq!(
        fx.audit(cluster).await.len(),
        audit_before + 1,
        "channels: a delete that found nothing writes no audit row"
    );
    assert!(fx.raw(id2).await.is_none(), "channels: the row is gone");

    // the limit per cluster: the other cluster has one channel; fill it, then the next is refused, whatever the concurrency
    for _ in 1..MAX_CHANNELS_PER_CLUSTER {
        created(repo, new_open(fx.id().await, other_cluster, actor), None).await;
    }
    assert_eq!(
        repo.list_for_cluster(other_cluster)
            .await
            .expect("list")
            .len(),
        MAX_CHANNELS_PER_CLUSTER
    );
    assert_eq!(
        repo.create(new_open(fx.id().await, other_cluster, actor), None)
            .await,
        Ok(ChannelCreateOutcome::LimitReached),
        "channels: a cluster has at most {MAX_CHANNELS_PER_CLUSTER} channels"
    );
    let one_out = repo.list_for_cluster(other_cluster).await.expect("list")[0].id;
    assert_eq!(
        repo.delete(other_cluster, one_out, actor, None).await,
        Ok(true)
    );
    let (x, y) = join2(
        repo.create(new_open(fx.id().await, other_cluster, actor), None),
        repo.create(new_open(fx.id().await, other_cluster, actor), None),
    )
    .await;
    let made = [&x, &y]
        .iter()
        .filter(|r| matches!(r, Ok(ChannelCreateOutcome::Created(_))))
        .count();
    let refused = [&x, &y]
        .iter()
        .filter(|r| matches!(r, Ok(ChannelCreateOutcome::LimitReached)))
        .count();
    assert_eq!(
        (made, refused),
        (1, 1),
        "channels: two creates into the last free place: exactly one is stored: {x:?} / {y:?}"
    );
    assert_eq!(
        repo.list_for_cluster(other_cluster)
            .await
            .expect("list")
            .len(),
        MAX_CHANNELS_PER_CLUSTER
    );

    // legacy rows: written by the old handlers, read here with the kind in the lowercase spelling, never written
    let legacy_user = fx.user().await;
    let email_id = fx
        .add_legacy(
            legacy_user,
            "Email",
            "{\"email\":\"alice@example.test\"}",
            ChannelConfig::new().with("email", "alice@example.test"),
            true,
        )
        .await;
    fx.settle().await;
    let telegram_id = fx
        .add_legacy(
            legacy_user,
            "TELEGRAM",
            "{\"chat_id\":-1001234567890}",
            ChannelConfig::new().with("chat_id", "-1001234567890"),
            false,
        )
        .await;
    let legacy = repo
        .list_for_user(legacy_user)
        .await
        .expect("list_for_user");
    assert_eq!(
        legacy.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![email_id, telegram_id],
        "channels: the legacy rows of a user, oldest first"
    );
    assert_eq!(
        legacy.iter().map(|c| c.kind.as_str()).collect::<Vec<_>>(),
        ["email", "telegram"],
        "channels: a legacy type is mapped to the lowercase kind, whatever its stored case"
    );
    for row in &legacy {
        assert!(row.legacy, "channels: a legacy row says so");
        assert_eq!(row.scope, ChannelScope::Personal(legacy_user));
        assert!(row.secrets_set.is_empty() && row.enabled);
        assert_eq!(
            (
                row.min_severity,
                row.retry,
                row.version,
                row.created_by,
                row.updated_at
            ),
            (MinSeverity::Warning, RetryPolicy::DEFAULT, 1, None, None),
            "channels: a legacy row has the defaults of the new columns"
        );
    }
    assert_eq!(
        legacy[0].config,
        ChannelConfig::new().with("email", "alice@example.test")
    );
    assert_eq!(
        legacy[1].config,
        ChannelConfig::new().with("chat_id", "-1001234567890"),
        "channels: a number in a legacy config is read as its text"
    );
    assert_eq!(
        (legacy[0].verified, legacy[1].verified),
        (true, false),
        "channels: the verified flag of a legacy row is read"
    );
    assert_eq!(
        repo.get(email_id).await.expect("get").as_ref(),
        Some(&legacy[0])
    );
    let opened = repo.open(telegram_id).await.expect("open").expect("found");
    assert_eq!(opened.config, legacy[1].config);
    assert!(opened.channel.legacy);
    assert!(
        repo.list_for_cluster(cluster)
            .await
            .expect("list")
            .iter()
            .all(|c| !c.legacy),
        "channels: a legacy row is in no cluster's list"
    );
    assert!(
        repo.list_for_user(actor).await.expect("list").is_empty(),
        "channels: a cluster channel is in no user's legacy list, its creator's included"
    );
    assert_eq!(
        updated(repo, email_id, update_to(1, actor), None).await,
        ChannelUpdateOutcome::NotFound,
        "channels: a legacy row is not updated through this port"
    );
    assert_eq!(
        repo.delete(cluster, telegram_id, actor, None).await,
        Ok(false),
        "channels: a legacy row is not deleted through this port"
    );
    assert!(
        fx.raw(email_id).await.is_some() && fx.raw(telegram_id).await.is_some(),
        "channels: the legacy rows are untouched"
    );

    // a channel is the CLUSTER's (S7b-2): the account of its creator can go without taking it, and its creator is forgotten; the
    // legacy personal channels of the same account go with it as they always did
    let leaver = fx.user().await;
    let leaver_channel = fx.id().await;
    created(repo, new_open(leaver_channel, cluster, leaver), None).await;
    let leaver_legacy = fx
        .add_legacy(
            leaver,
            "Email",
            "{\"email\":\"leaver@example.test\"}",
            ChannelConfig::new().with("email", "leaver@example.test"),
            true,
        )
        .await;
    fx.remove_user(leaver).await;
    let kept = repo
        .get(leaver_channel)
        .await
        .expect("get")
        .expect("channels: a cluster channel survives the account of its creator");
    assert_eq!(
        (kept.created_by, kept.scope),
        (None, ChannelScope::Cluster(cluster)),
        "channels: the creator of a surviving channel is forgotten, the cluster stays its owner"
    );
    assert_eq!(
        repo.get(leaver_legacy).await.expect("get"),
        None,
        "channels: the legacy channels of a deleted account go with it"
    );
    assert!(
        repo.list_for_cluster(cluster)
            .await
            .expect("list")
            .iter()
            .any(|c| c.id == leaver_channel),
        "channels: the cluster still lists the channel"
    );

    // a channel goes with its cluster
    fx.remove_cluster(other_cluster).await;
    assert_eq!(
        repo.get(id3).await.expect("get"),
        None,
        "channels: a channel goes with its cluster"
    );
    assert!(
        repo.list_for_cluster(other_cluster)
            .await
            .expect("list")
            .is_empty()
    );
    assert!(
        repo.get(id1).await.expect("get").is_some(),
        "channels: the channels of another cluster stay"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the delivery log
// ---------------------------------------------------------------------------------------------------------------------

fn at(seconds: i64) -> Timestamp {
    datetime::from_unix(1_800_000_000 + seconds, 0).expect("an instant")
}

/// The cluster every row of the log contract is written for (the log has no foreign key to the clusters).
const LOG_CLUSTER: Uuid = Uuid::from_u128(0xc1);
/// A cluster that has no row in the log contract.
const OTHER_LOG_CLUSTER: Uuid = Uuid::from_u128(0xc2);

fn delivery(channel: Uuid, message: u128, seconds: i64, origin: DeliveryOrigin) -> NewDelivery {
    NewDelivery {
        channel_id: channel,
        cluster_id: Some(LOG_CLUSTER),
        message_id: Uuid::from_u128(message),
        dedupe_key: format!("incident-{message}"),
        severity: Severity::Critical,
        origin,
        actor_id: (origin == DeliveryOrigin::Test).then(|| Uuid::from_u128(0xac)),
        attempt: 1,
        outcome: "delivered".to_string(),
        retryable: false,
        retry_after: None,
        http_status_class: None,
        latency_ms: 42,
        error_text: None,
        at: at(seconds),
    }
}

/// The delivery log contract.
pub async fn port_contract_delivery_log(log: &dyn DeliveryLog) {
    let ch = Uuid::from_u128(0xd001);
    let other = Uuid::from_u128(0xd002);
    let cutoff = at(1000);

    assert!(
        log.list(LOG_CLUSTER, ch, None, 10)
            .await
            .expect("list")
            .is_empty()
    );
    assert_eq!(
        log.count_since(LOG_CLUSTER, ch, DeliveryOrigin::Test, at(0))
            .await,
        Ok(0)
    );
    assert_eq!(
        log.prune(cutoff, 100).await,
        Ok(0),
        "log: pruning an empty log deletes nothing"
    );

    // rows round-trip, newest first; ids grow
    let mut failing = delivery(ch, 2, 10, DeliveryOrigin::Alert);
    failing.outcome = "rate_limited".to_string();
    failing.retryable = true;
    failing.retry_after = Some(Duration::from_secs(30));
    failing.http_status_class = Some(4);
    failing.error_text = Some("http 429".to_string());
    failing.severity = Severity::Warning;
    failing.attempt = 3;
    failing.latency_ms = 1234;
    let a = log
        .append(delivery(ch, 1, 0, DeliveryOrigin::Alert))
        .await
        .expect("append");
    let b = log.append(failing.clone()).await.expect("append");
    let c = log
        .append(delivery(ch, 3, 20, DeliveryOrigin::Test))
        .await
        .expect("append");
    assert!(
        a < b && b < c,
        "log: the ids of the rows grow with every append"
    );
    log.append(delivery(other, 9, 5, DeliveryOrigin::Alert))
        .await
        .expect("append another channel's");
    let rows = log.list(LOG_CLUSTER, ch, None, 10).await.expect("list");
    assert_eq!(
        rows.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![c, b, a],
        "log: newest first, one channel's rows only"
    );
    assert_eq!(
        rows[1].entry, failing,
        "log: a row comes back as it was appended"
    );
    assert_eq!(
        rows[0].entry.actor_id,
        Some(Uuid::from_u128(0xac)),
        "log: the user who started a test is kept"
    );

    // an append never replaces a row: the same notification and attempt twice are two rows
    let twice = delivery(ch, 1, 0, DeliveryOrigin::Alert);
    let d1 = log.append(twice.clone()).await.expect("append");
    let d2 = log.append(twice).await.expect("append");
    assert_ne!(d1, d2);
    assert_eq!(
        log.list(LOG_CLUSTER, ch, None, 50)
            .await
            .expect("list")
            .len(),
        5,
        "log: nothing is overwritten"
    );

    // paging
    let page1 = log.list(LOG_CLUSTER, ch, None, 2).await.expect("list");
    assert_eq!(
        page1.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![d2, d1],
        "log: a page holds the newest rows"
    );
    let page2 = log.list(LOG_CLUSTER, ch, Some(d1), 2).await.expect("list");
    assert_eq!(
        page2.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![c, b],
        "log: the next page continues below `before_id`"
    );
    assert_eq!(
        log.list(LOG_CLUSTER, ch, None, 0)
            .await
            .expect("list")
            .len(),
        1,
        "log: a limit of 0 answers one row"
    );

    // the bounds: text is cut, control characters go, an address is not kept
    let mut long = delivery(ch, 4, 30, DeliveryOrigin::Alert);
    long.dedupe_key = "k".repeat(MAX_DEDUPE_KEY_CHARACTERS + 300);
    long.error_text = Some("é".repeat(400));
    let long_id = log.append(long).await.expect("append");
    let mut unsafe_text = delivery(ch, 5, 31, DeliveryOrigin::Alert);
    unsafe_text.error_text =
        Some("failed\r\nat https://hooks.example.test/secret/path".to_string());
    let unsafe_id = log.append(unsafe_text).await.expect("append");
    let mut control = delivery(ch, 6, 32, DeliveryOrigin::Alert);
    control.error_text = Some("line one\nline\ttwo\u{0}".to_string());
    let control_id = log.append(control).await.expect("append");
    let rows = log.list(LOG_CLUSTER, ch, None, 10).await.expect("list");
    let row = |id: i64| {
        rows.iter()
            .find(|r| r.id == id)
            .expect("a row")
            .entry
            .clone()
    };
    assert_eq!(
        row(long_id).dedupe_key.chars().count(),
        MAX_DEDUPE_KEY_CHARACTERS,
        "log: a dedupe key is cut to {MAX_DEDUPE_KEY_CHARACTERS} characters"
    );
    let text = row(long_id).error_text.expect("a text");
    assert!(
        text.len() <= MAX_ERROR_TEXT_BYTES && text.chars().all(|c| c == 'é'),
        "log: an error text is cut to {MAX_ERROR_TEXT_BYTES} bytes on a character boundary"
    );
    let text = row(unsafe_id).error_text.unwrap_or_default();
    assert!(
        !text.contains("://") && !text.contains("hooks.example") && !text.contains("secret"),
        "log: an address does not reach the log: {text:?}"
    );
    let text = row(control_id).error_text.expect("a text");
    assert!(
        !text.chars().any(char::is_control),
        "log: control characters do not reach the log"
    );
    // at most MAX_LIST_LIMIT rows however many are asked for
    for n in 0..(MAX_LIST_LIMIT as i64 + 5) {
        log.append(delivery(other, 100 + n as u128, 500, DeliveryOrigin::Alert))
            .await
            .expect("append");
    }
    assert_eq!(
        log.list(LOG_CLUSTER, other, None, 100_000)
            .await
            .expect("list")
            .len(),
        MAX_LIST_LIMIT as usize,
        "log: a list answers at most {MAX_LIST_LIMIT} rows"
    );

    // count_since: one channel, one origin, from the instant on (inclusive)
    let counter = Uuid::from_u128(0xd003);
    for (n, (seconds, origin)) in [
        (0, DeliveryOrigin::Test),
        (10, DeliveryOrigin::Test),
        (20, DeliveryOrigin::Test),
        (15, DeliveryOrigin::Alert),
    ]
    .into_iter()
    .enumerate()
    {
        log.append(delivery(counter, 200 + n as u128, seconds, origin))
            .await
            .expect("append");
    }
    let count = |origin, seconds| log.count_since(LOG_CLUSTER, counter, origin, at(seconds));
    assert_eq!(
        count(DeliveryOrigin::Test, -1).await,
        Ok(3),
        "log: the origins are counted apart"
    );
    assert_eq!(
        count(DeliveryOrigin::Test, 0).await,
        Ok(3),
        "log: a row stamped at the instant is counted"
    );
    assert_eq!(
        count(DeliveryOrigin::Test, 10).await,
        Ok(2),
        "log: a row stamped at the instant is counted"
    );
    assert_eq!(count(DeliveryOrigin::Test, 11).await, Ok(1));
    assert_eq!(count(DeliveryOrigin::Test, 21).await, Ok(0));
    assert_eq!(
        count(DeliveryOrigin::Alert, 0).await,
        Ok(1),
        "log: the origins are counted apart"
    );
    assert_eq!(
        log.count_since(LOG_CLUSTER, ch, DeliveryOrigin::Test, at(0))
            .await,
        Ok(1),
        "log: the channels are counted apart"
    );
    // S7b-2 (S7b-1 QA F-9): a row is in the cluster it was written for; the same channel id asked through another cluster is empty
    assert!(
        log.list(OTHER_LOG_CLUSTER, ch, None, 200)
            .await
            .expect("list")
            .is_empty(),
        "log: a channel's history is not read through another cluster"
    );
    assert_eq!(
        log.count_since(OTHER_LOG_CLUSTER, ch, DeliveryOrigin::Test, at(0))
            .await,
        Ok(0),
        "log: a channel is not counted through another cluster"
    );
    // the cluster count adds up every channel of the cluster (a channel that is gone included: the log has no foreign key), one origin
    assert_eq!(
        log.count_cluster_since(LOG_CLUSTER, DeliveryOrigin::Test, at(0))
            .await,
        Ok(4),
        "log: the cluster's test sends are the sum over its channels (3 of the counter, 1 of the first channel)"
    );
    assert_eq!(
        log.count_cluster_since(LOG_CLUSTER, DeliveryOrigin::Test, at(11))
            .await,
        Ok(2),
        "log: the cluster count starts at the instant, inclusive"
    );
    assert_eq!(
        log.count_cluster_since(OTHER_LOG_CLUSTER, DeliveryOrigin::Test, at(0))
            .await,
        Ok(0),
        "log: another cluster's rows are not counted"
    );
    let mut foreign = delivery(counter, 250, 5, DeliveryOrigin::Test);
    foreign.cluster_id = Some(OTHER_LOG_CLUSTER);
    log.append(foreign).await.expect("append");
    assert_eq!(
        log.count_since(LOG_CLUSTER, counter, DeliveryOrigin::Test, at(-1))
            .await,
        Ok(3),
        "log: a row of the same channel id written for another cluster is not this cluster's"
    );
    assert_eq!(
        log.count_cluster_since(OTHER_LOG_CLUSTER, DeliveryOrigin::Test, at(0))
            .await,
        Ok(1)
    );

    // prune: strictly before, oldest BY TIME first, at most `limit`. Everything above is long before 1500 s: clear it first.
    let cleared = log.prune(at(1500), 100_000).await.expect("prune");
    assert!(cleared > 0, "log: the rows before the cutoff are deleted");
    assert!(
        log.list(LOG_CLUSTER, ch, None, 200)
            .await
            .expect("list")
            .is_empty()
            && log
                .list(LOG_CLUSTER, other, None, 200)
                .await
                .expect("list")
                .is_empty(),
        "log: a prune deletes the rows of every channel that are before the cutoff"
    );
    let pr = Uuid::from_u128(0xd004);
    // appended in this order, so the ids and the times disagree: 2050 s has the lowest id, 2000 s is the oldest
    let first_id = log
        .append(delivery(pr, 300, 2050, DeliveryOrigin::Alert))
        .await
        .expect("append");
    for (message, seconds) in [(301, 2000), (302, 2020), (303, 2030)] {
        log.append(delivery(pr, message, seconds, DeliveryOrigin::Alert))
            .await
            .expect("append");
    }
    let times = |rows: Vec<crate::delivery_log::DeliveryRecord>| -> Vec<i64> {
        rows.iter()
            .map(|r| datetime::unix_secs(r.entry.at) - 1_800_000_000)
            .collect()
    };
    assert_eq!(
        log.prune(at(1999), 100).await,
        Ok(0),
        "log: a cutoff before every row deletes nothing"
    );
    assert_eq!(
        log.prune(at(2060), 1).await,
        Ok(1),
        "log: a prune deletes at most `limit` rows"
    );
    assert_eq!(
        times(log.list(LOG_CLUSTER, pr, None, 200).await.expect("list")),
        [2030, 2020, 2050],
        "log: the OLDEST row by time goes first (not the lowest id)"
    );
    assert_eq!(
        log.prune(at(2030), 100).await,
        Ok(1),
        "log: only the row before the cutoff goes"
    );
    assert_eq!(
        times(log.list(LOG_CLUSTER, pr, None, 200).await.expect("list")),
        [2030, 2050],
        "log: the row stamped AT the cutoff stays"
    );
    assert_eq!(
        log.prune(at(2030), 100).await,
        Ok(0),
        "log: pruning again deletes nothing"
    );
    // ids are not reused after a prune
    let later = log
        .append(delivery(pr, 304, 2060, DeliveryOrigin::Alert))
        .await
        .expect("append");
    assert!(later > first_id, "log: an id is never reused");
}

// ---------------------------------------------------------------------------------------------------------------------
// the delivery log, S7d-1: the cluster-wide history and the last delivery of each channel
// ---------------------------------------------------------------------------------------------------------------------

/// A row of the log written for `cluster` through `channel`.
fn row_for(
    cluster: Option<Uuid>,
    channel: Uuid,
    message: u128,
    seconds: i64,
    origin: DeliveryOrigin,
) -> NewDelivery {
    NewDelivery {
        cluster_id: cluster,
        ..delivery(channel, message, seconds, origin)
    }
}

fn ids_of(rows: &[crate::delivery_log::DeliveryRecord]) -> Vec<i64> {
    rows.iter().map(|r| r.id).collect()
}

/// The cluster-wide history of the log (S7d-1): `list_cluster`. A cluster the other parts of the contract never use, so the rows here are
/// the only ones the cluster has.
pub async fn port_contract_delivery_log_cluster(log: &dyn DeliveryLog) {
    let c = Uuid::from_u128(0xc3_01);
    let d = Uuid::from_u128(0xc3_02);
    let (a, b, x) = (
        Uuid::from_u128(0xe001),
        Uuid::from_u128(0xe002),
        Uuid::from_u128(0xe003),
    );
    let all = |cursor, limit| log.list_cluster(c, None, cursor, limit);
    assert!(
        all(LogCursor::Newest, 50).await.expect("list").is_empty(),
        "cluster log: a cluster with no row has an empty history"
    );

    let append =
        async |cluster: Option<Uuid>, channel: Uuid, message: u128, origin: DeliveryOrigin| {
            log.append(row_for(cluster, channel, message, message as i64, origin))
                .await
                .expect("append")
        };
    let r1 = append(Some(c), a, 1, DeliveryOrigin::Alert).await;
    let r2 = append(Some(c), b, 2, DeliveryOrigin::Alert).await;
    let r3 = append(Some(c), a, 3, DeliveryOrigin::Test).await;
    // other tenants' rows: another cluster's channel, the SAME channel id written for another cluster, and a row with no cluster
    append(Some(d), x, 4, DeliveryOrigin::Alert).await;
    let r5 = append(Some(c), b, 5, DeliveryOrigin::Alert).await;
    let r6 = append(Some(c), a, 6, DeliveryOrigin::Alert).await;
    append(Some(d), x, 7, DeliveryOrigin::Alert).await;
    let r8 = append(Some(c), b, 8, DeliveryOrigin::Alert).await;
    append(Some(d), a, 9, DeliveryOrigin::Alert).await;
    append(None, a, 10, DeliveryOrigin::Alert).await;
    assert!(r1 < r2 && r2 < r3 && r3 < r5 && r5 < r6 && r6 < r8);

    // the whole history of the cluster: its rows only, whatever channel they name, newest first
    let page = all(LogCursor::Newest, 50).await.expect("list");
    assert_eq!(
        ids_of(&page),
        vec![r8, r6, r5, r3, r2, r1],
        "cluster log: the cluster's rows only, newest first (another cluster's rows, a row with no cluster, and a row that names this cluster's channel but was written for another cluster are not in it)"
    );
    assert!(
        page.iter().all(|r| r.entry.cluster_id == Some(c)),
        "cluster log: every row is this cluster's"
    );
    // a row is the row the per-channel history shows
    let own = log.list(c, a, None, 50).await.expect("list");
    for row in &own {
        assert!(
            page.contains(row),
            "cluster log: a row is exactly the row the history of its channel shows"
        );
    }

    // one channel
    assert_eq!(
        ids_of(
            &log.list_cluster(c, Some(a), LogCursor::Newest, 50)
                .await
                .expect("list")
        ),
        vec![r6, r3, r1],
        "cluster log: one channel's rows"
    );
    assert!(
        log.list_cluster(c, Some(x), LogCursor::Newest, 50)
            .await
            .expect("list")
            .is_empty(),
        "cluster log: another cluster's channel has no row in this cluster's history"
    );
    assert!(
        log.list_cluster(c, Some(Uuid::from_u128(0xe0ff)), LogCursor::Newest, 50)
            .await
            .expect("list")
            .is_empty(),
        "cluster log: a channel nobody wrote for is empty"
    );
    assert_eq!(
        ids_of(
            &log.list_cluster(d, Some(a), LogCursor::Newest, 50)
                .await
                .expect("list")
        )
        .len(),
        1,
        "cluster log: the same channel id asked through the other cluster is that cluster's one row"
    );

    // older: strictly below the cursor
    assert_eq!(
        ids_of(&all(LogCursor::Newest, 2).await.expect("list")),
        vec![r8, r6],
        "cluster log: a page holds the newest rows"
    );
    assert_eq!(
        ids_of(&all(LogCursor::Before(r6), 2).await.expect("list")),
        vec![r5, r3],
        "cluster log: the next page continues strictly below `before`"
    );
    assert_eq!(
        ids_of(&all(LogCursor::Before(r3), 50).await.expect("list")),
        vec![r2, r1]
    );
    assert!(
        all(LogCursor::Before(r1), 50)
            .await
            .expect("list")
            .is_empty(),
        "cluster log: nothing is older than the oldest row"
    );
    assert!(
        all(LogCursor::Before(0), 50)
            .await
            .expect("list")
            .is_empty()
            && all(LogCursor::Before(-5), 50)
                .await
                .expect("list")
                .is_empty(),
        "cluster log: a cursor at or below zero is before everything"
    );
    assert_eq!(
        ids_of(&all(LogCursor::Before(i64::MAX), 50).await.expect("list")),
        vec![r8, r6, r5, r3, r2, r1],
        "cluster log: a cursor past the newest row is the newest page"
    );
    assert_eq!(
        ids_of(
            &log.list_cluster(c, Some(a), LogCursor::Before(r6), 50)
                .await
                .expect("list")
        ),
        vec![r3, r1],
        "cluster log: one channel, older"
    );

    // newer: strictly above the cursor, the ones that follow it, answered newest first
    assert_eq!(
        ids_of(&all(LogCursor::After(r1), 2).await.expect("list")),
        vec![r3, r2],
        "cluster log: the rows right after the cursor, newest first (not the newest rows of all)"
    );
    assert_eq!(
        ids_of(&all(LogCursor::After(r3), 2).await.expect("list")),
        vec![r6, r5]
    );
    assert_eq!(
        ids_of(&all(LogCursor::After(r6), 50).await.expect("list")),
        vec![r8]
    );
    assert!(
        all(LogCursor::After(r8), 50)
            .await
            .expect("list")
            .is_empty()
            && all(LogCursor::After(i64::MAX), 50)
                .await
                .expect("list")
                .is_empty(),
        "cluster log: nothing is newer than the newest row"
    );
    assert_eq!(
        ids_of(&all(LogCursor::After(0), 50).await.expect("list")),
        vec![r8, r6, r5, r3, r2, r1],
        "cluster log: after zero is every row, newest first"
    );
    assert_eq!(
        ids_of(
            &log.list_cluster(c, Some(a), LogCursor::After(r1), 50)
                .await
                .expect("list")
        ),
        vec![r6, r3],
        "cluster log: one channel, newer"
    );

    // walking the pages in either direction visits every row once
    let mut seen = Vec::new();
    let mut cursor = LogCursor::Newest;
    loop {
        let rows = all(cursor, 2).await.expect("list");
        let Some(last) = rows.last() else { break };
        cursor = LogCursor::Before(last.id);
        seen.extend(ids_of(&rows));
    }
    assert_eq!(
        seen,
        vec![r8, r6, r5, r3, r2, r1],
        "cluster log: older pages of two cover the history once"
    );
    let mut seen = Vec::new();
    let mut cursor = LogCursor::After(0);
    loop {
        let rows = all(cursor, 2).await.expect("list");
        let Some(first) = rows.first() else { break };
        cursor = LogCursor::After(first.id);
        let mut page = ids_of(&rows);
        page.reverse();
        seen.extend(page);
    }
    assert_eq!(
        seen,
        vec![r1, r2, r3, r5, r6, r8],
        "cluster log: newer pages of two cover the history once, oldest first"
    );

    // keyset: a row appended while a user pages shifts nothing
    let before_page = all(LogCursor::Before(r6), 2).await.expect("list");
    let r11 = append(Some(c), b, 11, DeliveryOrigin::Test).await;
    assert_eq!(
        all(LogCursor::Before(r6), 2).await.expect("list"),
        before_page,
        "cluster log: a new row does not move the page below a cursor"
    );
    assert_eq!(
        ids_of(&all(LogCursor::After(r8), 5).await.expect("list")),
        vec![r11],
        "cluster log: a new row is the page after the cursor"
    );

    // the limit: clamped to 1..=MAX_LIST_LIMIT
    assert_eq!(
        all(LogCursor::Newest, 0).await.expect("list").len(),
        1,
        "cluster log: a limit of 0 answers one row"
    );
    let busy = Uuid::from_u128(0xc3_03);
    for n in 0..(MAX_LIST_LIMIT as u128 + 5) {
        log.append(row_for(Some(busy), a, 1000 + n, 100, DeliveryOrigin::Alert))
            .await
            .expect("append");
    }
    assert_eq!(
        log.list_cluster(busy, None, LogCursor::Newest, 100_000)
            .await
            .expect("list")
            .len(),
        MAX_LIST_LIMIT as usize,
        "cluster log: a page holds at most {MAX_LIST_LIMIT} rows however many are asked for"
    );
    assert_eq!(
        log.list_cluster(busy, None, LogCursor::After(0), 100_000)
            .await
            .expect("list")
            .len(),
        MAX_LIST_LIMIT as usize,
        "cluster log: and a page after a cursor too"
    );
}

/// The last delivery of each channel of a cluster (S7d-1): `last_per_channel` over a repository and the log it shares tables with.
pub async fn port_contract_last_delivery(
    repo: &dyn ChannelRepo,
    log: &dyn DeliveryLog,
    fx: &dyn ChannelFixture,
) {
    let owner = fx.user().await;
    let c1 = fx.cluster(owner).await;
    let c2 = fx.cluster(owner).await;
    let (ch1, ch2, ch3, quiet) = (fx.id().await, fx.id().await, fx.id().await, fx.id().await);
    assert!(
        log.last_per_channel(c1).await.expect("last").is_empty(),
        "last delivery: a cluster with no channel has none"
    );
    for (id, cluster) in [(ch1, c1), (ch2, c1), (quiet, c1), (ch3, c2)] {
        created(repo, new_open(id, cluster, owner), None).await;
    }
    assert!(
        log.last_per_channel(c1).await.expect("last").is_empty(),
        "last delivery: channels with no row have no last delivery (they are absent)"
    );

    let mut older = row_for(Some(c1), ch1, 1, 10, DeliveryOrigin::Alert);
    older.outcome = "unavailable".to_string();
    older.retryable = true;
    older.http_status_class = Some(5);
    older.error_text = Some("http 503".to_string());
    let mut newer = row_for(Some(c1), ch1, 2, 20, DeliveryOrigin::Test);
    newer.latency_ms = 777;
    newer.severity = Severity::Warning;
    let i_older = log.append(older).await.expect("append");
    let i_newer = log.append(newer.clone()).await.expect("append");
    let other = row_for(Some(c1), ch2, 3, 5, DeliveryOrigin::Alert);
    let i_other = log.append(other.clone()).await.expect("append");
    log.append(row_for(Some(c2), ch3, 4, 1, DeliveryOrigin::Alert))
        .await
        .expect("append");

    let last = log.last_per_channel(c1).await.expect("last");
    let mut by_channel: Vec<(Uuid, i64)> =
        last.iter().map(|r| (r.entry.channel_id, r.id)).collect();
    by_channel.sort();
    let mut expected = vec![(ch1, i_newer), (ch2, i_other)];
    expected.sort();
    assert_eq!(
        by_channel, expected,
        "last delivery: the newest row of each channel that has one, one row per channel, none for a channel with no row ({i_older} is older)"
    );
    let row = last.iter().find(|r| r.id == i_newer).expect("a row");
    assert_eq!(
        row.entry, newer,
        "last delivery: the row is exactly what was appended"
    );

    // the newest is the highest id, whatever the instants say (an attempt of an old notification can be written late)
    let late = log
        .append(row_for(Some(c1), ch2, 5, -500, DeliveryOrigin::Alert))
        .await
        .expect("append");
    let last = log.last_per_channel(c1).await.expect("last");
    assert_eq!(
        last.iter()
            .find(|r| r.entry.channel_id == ch2)
            .map(|r| r.id),
        Some(late),
        "last delivery: the newest row is the one with the highest id"
    );

    // tenancy: a row that names this cluster's channel but was written for another cluster is never its last delivery, and the other
    // cluster does not see this one's channels
    let foreign = log
        .append(row_for(Some(c2), ch1, 6, 99, DeliveryOrigin::Alert))
        .await
        .expect("append");
    let last = log.last_per_channel(c1).await.expect("last");
    assert!(
        !last.iter().any(|r| r.id == foreign),
        "last delivery: another cluster's row is not this cluster's last delivery"
    );
    assert_eq!(
        last.iter()
            .find(|r| r.entry.channel_id == ch1)
            .map(|r| r.id),
        Some(i_newer)
    );
    let of_c2 = log.last_per_channel(c2).await.expect("last");
    assert_eq!(
        of_c2.iter().map(|r| r.entry.channel_id).collect::<Vec<_>>(),
        vec![ch3],
        "last delivery: another cluster has its own channels only (a row naming ch1 does not make ch1 its channel)"
    );
    assert!(
        log.last_per_channel(fx.cluster(owner).await)
            .await
            .expect("last")
            .is_empty(),
        "last delivery: a cluster with no channel has none"
    );

    // a legacy personal channel is never one of the cluster's, whatever rows name it
    let legacy = fx
        .add_legacy(owner, "Email", "{}", ChannelConfig::new(), true)
        .await;
    let legacy_row = log
        .append(row_for(Some(c1), legacy, 7, 50, DeliveryOrigin::Alert))
        .await
        .expect("append");
    assert!(
        !log.last_per_channel(c1)
            .await
            .expect("last")
            .iter()
            .any(|r| r.id == legacy_row),
        "last delivery: a legacy channel is not a channel of the cluster"
    );

    // a channel that is deleted has no last delivery (its rows stay in the log)
    assert_eq!(repo.delete(c1, ch2, owner, None).await, Ok(true));
    let last = log.last_per_channel(c1).await.expect("last");
    assert!(
        !last.iter().any(|r| r.entry.channel_id == ch2),
        "last delivery: a deleted channel has no last delivery"
    );
    assert_eq!(
        log.list(c1, ch2, None, 50).await.expect("list").len(),
        2,
        "the rows of a deleted channel stay in the log"
    );

    // a cluster at the limit: one row per channel, at most the number of channels a cluster may have
    let full = fx.cluster(owner).await;
    let mut want = Vec::new();
    for n in 0..MAX_CHANNELS_PER_CLUSTER {
        let id = fx.id().await;
        created(repo, new_open(id, full, owner), None).await;
        log.append(row_for(
            Some(full),
            id,
            100 + n as u128,
            n as i64,
            DeliveryOrigin::Alert,
        ))
        .await
        .expect("append");
        let second = log
            .append(row_for(
                Some(full),
                id,
                300 + n as u128,
                500 + n as i64,
                DeliveryOrigin::Test,
            ))
            .await
            .expect("append");
        want.push((id, second));
    }
    want.sort();
    let mut got: Vec<(Uuid, i64)> = log
        .last_per_channel(full)
        .await
        .expect("last")
        .iter()
        .map(|r| (r.entry.channel_id, r.id))
        .collect();
    got.sort();
    assert_eq!(
        got, want,
        "last delivery: a cluster with {MAX_CHANNELS_PER_CLUSTER} channels gets {MAX_CHANNELS_PER_CLUSTER} rows, the newest of each"
    );
}
