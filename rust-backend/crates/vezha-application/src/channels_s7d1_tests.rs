//! Tests of the use cases VEZHA-208 S7d-1 added to the channels, over the in-memory double: the channel list with the LAST DELIVERY of each
//! channel (`list_with_last_delivery`: one read of the log, whatever the number of channels), the cluster-wide delivery history
//! (`deliveries_of_cluster`) and the catalog of the kinds (`catalog`). The contract suites of the two log reads are in
//! `channel_repo_tests` (`port_contract_delivery_log_cluster`, `port_contract_last_delivery`); the routes are in the backend.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::ChannelStoreError;
use crate::channel_catalog::{
    CHANNEL_CATALOG_VERSION, CatalogLimits, FieldInput, FieldSpec, KindSpec,
};
use crate::channel_repo::{MinSeverity, RetryPolicy};
use crate::channels::{ChannelService, ChannelServiceError, CreateChannel, SendThrough, TestSend};
use crate::clock::Clock;
use crate::delivery_log::{DeliveryLog, DeliveryOrigin, DeliveryRecord, LogCursor, NewDelivery};
use crate::notification::{
    ChannelConfig, ChannelError, ChannelRegistry, NotificationChannel, NotificationMessage,
    Severity,
};
use crate::repo::RepoError;
use crate::secret_cipher::{DisabledSecretCipher, SecretCipher};
use crate::testing::{
    CONTRACT_LIMITS, ChannelFixture, InMemoryChannels, ManualClock, RecordingChannel, TestCipher,
    block_on, unavailable_error,
};

const KIND: &str = "hook";
const CANARY: &str = "s7d1-canary-url-5b2e8f";

struct Rig {
    clock: Arc<ManualClock>,
    store: Arc<InMemoryChannels>,
    hook: Arc<RecordingChannel>,
    svc: ChannelService,
    cluster: Uuid,
    other: Uuid,
    owner: Uuid,
}

fn rig_with(cipher: Arc<dyn SecretCipher>) -> Rig {
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let hook = Arc::new(RecordingChannel::with_fields(KIND, &["url"], &["room"]));
    let registry = Arc::new(ChannelRegistry::new(vec![hook.clone()]).expect("one kind"));
    let store = Arc::new(InMemoryChannels::new(
        clock.clone(),
        registry.clone(),
        cipher,
    ));
    let svc = ChannelService::new(
        store.clone(),
        store.clone(),
        registry,
        clock.clone(),
        CONTRACT_LIMITS,
    );
    let owner = block_on(store.user());
    let cluster = block_on(store.cluster(owner));
    let other = block_on(store.cluster(owner));
    Rig {
        clock,
        store,
        hook,
        svc,
        cluster,
        other,
        owner,
    }
}

fn rig() -> Rig {
    rig_with(Arc::new(TestCipher::new(7)))
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x7d1_0000 + n)
}

fn create_in(rig: &Rig, cluster: Uuid, n: u128) -> Uuid {
    block_on(rig.svc.create(CreateChannel {
        id: id(n),
        cluster_id: cluster,
        actor: rig.owner,
        client_ip: None,
        kind: KIND.to_string(),
        display_name: Some(format!("c{n}")),
        config: ChannelConfig::new().with("url", CANARY).with("room", "ops"),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    }))
    .expect("create");
    id(n)
}

fn message(seed: u128, severity: Severity) -> NotificationMessage {
    NotificationMessage {
        id: Uuid::from_u128(0x5000 + seed),
        severity,
        title: "disk full".to_string(),
        body: "the disk is full".to_string(),
        labels: Default::default(),
        dedupe_key: format!("incident-{seed}"),
        links: Vec::new(),
    }
}

fn alert(rig: &Rig, cluster: Uuid, channel: Uuid, seed: u128, severity: Severity) {
    block_on(rig.svc.send(SendThrough {
        cluster_id: cluster,
        channel_id: channel,
        message: message(seed, severity),
        attempt: 1,
    }))
    .expect("send");
}

fn test_send(rig: &Rig, cluster: Uuid, channel: Uuid, seed: u128) {
    block_on(rig.svc.test_send(TestSend {
        cluster_id: cluster,
        id: channel,
        actor: rig.owner,
        message_id: Uuid::from_u128(0x6000 + seed),
    }))
    .expect("test send");
}

// ---------------------------------------------------------------------------------------------------------------------
// the list with the last delivery
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_cluster_without_channel_lists_nothing_and_a_channel_without_row_has_no_last_delivery() {
    let rig = rig();
    assert_eq!(
        block_on(rig.svc.list_with_last_delivery(rig.cluster)),
        Ok(Vec::new())
    );
    let a = create_in(&rig, rig.cluster, 1);
    let listed = block_on(rig.svc.list_with_last_delivery(rig.cluster)).expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].channel.id, a);
    assert_eq!(listed[0].last_delivery, None);
}

#[test]
fn the_channel_views_of_the_new_list_are_exactly_the_views_of_the_old_one() {
    let rig = rig();
    for n in 1..=3 {
        create_in(&rig, rig.cluster, n);
    }
    alert(&rig, rig.cluster, id(2), 1, Severity::Critical);
    let old = block_on(rig.svc.list(rig.cluster)).expect("list");
    let new: Vec<_> = block_on(rig.svc.list_with_last_delivery(rig.cluster))
        .expect("list")
        .into_iter()
        .map(|item| item.channel)
        .collect();
    assert_eq!(new, old, "the new list is the old one with one field more");
}

#[test]
fn the_last_delivery_is_the_newest_attempt_of_each_channel() {
    let rig = rig();
    let (a, b, c) = (
        create_in(&rig, rig.cluster, 1),
        create_in(&rig, rig.cluster, 2),
        create_in(&rig, rig.cluster, 3),
    );
    // a: a test send, then an alert that the destination refuses; b: one alert; c: nothing
    test_send(&rig, rig.cluster, a, 1);
    rig.clock.advance_seconds(5);
    rig.hook.fail_next(unavailable_error());
    alert(&rig, rig.cluster, a, 2, Severity::Critical);
    rig.clock.advance_seconds(5);
    alert(&rig, rig.cluster, b, 3, Severity::Warning);

    let listed = block_on(rig.svc.list_with_last_delivery(rig.cluster)).expect("list");
    let last = |channel: Uuid| {
        listed
            .iter()
            .find(|item| item.channel.id == channel)
            .expect("a channel")
            .last_delivery
            .clone()
    };
    let of_a = last(a).expect("a has one");
    assert_eq!(
        of_a.outcome, "unavailable",
        "the alert, not the older test send"
    );
    assert_eq!(of_a.origin, DeliveryOrigin::Alert);
    assert_eq!(of_a.severity, Severity::Critical);
    assert_eq!(of_a.http_status_class, Some(5));
    let of_b = last(b).expect("b has one");
    assert_eq!(of_b.outcome, "delivered");
    assert_eq!(of_b.severity, Severity::Warning);
    assert_eq!(of_b.http_status_class, None);
    assert_eq!(last(c), None, "a channel nothing was sent through has none");
    assert!(of_b.at > of_a.at, "the instant of the attempt is the row's");
}

#[test]
fn a_test_send_is_a_last_delivery_with_its_origin() {
    let rig = rig();
    let a = create_in(&rig, rig.cluster, 1);
    test_send(&rig, rig.cluster, a, 1);
    let listed = block_on(rig.svc.list_with_last_delivery(rig.cluster)).expect("list");
    let last = listed[0].last_delivery.clone().expect("a last delivery");
    assert_eq!(last.origin, DeliveryOrigin::Test);
    assert_eq!(last.outcome, "delivered");
}

#[test]
fn the_summary_holds_no_text_of_the_row_and_nothing_of_a_secret() {
    let rig = rig();
    let a = create_in(&rig, rig.cluster, 1);
    rig.hook.fail_next(ChannelError::new(
        crate::ChannelErrorKind::Unavailable,
        "http 503: the destination said something",
    ));
    alert(&rig, rig.cluster, a, 1, Severity::Critical);
    let rows = block_on(rig.svc.deliveries(rig.cluster, a, None, 10)).expect("rows");
    assert!(
        rows[0].entry.error_text.is_some(),
        "the row itself has an error text (the control: what must stay out of the summary exists)"
    );
    let listed = block_on(rig.svc.list_with_last_delivery(rig.cluster)).expect("list");
    let shown = format!("{listed:?}");
    let notification = rows[0].entry.message_id.to_string();
    for forbidden in [
        CANARY,
        "the destination said something",
        "incident-1",
        notification.as_str(),
    ] {
        assert!(
            !shown.contains(forbidden),
            "the list shows `{forbidden}`: {shown}"
        );
    }
}

#[test]
fn another_clusters_channels_and_rows_are_never_mixed_in() {
    let rig = rig();
    let a = create_in(&rig, rig.cluster, 1);
    let x = create_in(&rig, rig.other, 2);
    alert(&rig, rig.cluster, a, 1, Severity::Critical);
    alert(&rig, rig.other, x, 2, Severity::Critical);
    // a row written for the OTHER cluster that names this cluster's channel (what a notification of the other cluster that points at this
    // channel id leaves behind) is not this channel's last delivery, and it is the newest row of the id
    block_on(DeliveryLog::append(
        rig.store.as_ref(),
        NewDelivery {
            channel_id: a,
            cluster_id: Some(rig.other),
            message_id: Uuid::from_u128(9),
            dedupe_key: "foreign".to_string(),
            severity: Severity::Critical,
            origin: DeliveryOrigin::Alert,
            actor_id: None,
            attempt: 1,
            outcome: "skipped_missing".to_string(),
            retryable: false,
            retry_after: None,
            http_status_class: None,
            latency_ms: 0,
            error_text: None,
            at: rig.clock.now(),
        },
    ))
    .expect("append");
    let mine = block_on(rig.svc.list_with_last_delivery(rig.cluster)).expect("list");
    assert_eq!(mine.len(), 1);
    assert_eq!(
        mine[0].last_delivery.as_ref().map(|l| l.outcome.as_str()),
        Some("delivered"),
        "the foreign row is not this channel's last delivery"
    );
    let theirs = block_on(rig.svc.list_with_last_delivery(rig.other)).expect("list");
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].channel.id, x);
}

#[test]
fn a_deleted_channel_is_not_listed_and_its_row_is_not_shown() {
    let rig = rig();
    let a = create_in(&rig, rig.cluster, 1);
    let b = create_in(&rig, rig.cluster, 2);
    alert(&rig, rig.cluster, a, 1, Severity::Critical);
    alert(&rig, rig.cluster, b, 2, Severity::Critical);
    block_on(rig.svc.delete(rig.cluster, a, rig.owner, None)).expect("delete");
    let listed = block_on(rig.svc.list_with_last_delivery(rig.cluster)).expect("list");
    assert_eq!(
        listed.iter().map(|i| i.channel.id).collect::<Vec<_>>(),
        vec![b]
    );
}

/// A log that counts the calls of the two reads a list could make.
struct CountingLog {
    inner: Arc<InMemoryChannels>,
    last_per_channel: AtomicUsize,
    list: AtomicUsize,
    list_cluster: AtomicUsize,
}

#[async_trait]
impl DeliveryLog for CountingLog {
    async fn append(&self, entry: NewDelivery) -> Result<i64, RepoError> {
        self.inner.append(entry).await
    }
    async fn list(
        &self,
        cluster: Uuid,
        channel: Uuid,
        before_id: Option<i64>,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        self.list.fetch_add(1, Ordering::SeqCst);
        self.inner.list(cluster, channel, before_id, limit).await
    }
    async fn count_since(
        &self,
        cluster: Uuid,
        channel: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError> {
        self.inner
            .count_since(cluster, channel, origin, since)
            .await
    }
    async fn count_cluster_since(
        &self,
        cluster: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError> {
        self.inner.count_cluster_since(cluster, origin, since).await
    }
    async fn prune(&self, before: Timestamp, limit: u32) -> Result<u64, RepoError> {
        self.inner.prune(before, limit).await
    }
    async fn last_per_channel(&self, cluster: Uuid) -> Result<Vec<DeliveryRecord>, RepoError> {
        self.last_per_channel.fetch_add(1, Ordering::SeqCst);
        self.inner.last_per_channel(cluster).await
    }
    async fn list_cluster(
        &self,
        cluster: Uuid,
        channel: Option<Uuid>,
        cursor: LogCursor,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        self.list_cluster.fetch_add(1, Ordering::SeqCst);
        self.inner
            .list_cluster(cluster, channel, cursor, limit)
            .await
    }
}

fn counted(rig: &Rig) -> (ChannelService, Arc<CountingLog>) {
    let log = Arc::new(CountingLog {
        inner: rig.store.clone(),
        last_per_channel: AtomicUsize::new(0),
        list: AtomicUsize::new(0),
        list_cluster: AtomicUsize::new(0),
    });
    let registry = Arc::new(ChannelRegistry::new(vec![rig.hook.clone()]).expect("one kind"));
    let svc = ChannelService::new(
        rig.store.clone(),
        log.clone(),
        registry,
        rig.clock.clone(),
        CONTRACT_LIMITS,
    );
    (svc, log)
}

/// A log that answers `last_per_channel` WRONGLY: a row of another cluster that names the cluster's channel comes first, then the real rows.
struct LeakyLog {
    inner: Arc<InMemoryChannels>,
    foreign: DeliveryRecord,
}

#[async_trait]
impl DeliveryLog for LeakyLog {
    async fn append(&self, entry: NewDelivery) -> Result<i64, RepoError> {
        self.inner.append(entry).await
    }
    async fn list(
        &self,
        cluster: Uuid,
        channel: Uuid,
        before_id: Option<i64>,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        self.inner.list(cluster, channel, before_id, limit).await
    }
    async fn count_since(
        &self,
        cluster: Uuid,
        channel: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError> {
        self.inner
            .count_since(cluster, channel, origin, since)
            .await
    }
    async fn count_cluster_since(
        &self,
        cluster: Uuid,
        origin: DeliveryOrigin,
        since: Timestamp,
    ) -> Result<u32, RepoError> {
        self.inner.count_cluster_since(cluster, origin, since).await
    }
    async fn prune(&self, before: Timestamp, limit: u32) -> Result<u64, RepoError> {
        self.inner.prune(before, limit).await
    }
    async fn last_per_channel(&self, cluster: Uuid) -> Result<Vec<DeliveryRecord>, RepoError> {
        let mut rows = vec![self.foreign.clone()];
        rows.extend(self.inner.last_per_channel(cluster).await?);
        Ok(rows)
    }
    async fn list_cluster(
        &self,
        cluster: Uuid,
        channel: Option<Uuid>,
        cursor: LogCursor,
        limit: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        self.inner
            .list_cluster(cluster, channel, cursor, limit)
            .await
    }
}

#[test]
fn the_service_does_not_trust_a_log_that_answers_another_clusters_row() {
    let rig = rig();
    let a = create_in(&rig, rig.cluster, 1);
    alert(&rig, rig.cluster, a, 1, Severity::Warning);
    let mut foreign = block_on(DeliveryLog::list(
        rig.store.as_ref(),
        rig.cluster,
        a,
        None,
        1,
    ))
    .expect("rows")
    .remove(0);
    foreign.id = 9_999;
    foreign.entry.cluster_id = Some(rig.other);
    foreign.entry.outcome = "blocked".to_string();
    let registry = Arc::new(ChannelRegistry::new(vec![rig.hook.clone()]).expect("one kind"));
    let svc = ChannelService::new(
        rig.store.clone(),
        Arc::new(LeakyLog {
            inner: rig.store.clone(),
            foreign,
        }),
        registry,
        rig.clock.clone(),
        CONTRACT_LIMITS,
    );
    let listed = block_on(svc.list_with_last_delivery(rig.cluster)).expect("list");
    assert_eq!(
        listed[0].last_delivery.as_ref().map(|l| l.outcome.as_str()),
        Some("delivered"),
        "the row of another cluster is ignored, whatever the log says"
    );
}

#[test]
fn a_list_of_fifty_channels_reads_the_log_once() {
    let rig = rig();
    for n in 1..=50 {
        let channel = create_in(&rig, rig.cluster, n);
        alert(&rig, rig.cluster, channel, n, Severity::Warning);
    }
    let (svc, log) = counted(&rig);
    let listed = block_on(svc.list_with_last_delivery(rig.cluster)).expect("list");
    assert_eq!(listed.len(), 50);
    assert!(listed.iter().all(|i| i.last_delivery.is_some()));
    assert_eq!(
        (
            log.last_per_channel.load(Ordering::SeqCst),
            log.list.load(Ordering::SeqCst),
            log.list_cluster.load(Ordering::SeqCst)
        ),
        (1, 0, 0),
        "ONE `last_per_channel`, no read of a channel's history (the N+1 of the first page)"
    );
}

#[test]
fn a_failing_store_or_log_is_an_error_not_a_list_without_last_deliveries() {
    let rig = rig();
    create_in(&rig, rig.cluster, 1);
    rig.store.fail_with(Some(RepoError::ConnectionLost));
    assert_eq!(
        block_on(rig.svc.list_with_last_delivery(rig.cluster)),
        Err(ChannelServiceError::Store(ChannelStoreError::Repo(
            RepoError::ConnectionLost
        )))
    );
    assert_eq!(
        block_on(
            rig.svc
                .deliveries_of_cluster(rig.cluster, None, LogCursor::Newest, 10)
        ),
        Err(ChannelServiceError::Store(ChannelStoreError::Repo(
            RepoError::ConnectionLost
        )))
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the cluster-wide history
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_history_of_the_cluster_has_every_channels_rows_newest_first() {
    let rig = rig();
    let (a, b) = (
        create_in(&rig, rig.cluster, 1),
        create_in(&rig, rig.cluster, 2),
    );
    alert(&rig, rig.cluster, a, 1, Severity::Critical);
    alert(&rig, rig.cluster, b, 2, Severity::Critical);
    test_send(&rig, rig.cluster, a, 3);
    let rows = block_on(
        rig.svc
            .deliveries_of_cluster(rig.cluster, None, LogCursor::Newest, 50),
    )
    .expect("rows");
    assert_eq!(
        rows.iter().map(|r| r.entry.channel_id).collect::<Vec<_>>(),
        vec![a, b, a]
    );
    assert!(rows.windows(2).all(|w| w[0].id > w[1].id), "newest first");
    let only_a =
        block_on(
            rig.svc
                .deliveries_of_cluster(rig.cluster, Some(a), LogCursor::Newest, 50),
        )
        .expect("rows");
    assert_eq!(only_a.len(), 2);
    assert!(only_a.iter().all(|r| r.entry.channel_id == a));
}

#[test]
fn a_channel_that_is_not_this_clusters_is_not_found_and_says_nothing_else() {
    let rig = rig();
    let a = create_in(&rig, rig.cluster, 1);
    let x = create_in(&rig, rig.other, 2);
    alert(&rig, rig.cluster, a, 1, Severity::Critical);
    alert(&rig, rig.other, x, 2, Severity::Critical);
    for channel in [x, id(99)] {
        assert_eq!(
            block_on(rig.svc.deliveries_of_cluster(
                rig.cluster,
                Some(channel),
                LogCursor::Newest,
                50
            )),
            Err(ChannelServiceError::NotFound),
            "another cluster's channel and an unknown id answer alike"
        );
    }
    // a legacy personal channel is not a cluster channel either
    let legacy =
        block_on(
            rig.store
                .add_legacy(rig.owner, "Email", "{}", ChannelConfig::new(), true),
        );
    assert_eq!(
        block_on(
            rig.svc
                .deliveries_of_cluster(rig.cluster, Some(legacy), LogCursor::Newest, 50)
        ),
        Err(ChannelServiceError::NotFound)
    );
}

#[test]
fn the_history_of_a_cluster_never_holds_another_clusters_rows() {
    let rig = rig();
    let a = create_in(&rig, rig.cluster, 1);
    let x = create_in(&rig, rig.other, 2);
    for n in 0..5 {
        alert(&rig, rig.cluster, a, n, Severity::Warning);
        alert(&rig, rig.other, x, 10 + n, Severity::Warning);
    }
    let mine = block_on(
        rig.svc
            .deliveries_of_cluster(rig.cluster, None, LogCursor::Newest, 200),
    )
    .expect("rows");
    assert_eq!(mine.len(), 5);
    assert!(mine.iter().all(|r| r.entry.cluster_id == Some(rig.cluster)));
}

#[test]
fn a_page_of_the_history_goes_through_the_log_with_the_cursor_and_the_limit_it_was_given() {
    let rig = rig();
    let a = create_in(&rig, rig.cluster, 1);
    for n in 0..6 {
        alert(&rig, rig.cluster, a, n, Severity::Warning);
    }
    let first = block_on(
        rig.svc
            .deliveries_of_cluster(rig.cluster, None, LogCursor::Newest, 2),
    )
    .expect("rows");
    assert_eq!(first.len(), 2);
    let older = block_on(rig.svc.deliveries_of_cluster(
        rig.cluster,
        None,
        LogCursor::Before(first[1].id),
        2,
    ))
    .expect("rows");
    assert_eq!(older.len(), 2);
    assert!(older[0].id < first[1].id);
    let newer = block_on(rig.svc.deliveries_of_cluster(
        rig.cluster,
        None,
        LogCursor::After(older[0].id),
        2,
    ))
    .expect("rows");
    assert_eq!(
        newer.iter().map(|r| r.id).collect::<Vec<_>>(),
        first.iter().map(|r| r.id).collect::<Vec<_>>(),
        "the page newer than an older page is the page it came from"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the catalog
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_catalog_is_the_registry_the_version_the_limits_and_whether_a_secret_can_be_stored() {
    let rig = rig();
    let catalog = rig.svc.catalog();
    assert_eq!(catalog.version, CHANNEL_CATALOG_VERSION);
    assert_eq!(catalog.limits, CatalogLimits::current());
    assert!(catalog.secret_storage, "a configured cipher can seal");
    assert_eq!(catalog.kinds.len(), 1);
    let kind = &catalog.kinds[0];
    assert_eq!(kind.kind, KIND);
    // a kind that does not describe itself is shown by its field names, secret first, nothing required and no rule
    assert_eq!(kind.secret_names(), ["url"]);
    assert_eq!(kind.plain_names(), ["room"]);
    assert!(kind.fields.iter().all(|f| {
        !f.required
            && f.min_length.is_none()
            && f.max_length.is_none()
            && f.pattern.is_none()
            && f.default_value.is_none()
            && f.placeholder.is_none()
    }));
    assert_eq!(kind.label, KIND);
    assert_eq!(kind.docs_url, None);
    assert_eq!(kind, &rig.hook.spec());
}

#[test]
fn a_process_with_no_key_says_so_before_the_first_save() {
    let rig = rig_with(Arc::new(DisabledSecretCipher));
    assert!(!rig.svc.catalog().secret_storage);
    let rig = rig_with(Arc::new(TestCipher::new(1)));
    assert!(rig.svc.catalog().secret_storage);
}

#[test]
fn the_catalog_limits_are_the_constants_the_use_cases_enforce() {
    let limits = CatalogLimits::current();
    assert_eq!(
        limits.max_channels_per_cluster as usize,
        crate::channel_repo::MAX_CHANNELS_PER_CLUSTER
    );
    assert_eq!(
        limits.display_name_max_length as usize,
        crate::channel_repo::MAX_DISPLAY_NAME_CHARACTERS
    );
    assert_eq!(
        (
            limits.retry_attempts.min,
            limits.retry_attempts.max,
            limits.retry_attempts.default
        ),
        (1, 10, 5)
    );
    assert_eq!(
        (
            limits.retry_backoff_seconds.min,
            limits.retry_backoff_seconds.max,
            limits.retry_backoff_seconds.default
        ),
        (1, 3600, 30)
    );
    // the bounds are the ones `is_valid` enforces: the edges pass, one past them fails
    let valid = |attempts, backoff| {
        RetryPolicy {
            max_attempts: attempts,
            backoff_seconds: backoff,
        }
        .is_valid()
    };
    assert!(valid(1, 1) && valid(10, 3600));
    assert!(!valid(0, 30) && !valid(11, 30) && !valid(5, 0) && !valid(5, 3601));
    assert_eq!(
        limits.retry_attempts.default,
        RetryPolicy::DEFAULT.max_attempts
    );
    assert_eq!(
        limits.retry_backoff_seconds.default,
        RetryPolicy::DEFAULT.backoff_seconds
    );
    assert_eq!(
        limits.test_send_per_channel,
        crate::channels::TEST_SEND_MAX_PER_WINDOW
    );
    assert_eq!(
        limits.test_send_per_cluster,
        crate::channels::TEST_SEND_MAX_PER_CLUSTER_PER_WINDOW
    );
    assert_eq!(limits.test_send_window_seconds, 60);
}

#[test]
fn the_builders_of_a_field_set_what_they_say_and_nothing_else() {
    let secret = FieldSpec::secret("token");
    assert!(secret.secret && !secret.required && secret.input == FieldInput::Password);
    let plain = FieldSpec::plain("room");
    assert!(!plain.secret && plain.input == FieldInput::Text);
    let rich = FieldSpec::plain("server")
        .required()
        .input(FieldInput::Url)
        .https_address(2048)
        .no_query_fragment()
        .on_hosts(&["a.example"], "/p/")
        .default_value("https://x.example")
        .placeholder("https://");
    assert!(rich.required && rich.address && rich.https && rich.no_query_fragment);
    assert_eq!(rich.max_length, Some(2048));
    assert_eq!(rich.min_length, None);
    assert_eq!(rich.hosts, ["a.example"]);
    assert_eq!(rich.path_prefix, Some("/p/"));
    assert_eq!(rich.default_value, Some("https://x.example"));
    assert_eq!(rich.input, FieldInput::Url);
    let choice = FieldSpec::plain("region").options(&["us", "eu"]);
    assert_eq!(choice.input, FieldInput::Select, "options make a select");
    assert_eq!(choice.options, ["us", "eu"]);
    let ranged = FieldSpec::secret("k")
        .length(8, 128)
        .visible_ascii()
        .pattern("^a$");
    assert_eq!(
        (
            ranged.min_length,
            ranged.max_length,
            ranged.visible_ascii,
            ranged.pattern
        ),
        (Some(8), Some(128), true, Some("^a$"))
    );
    assert_eq!(FieldInput::Password.as_str(), "password");
    assert_eq!(
        [
            FieldInput::Text,
            FieldInput::Url,
            FieldInput::Password,
            FieldInput::Textarea,
            FieldInput::Select
        ]
        .map(FieldInput::as_str),
        ["text", "url", "password", "textarea", "select"]
    );
}

#[test]
fn a_derived_spec_names_the_fields_of_a_channel_and_nothing_else() {
    let spec = KindSpec::derived("x", &["a", "b"], &["c"]);
    assert_eq!(spec.kind, "x");
    assert_eq!(spec.secret_names(), ["a", "b"]);
    assert_eq!(spec.plain_names(), ["c"]);
    assert!(!spec.raises_incident && spec.at_most_one_of.is_empty());
}
