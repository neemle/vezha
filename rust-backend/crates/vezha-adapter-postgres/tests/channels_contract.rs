//! VEZHA-208 S7b-1: the contract suites of the channel repository and the delivery log
//! (`vezha_application::testing::port_contract_channel_repo` / `port_contract_delivery_log`), the same text that runs against the
//! in-memory double in the application crate, run against the REAL adapter on a database of its own (the baseline schema, with the
//! S7b-1 migration in it). A double and an adapter that disagree on one line of them are a bug in one of them. Database tier
//! (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts the port does not express: both-or-neither of a write and its audit row, that no secret is in ANY
//! stored text of the row or of the audit trail, the damage a stored secret can suffer and what the repository answers, the wrong key,
//! the cipher that is not configured, the limit under concurrency, the foreign keys and the legacy rows as the old handlers made them.
mod common;

use std::sync::Arc;

use common::NEEDS_DATABASE;
use common::channels_db::{RealChannelFixture, channels, channels_with};
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::Text;
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::testing::{
    CANARY_TOKEN, CANARY_TOKEN_2, CANARY_URL, ChannelFixture, KIND_OPEN, KIND_VAULT, TestCipher,
    contract_registry, port_contract_channel_repo, port_contract_delivery_log,
    port_contract_delivery_log_cluster, port_contract_last_delivery,
};
use vezha_application::{
    ChannelConfig, ChannelCreateOutcome, ChannelRegistry, ChannelRepo, ChannelStoreError,
    ChannelUpdate, ChannelUpdateOutcome, DeliveryLog, DisabledSecretCipher, MinSeverity,
    NewChannel, RepoError, RetryPolicy, SecretError,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_channel_repo_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = RealChannelFixture::new(&db).await;
    // room for the concurrent scenarios (two updates, two creates at once)
    let repo = channels(&db, 8, 11);
    port_contract_channel_repo(repo.as_ref(), &fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_delivery_log_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let log = channels(&db, 4, 11);
    port_contract_delivery_log(log.as_ref()).await;
}

/// VEZHA-208 S7d-1: the cluster-wide history (`list_cluster`) and the last delivery of each channel (`last_per_channel`), the same suites
/// that run against the double, against the real adapter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_cluster_log_and_last_delivery_contracts() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = RealChannelFixture::new(&db).await;
    let store = channels(&db, 4, 11);
    port_contract_delivery_log_cluster(store.as_ref()).await;
    port_contract_last_delivery(store.as_ref(), store.as_ref(), &fixture).await;
}

fn vault(id: Uuid, cluster: Uuid, actor: Uuid) -> NewChannel {
    NewChannel {
        id,
        cluster_id: cluster,
        kind: KIND_VAULT.to_string(),
        display_name: Some("Ops".to_string()),
        config: ChannelConfig::new()
            .with("url", CANARY_URL)
            .with("token", CANARY_TOKEN)
            .with("room", "ops"),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
        created_by: actor,
    }
}

fn open_kind(id: Uuid, cluster: Uuid, actor: Uuid) -> NewChannel {
    NewChannel {
        id,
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

fn same_state(version: i64, actor: Uuid) -> ChannelUpdate {
    ChannelUpdate {
        expected_version: version,
        display_name: Some("Ops".to_string()),
        config: ChannelConfig::new()
            .with("url", CANARY_URL)
            .with("token", CANARY_TOKEN_2)
            .with("room", "ops2"),
        enabled: false,
        min_severity: MinSeverity::Critical,
        retry: RetryPolicy {
            max_attempts: 2,
            backoff_seconds: 9,
        },
        updated_by: actor,
    }
}

/// A fixture with a user, a second user and a cluster.
async fn world(db: &FavoritesDb) -> (RealChannelFixture, Uuid, Uuid) {
    let fixture = RealChannelFixture::new(db).await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    (fixture, user, cluster)
}

#[derive(QueryableByName)]
struct Text1 {
    #[diesel(sql_type = Text)]
    text: String,
}

/// The whole stored text of everything the repository wrote about a channel: its row, the audit rows of its cluster, the log.
async fn everything_stored(db: &FavoritesDb) -> String {
    let mut conn = db.connection().await;
    let mut all = String::new();
    for table in [
        "notification_channels",
        "audit_log",
        "notification_deliveries",
    ] {
        let rows: Vec<Text1> = diesel::sql_query(format!("SELECT t::text AS text FROM {table} t"))
            .load(&mut conn)
            .await
            .expect("read a table as text");
        for row in rows {
            all.push_str(&row.text);
            all.push('\n');
        }
    }
    all
}

/// VEZHA-106: the audit row is part of the write. An audit insert that fails rolls the channel back; a delete whose audit insert fails
/// deletes nothing; an update whose audit insert fails changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_write_and_its_audit_row_are_both_or_neither() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (_fixture, user, cluster) = world(&db).await;
    let repo = channels(&db, 4, 11);
    let mut probe = db.connection().await;
    let id = Uuid::new_v4();

    probe
        .batch_execute(
            "CREATE FUNCTION s7b_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
             CREATE TRIGGER s7b_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION s7b_fail();",
        )
        .await
        .unwrap();
    let refused = repo
        .create(vault(id, cluster, user), Some("198.51.100.1"))
        .await;
    assert!(
        matches!(
            refused,
            Err(ChannelStoreError::Repo(RepoError::Internal(_)))
        ),
        "{refused:?}"
    );
    assert_eq!(
        repo.get(id).await.unwrap(),
        None,
        "the create was rolled back with the audit row that failed"
    );
    probe
        .batch_execute("DROP TRIGGER s7b_fail_audit ON audit_log")
        .await
        .unwrap();

    // the same id is free: nothing of the refused create is left
    let ChannelCreateOutcome::Created(made) =
        repo.create(vault(id, cluster, user), None).await.unwrap()
    else {
        panic!("the refused create left a channel behind")
    };
    assert_eq!(made.version, 1);

    probe
        .batch_execute("CREATE TRIGGER s7b_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION s7b_fail();")
        .await
        .unwrap();
    let refused = repo.update(id, same_state(1, user), None).await;
    assert!(
        matches!(
            refused,
            Err(ChannelStoreError::Repo(RepoError::Internal(_)))
        ),
        "{refused:?}"
    );
    let still = repo.open(id).await.unwrap().unwrap();
    assert_eq!(
        (
            still.channel.version,
            still.channel.enabled,
            still.config.get("token")
        ),
        (1, true, Some(CANARY_TOKEN)),
        "the update was rolled back with its audit row"
    );
    let refused = repo.delete(cluster, id, user, None).await;
    assert!(
        matches!(
            refused,
            Err(ChannelStoreError::Repo(RepoError::Internal(_)))
        ),
        "{refused:?}"
    );
    assert!(
        repo.get(id).await.unwrap().is_some(),
        "the delete was rolled back with its audit row"
    );
    probe
        .batch_execute("DROP TRIGGER s7b_fail_audit ON audit_log")
        .await
        .unwrap();

    // a write that fails writes no audit row: a duplicate id
    let before = everything_stored(&db)
        .await
        .matches("CreateNotificationChannel")
        .count();
    assert!(matches!(
        repo.create(vault(id, cluster, user), None).await,
        Err(ChannelStoreError::Repo(RepoError::Conflict { .. }))
    ));
    assert_eq!(
        everything_stored(&db)
            .await
            .matches("CreateNotificationChannel")
            .count(),
        before
    );
}

/// The central claim, on the real tables: the secret is in no stored text. The whole text of the channel table, of the audit trail and of
/// the delivery log is searched for the canaries after a create, an update (new token), a read of every kind and a delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_secret_is_in_any_stored_text_of_the_row_the_audit_trail_or_the_log() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (_fixture, user, cluster) = world(&db).await;
    let repo = channels(&db, 4, 11);
    let id = Uuid::new_v4();
    repo.create(vault(id, cluster, user), Some("198.51.100.1"))
        .await
        .unwrap();
    let stored = everything_stored(&db).await;
    for canary in [CANARY_URL, CANARY_TOKEN] {
        assert!(
            !stored.contains(canary),
            "a secret is stored in clear after a create"
        );
    }
    assert!(stored.contains("tc1."), "the sealed envelopes are there");
    // a row as text quotes a field that holds quotes by doubling them
    assert!(
        stored.contains("{\"\"room\"\":\"\"ops\"\"}"),
        "the plain field is stored as it is"
    );
    repo.update(id, same_state(1, user), None).await.unwrap();
    let stored = everything_stored(&db).await;
    for canary in [CANARY_URL, CANARY_TOKEN, CANARY_TOKEN_2] {
        assert!(
            !stored.contains(canary),
            "a secret is stored in clear after an update"
        );
    }
    // the log takes the text of an error a channel made: an address and a secret never reach it
    let log: &dyn DeliveryLog = repo.as_ref();
    let mut entry = vezha_application::NewDelivery {
        channel_id: id,
        cluster_id: Some(cluster),
        message_id: Uuid::new_v4(),
        dedupe_key: "k".to_string(),
        severity: vezha_application::Severity::Critical,
        origin: vezha_application::DeliveryOrigin::Alert,
        actor_id: None,
        attempt: 1,
        outcome: "network".to_string(),
        retryable: true,
        retry_after: None,
        http_status_class: None,
        latency_ms: 5,
        error_text: Some("cannot reach https://hooks.example.test/T000/B000".to_string()),
        at: vezha_domain::datetime::from_unix(1_800_000_000, 0).unwrap(),
    };
    log.append(entry.clone()).await.unwrap();
    entry.error_text = Some("x".repeat(500));
    log.append(entry).await.unwrap();
    let stored = everything_stored(&db).await;
    assert!(
        !stored.contains("hooks.example"),
        "an address is in the log"
    );
    assert!(
        !stored.contains(&"x".repeat(201)),
        "a long text is in the log"
    );
    repo.delete(cluster, id, user, None).await.unwrap();
    let stored = everything_stored(&db).await;
    for canary in [CANARY_URL, CANARY_TOKEN, CANARY_TOKEN_2] {
        assert!(
            !stored.contains(canary),
            "a secret is stored in clear after a delete"
        );
    }
}

/// What a stored secret can suffer, and what the repository answers: damage is an unreadable secret (the call fails, nothing partial),
/// an envelope moved to another field or another channel does not open, and a read that opens nothing is not affected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_damaged_or_moved_secret_does_not_open_and_the_wrong_key_opens_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (fixture, user, cluster) = world(&db).await;
    let repo = channels(&db, 4, 11);
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    repo.create(vault(a, cluster, user), None).await.unwrap();
    repo.create(vault(b, cluster, user), None).await.unwrap();
    let raw_a = fixture.raw(a).await.unwrap().sealed;
    let raw_b = fixture.raw(b).await.unwrap().sealed;
    let mut probe = db.connection().await;

    // the envelope of channel B's token written into channel A's token: bound to another channel, refused
    let moved = serde_json::json!({ "token": raw_b["token"], "url": raw_a["url"] }).to_string();
    diesel::sql_query("UPDATE notification_channels SET secrets_sealed = $1 WHERE id = $2")
        .bind::<Text, _>(&moved)
        .bind::<diesel::sql_types::Uuid, _>(a)
        .execute(&mut probe)
        .await
        .unwrap();
    assert_eq!(
        repo.open(a).await,
        Err(ChannelStoreError::Secret(SecretError::Unreadable)),
        "an envelope moved between channels does not open"
    );
    // the other channel, and a read that opens nothing, are not affected
    assert!(repo.open(b).await.unwrap().is_some());
    assert!(repo.get(a).await.unwrap().is_some(), "get opens no secret");

    // the two envelopes of one channel swapped between their fields
    let swapped = serde_json::json!({ "token": raw_b["url"], "url": raw_b["token"] }).to_string();
    diesel::sql_query("UPDATE notification_channels SET secrets_sealed = $1 WHERE id = $2")
        .bind::<Text, _>(&swapped)
        .bind::<diesel::sql_types::Uuid, _>(b)
        .execute(&mut probe)
        .await
        .unwrap();
    assert_eq!(
        repo.open(b).await,
        Err(ChannelStoreError::Secret(SecretError::Unreadable)),
        "an envelope moved between fields does not open"
    );

    // a sealed column that is not an object of strings: loud, not partial
    diesel::sql_query("UPDATE notification_channels SET secrets_sealed = '[1]' WHERE id = $1")
        .bind::<diesel::sql_types::Uuid, _>(b)
        .execute(&mut probe)
        .await
        .unwrap();
    assert_eq!(
        repo.open(b).await,
        Err(ChannelStoreError::Secret(SecretError::Unreadable))
    );
    assert_eq!(
        repo.get(b).await,
        Err(ChannelStoreError::Secret(SecretError::Unreadable)),
        "a damaged row is an error, not a channel with no secret"
    );

    // another key (the old one was removed): nothing opens
    let other = channels(&db, 2, 99);
    let c = Uuid::new_v4();
    repo.create(vault(c, cluster, user), None).await.unwrap();
    assert_eq!(
        other.open(c).await,
        Err(ChannelStoreError::Secret(SecretError::Unreadable))
    );
    assert_eq!(
        other.update(c, same_state(1, user), None).await,
        Err(ChannelStoreError::Secret(SecretError::Unreadable)),
        "an update has to open the old secrets to say what changed: under the wrong key it is refused and changes nothing"
    );
    assert_eq!(repo.get(c).await.unwrap().unwrap().version, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_no_cipher_a_channel_with_a_secret_is_refused_and_one_without_is_stored() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (fixture, user, cluster) = world(&db).await;
    let none = channels_with(&db, 2, contract_registry(), Arc::new(DisabledSecretCipher));
    // S7d-1: the repository says so BEFORE a save, and a repository with a cipher says the opposite
    assert!(
        !none.secrets_storable(),
        "no cipher: a secret cannot be stored"
    );
    assert!(
        channels(&db, 2, 11).secrets_storable(),
        "a configured cipher can seal"
    );
    let id = Uuid::new_v4();
    assert_eq!(
        none.create(vault(id, cluster, user), None).await,
        Err(ChannelStoreError::Secret(SecretError::NotConfigured))
    );
    assert!(
        fixture.raw(id).await.is_none(),
        "nothing was stored, in clear or otherwise"
    );
    let plain = Uuid::new_v4();
    assert!(matches!(
        none.create(open_kind(plain, cluster, user), None).await,
        Ok(ChannelCreateOutcome::Created(_))
    ));
    assert!(
        none.open(plain).await.unwrap().is_some(),
        "a channel with no secret opens with no cipher"
    );
    // a channel that has secrets cannot be opened without the key
    let keyed = channels(&db, 2, 11);
    let sealed = Uuid::new_v4();
    keyed
        .create(vault(sealed, cluster, user), None)
        .await
        .unwrap();
    assert_eq!(
        none.open(sealed).await,
        Err(ChannelStoreError::Secret(SecretError::NotConfigured))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_registry_decides_which_fields_are_secret_and_a_removed_kind_is_refused() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (_fixture, user, cluster) = world(&db).await;
    let repo = channels(&db, 2, 11);
    let id = Uuid::new_v4();
    repo.create(vault(id, cluster, user), None).await.unwrap();
    // the same database read through a registry that no longer has the kind (an adapter removed): the update cannot tell the secrets
    let empty = channels_with(
        &db,
        2,
        Arc::new(ChannelRegistry::new(Vec::new()).unwrap()),
        Arc::new(TestCipher::new(11)),
    );
    assert_eq!(
        empty.update(id, same_state(1, user), None).await,
        Err(ChannelStoreError::UnknownKind)
    );
    assert_eq!(
        empty
            .create(vault(Uuid::new_v4(), cluster, user), None)
            .await,
        Err(ChannelStoreError::UnknownKind)
    );
    // reading needs no registry
    assert!(empty.get(id).await.unwrap().is_some());
    assert_eq!(repo.get(id).await.unwrap().unwrap().version, 1);
}

/// Eight creates into a cluster with three places left, all at once: exactly three are stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limit_holds_under_eight_concurrent_creates() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (_fixture, user, cluster) = world(&db).await;
    let repo = channels(&db, 8, 11);
    for _ in 0..(vezha_application::channel_repo::MAX_CHANNELS_PER_CLUSTER - 3) {
        repo.create(open_kind(Uuid::new_v4(), cluster, user), None)
            .await
            .unwrap();
    }
    // the cluster row is held by a transaction of the test while the eight creates start, so that all eight are in flight at once and
    // wait for it (a plant that removes the cluster lock must not be able to hide in the timing of eight tasks)
    let mut holder = db.connection().await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM clusters WHERE id = '{cluster}' FOR UPDATE"
        ))
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let repo = repo.clone();
        tasks.push(tokio::spawn(async move {
            repo.create(open_kind(Uuid::new_v4(), cluster, user), None)
                .await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    holder.batch_execute("COMMIT").await.unwrap();
    let mut made = 0;
    let mut full = 0;
    for task in tasks {
        match task.await.unwrap().unwrap() {
            ChannelCreateOutcome::Created(_) => made += 1,
            ChannelCreateOutcome::LimitReached => full += 1,
        }
    }
    assert_eq!((made, full), (3, 5));
    assert_eq!(
        repo.list_for_cluster(cluster).await.unwrap().len(),
        vezha_application::channel_repo::MAX_CHANNELS_PER_CLUSTER
    );
}

/// Eight updates of one version at once: exactly one wins, the others see the new version.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn of_eight_concurrent_updates_of_one_version_exactly_one_wins() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (fixture, user, cluster) = world(&db).await;
    let repo = channels(&db, 8, 11);
    let id = Uuid::new_v4();
    repo.create(vault(id, cluster, user), None).await.unwrap();
    // the row is held by a transaction of the test while the eight updates start, so that all eight are in flight at once and wait
    // for it (a race that depends on the timing of eight tasks may not overlap at all: a plant that removes the row lock survived it)
    let mut holder = db.connection().await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM notification_channels WHERE id = '{id}' FOR UPDATE"
        ))
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for n in 0..8 {
        let repo = repo.clone();
        tasks.push(tokio::spawn(async move {
            let mut update = same_state(1, user);
            update.config = update.config.with("room", &format!("room-{n}"));
            repo.update(id, update, None).await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    holder.batch_execute("COMMIT").await.unwrap();
    let mut won = 0;
    let mut lost = 0;
    for task in tasks {
        match task.await.unwrap().unwrap() {
            ChannelUpdateOutcome::Updated(row) => {
                assert_eq!(row.version, 2);
                won += 1;
            }
            ChannelUpdateOutcome::VersionConflict { current } => {
                assert_eq!(current, 2);
                lost += 1;
            }
            ChannelUpdateOutcome::NotFound => panic!("the channel is there"),
        }
    }
    assert_eq!((won, lost), (1, 7));
    assert_eq!(
        fixture
            .audit(cluster)
            .await
            .iter()
            .filter(|r| r.action == "UpdateNotificationChannel")
            .count(),
        1,
        "one audit row for the one update that was written"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_creator_that_does_not_exist_is_a_reference_and_a_deleted_cluster_takes_its_channels() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (_fixture, user, cluster) = world(&db).await;
    let repo = channels(&db, 2, 11);
    let ghost = Uuid::new_v4();
    assert!(matches!(
        repo.create(open_kind(Uuid::new_v4(), cluster, ghost), None)
            .await,
        Err(ChannelStoreError::Repo(RepoError::Reference { .. }))
    ));
    let id = Uuid::new_v4();
    repo.create(open_kind(id, cluster, user), None)
        .await
        .unwrap();
    let mut probe = db.connection().await;
    diesel::sql_query("DELETE FROM clusters WHERE id = $1")
        .bind::<diesel::sql_types::Uuid, _>(cluster)
        .execute(&mut probe)
        .await
        .unwrap();
    assert!(
        repo.get(id).await.unwrap().is_none(),
        "the channel went with its cluster"
    );
}

/// The legacy rows exactly as the old handlers write them: `INSERT INTO notification_channels (id, user_id, type, config_json,
/// verified, created_at, display_name)` only, with the types in the stored spelling and the configs as submitted. They load, with the
/// kind in lowercase and the defaults of the new columns, and the repository never writes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn legacy_rows_load_with_their_kinds_in_lowercase_and_are_never_written() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (fixture, user, cluster) = world(&db).await;
    let repo = channels(&db, 2, 11);
    let mut probe = db.connection().await;
    let (email, telegram, odd) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    for (id, ty, config, name) in [
        (
            email,
            "Email",
            "{\"email\":\"alice@example.test\"}",
            Some("Alice"),
        ),
        (telegram, "Telegram", "{\"chat_id\":-1001234567890}", None),
        // rows the old handlers accepted before the type was validated, and a config that is not a document
        (odd, "TELEGRAM", "not json at all", None),
    ] {
        diesel::sql_query(
            "INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at, display_name) \
             VALUES ($1, $2, $3, $4, true, NOW(), $5)",
        )
        .bind::<diesel::sql_types::Uuid, _>(id)
        .bind::<diesel::sql_types::Uuid, _>(user)
        .bind::<Text, _>(ty)
        .bind::<Text, _>(config)
        .bind::<diesel::sql_types::Nullable<Text>, _>(name)
        .execute(&mut probe)
        .await
        .unwrap();
        fixture.settle().await;
    }
    let rows = repo.list_for_user(user).await.unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| (r.id, r.kind.as_str()))
            .collect::<Vec<_>>(),
        [(email, "email"), (telegram, "telegram"), (odd, "telegram")]
    );
    assert!(
        rows.iter()
            .all(|r| r.legacy && r.verified && r.enabled && r.version == 1)
    );
    assert_eq!(rows[0].display_name.as_deref(), Some("Alice"));
    assert_eq!(rows[0].config.get("email"), Some("alice@example.test"));
    assert_eq!(rows[1].config.get("chat_id"), Some("-1001234567890"));
    assert!(
        rows[2].config.is_empty(),
        "a config that is not a document loads as an empty one"
    );
    // the whole row of each is as the old handler left it after every call of the repository
    let before: Vec<String> = legacy_text(&mut probe).await;
    repo.update(email, same_state(1, user), None).await.unwrap();
    repo.delete(cluster, telegram, user, None).await.unwrap();
    repo.open(email).await.unwrap();
    assert_eq!(
        legacy_text(&mut probe).await,
        before,
        "no call of the repository changed a legacy row"
    );
}

async fn legacy_text(conn: &mut diesel_async::AsyncPgConnection) -> Vec<String> {
    let rows: Vec<Text1> = diesel::sql_query(
        "SELECT (id, user_id, type, config_json, created_at, display_name, verified, verify_failures, verify_locked_until)::text AS text \
         FROM notification_channels ORDER BY id",
    )
    .load(conn)
    .await
    .unwrap();
    rows.into_iter().map(|r| r.text).collect()
}
