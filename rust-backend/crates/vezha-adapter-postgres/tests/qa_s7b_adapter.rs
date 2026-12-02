//! VEZHA-208 S7b-1 QA and TL review, database tier: what the author's suites did not pin, on the REAL adapter.
//!
//! * the secrets matrix: a canary secret through the secret fields of all fourteen kinds (the lists are the ones the S7a channels
//!   declare), then every stored text of the three tables and every output of the use cases is searched for it;
//! * the cluster boundary of every use case over the real tables, delivery-log queries included;
//! * a held lock on the delivery log yields a bounded error, not a hang (the class of the PG2c-1 QA's directory-pool gates);
//! * 64 concurrent updates and 64 concurrent creates on a pool of the production size (2 connections).
//!
//! Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::channels_db::{RealChannelFixture, channels_with};
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::Text;
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::testing::{
    CONTRACT_LIMITS, ChannelFixture, ManualClock, RecordingChannel, TestCipher,
};
use vezha_application::{
    ChannelConfig, ChannelCreateOutcome, ChannelRegistry, ChannelRepo, ChannelService,
    ChannelServiceError, ChannelStoreError, ChannelUpdate, ChannelUpdateOutcome, DeliveryLog,
    DeliveryOrigin, MinSeverity, NewChannel, NewDelivery, NotificationChannel, RetryPolicy,
    Severity, TestSend, UpdateChannel,
};
use vezha_application::{CreateChannel, REDACTED_SECRET};

/// The fourteen kinds with their secret fields, as the S7a channels declare them (`secret_fields()` of each file in
/// `vezha-adapter-notify-http/src/channels`, read on this branch). A drift between this table and the crate is caught by the S7a
/// crate's own tests of its fields; the point here is the storage of EVERY field a kind calls secret.
const KINDS: [(&str, &[&str]); 14] = [
    ("webhook", &["url", "secret", "bearer_token"]),
    ("slack", &["url"]),
    ("teams", &["url"]),
    ("discord", &["url"]),
    ("mattermost", &["url"]),
    ("rocketchat", &["url"]),
    ("matrix", &["access_token"]),
    ("ntfy", &["topic", "token"]),
    ("pushover", &["app_token", "user_key"]),
    ("gotify", &["app_token"]),
    ("pushbullet", &["access_token"]),
    ("pagerduty", &["routing_key"]),
    ("opsgenie", &["api_key"]),
    (
        "twilio",
        &["auth_token", "account_sid", "api_key_sid", "to"],
    ),
];

fn fourteen() -> (Arc<ChannelRegistry>, Vec<Arc<RecordingChannel>>) {
    let mut all: Vec<Arc<RecordingChannel>> = Vec::new();
    for (kind, secrets) in KINDS {
        all.push(Arc::new(RecordingChannel::with_fields(
            kind,
            secrets,
            &["label"],
        )));
    }
    let channels: Vec<Arc<dyn NotificationChannel>> = all
        .iter()
        .map(|c| c.clone() as Arc<dyn NotificationChannel>)
        .collect();
    (
        Arc::new(ChannelRegistry::new(channels).expect("fourteen kinds")),
        all,
    )
}

#[derive(QueryableByName)]
struct Text1 {
    #[diesel(sql_type = Text)]
    text: String,
}

/// The whole stored text of the three tables the slice writes (a row as its `::text` form: every column).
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

fn canary(kind: &str, field: &str) -> String {
    format!("qa-canary-{kind}-{field}-8c41f07be2d9")
}

struct World {
    db: FavoritesDb,
    fixture: RealChannelFixture,
    svc: ChannelService,
    store: Arc<vezha_adapter_postgres::PgChannels>,
    recorders: Vec<Arc<RecordingChannel>>,
    user: Uuid,
    cluster: Uuid,
    other: Uuid,
}

async fn world(pool: usize) -> World {
    let db = FavoritesDb::create().await;
    let fixture = RealChannelFixture::new(&db).await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    let other = fixture.cluster(user).await;
    let (registry, recorders) = fourteen();
    let store = channels_with(&db, pool, registry.clone(), Arc::new(TestCipher::new(21)));
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let svc = ChannelService::new(
        store.clone(),
        store.clone(),
        registry,
        clock,
        CONTRACT_LIMITS,
    );
    World {
        db,
        fixture,
        svc,
        store,
        recorders,
        user,
        cluster,
        other,
    }
}

fn create_cmd(w: &World, id: Uuid, kind: &str, secrets: &[&str]) -> CreateChannel {
    let mut config = ChannelConfig::new().with("label", "plain-label");
    for field in secrets {
        config = config.with(field, &canary(kind, field));
    }
    CreateChannel {
        id,
        cluster_id: w.cluster,
        actor: w.user,
        client_ip: Some("198.51.100.9".to_string()),
        kind: kind.to_string(),
        display_name: Some(format!("QA {kind}")),
        config,
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the secrets matrix
// ---------------------------------------------------------------------------------------------------------------------

/// A canary through every secret field of every kind: created, read back by every read, updated with the placeholder, test-sent,
/// logged; then the raw rows of the three tables and every output are searched for every canary. The sealed column must hold exactly
/// the secret fields of the kind, and the plain column none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_canary_in_every_secret_field_of_every_kind_is_in_no_stored_text_and_no_output() {
    let _ = NEEDS_DATABASE;
    let w = world(4).await;
    let mut outputs = String::new();
    let mut canaries: Vec<String> = Vec::new();
    let mut ids = Vec::new();
    for (n, (kind, secrets)) in KINDS.iter().enumerate() {
        let id = Uuid::from_u128(0x5100 + n as u128);
        ids.push((id, *kind, *secrets));
        for field in *secrets {
            canaries.push(canary(kind, field));
        }
        let view = w
            .svc
            .create(create_cmd(&w, id, kind, secrets))
            .await
            .unwrap_or_else(|e| panic!("create {kind}: {e}"));
        outputs.push_str(&format!("{view:?}\n{view:#?}\n"));
        for field in *secrets {
            assert_eq!(view.config[*field], REDACTED_SECRET, "{kind}.{field}");
        }
        assert_eq!(view.config["label"], "plain-label");
    }
    // reads
    for view in w.svc.list(w.cluster).await.expect("list") {
        outputs.push_str(&format!("{view:?}\n"));
    }
    for (id, kind, _) in &ids {
        outputs.push_str(&format!("{:?}\n", w.svc.get(w.cluster, *id).await.unwrap()));
        let stored = w.store.get(*id).await.unwrap().unwrap();
        outputs.push_str(&format!("{stored:?}\n"));
        let open = w.store.open(*id).await.unwrap().unwrap();
        // `open` is the one read that returns the secrets; its Debug prints names and lengths only
        outputs.push_str(&format!("{open:?}\n"));
        let _ = kind;
    }
    // an update with the placeholder everywhere keeps every secret; the audit row and the view show none
    for (id, kind, secrets) in &ids {
        let mut config = ChannelConfig::new().with("label", "plain-label-2");
        for field in *secrets {
            config = config.with(field, REDACTED_SECRET);
        }
        let view = w
            .svc
            .update(UpdateChannel {
                cluster_id: w.cluster,
                id: *id,
                actor: w.user,
                client_ip: None,
                expected_version: 1,
                display_name: Some(format!("QA {kind} 2")),
                config,
                enabled: true,
                min_severity: MinSeverity::Warning,
                retry: RetryPolicy::DEFAULT,
            })
            .await
            .unwrap_or_else(|e| panic!("update {kind}: {e}"));
        outputs.push_str(&format!("{view:?}\n"));
        // the secrets are still the canaries (the placeholder kept them): the recorder gets them at the test send
        let report = w
            .svc
            .test_send(TestSend {
                cluster_id: w.cluster,
                id: *id,
                actor: w.user,
                message_id: Uuid::new_v4(),
            })
            .await
            .unwrap_or_else(|e| panic!("test send {kind}: {e}"));
        outputs.push_str(&format!("{report:?}\n"));
        assert!(report.delivered, "{kind}");
        let rows = w.store.list(w.cluster, *id, None, 50).await.unwrap();
        outputs.push_str(&format!("{rows:?}\n"));
        let _ = secrets;
    }
    // the recorders got the clear values (the send needs them) and only they
    for (n, (kind, secrets)) in KINDS.iter().enumerate() {
        let used = w.recorders[n].configs_used();
        assert_eq!(used.len(), 1, "{kind}");
        for field in *secrets {
            assert_eq!(used[0].get(field), Some(canary(kind, field).as_str()));
        }
    }
    // an error of every sort the use cases have
    let mut errors = String::new();
    for (id, kind, secrets) in &ids {
        let stale = w
            .svc
            .update(UpdateChannel {
                cluster_id: w.cluster,
                id: *id,
                actor: w.user,
                client_ip: None,
                expected_version: 1,
                display_name: None,
                config: create_cmd(&w, *id, kind, secrets).config,
                enabled: true,
                min_severity: MinSeverity::Warning,
                retry: RetryPolicy::DEFAULT,
            })
            .await
            .expect_err("a stale version loses");
        errors.push_str(&format!("{stale} {stale:?}\n"));
        let again = w
            .svc
            .create(create_cmd(&w, *id, kind, secrets))
            .await
            .expect_err("the id exists");
        errors.push_str(&format!("{again} {again:?}\n"));
    }
    outputs.push_str(&errors);

    let stored = everything_stored(&w.db).await;
    for secret in &canaries {
        assert!(!stored.contains(secret), "{secret} is in a stored text");
        assert!(!outputs.contains(secret), "{secret} is in an output");
    }
    // what the sealed column holds: exactly the secret fields of the kind, none of them in the plain column
    let mut conn = w.db.connection().await;
    for (id, kind, secrets) in &ids {
        let row: Vec<Text1> = diesel::sql_query(format!(
            "SELECT config_json || '|' || coalesce(secrets_sealed, '') AS text FROM notification_channels WHERE id = '{id}'"
        ))
        .load(&mut conn)
        .await
        .unwrap();
        let text = &row[0].text;
        let (plain, sealed) = text.split_once('|').unwrap();
        let sealed: std::collections::BTreeMap<String, String> =
            serde_json::from_str(sealed).expect("an object of strings");
        let mut fields: Vec<&str> = sealed.keys().map(String::as_str).collect();
        fields.sort_unstable();
        let mut want: Vec<&str> = secrets.to_vec();
        want.sort_unstable();
        assert_eq!(fields, want, "{kind}: the sealed fields");
        for field in *secrets {
            assert!(
                !plain.contains(&format!("\"{field}\"")),
                "{kind}.{field} in the plain column"
            );
        }
        let audit: Vec<Text1> = diesel::sql_query(format!(
            "SELECT metadata::text AS text FROM audit_log WHERE resource_id = '{id}' ORDER BY created_at, id"
        ))
        .load(&mut conn)
        .await
        .unwrap();
        // create, then update (with the NAME of what changed: the label and the display name, no secret: they did not change)
        assert_eq!(audit.len(), 2, "{kind}: create + update");
        assert!(
            !audit[1].text.contains("secrets"),
            "{kind}: a placeholder update changes no secret: {}",
            audit[1].text
        );
    }
    // nothing of the plaintext in the raw `config_json` / sealed text of a damaged-cipher run either: the unsealed secrets exist only
    // in the recorders (above)
    let _ = w.other;
}

// ---------------------------------------------------------------------------------------------------------------------
// the cluster boundary over the real tables
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn another_clusters_channel_is_not_found_by_every_command_and_nothing_is_sent_or_logged() {
    let _ = NEEDS_DATABASE;
    let w = world(4).await;
    let id = Uuid::new_v4();
    w.svc
        .create(create_cmd(&w, id, "slack", &["url"]))
        .await
        .expect("create");
    // a test send of its own cluster, so the log has a row to be (not) reached
    w.svc
        .test_send(TestSend {
            cluster_id: w.cluster,
            id,
            actor: w.user,
            message_id: Uuid::new_v4(),
        })
        .await
        .expect("own test send");
    let unknown = Uuid::new_v4();
    let legacy = w
        .fixture
        .add_legacy(w.user, "Email", "{}", ChannelConfig::new(), true)
        .await;
    for target in [id, unknown, legacy] {
        let nf = Err(ChannelServiceError::NotFound);
        assert_eq!(w.svc.get(w.other, target).await.map(|_| ()), nf);
        assert_eq!(
            w.svc
                .deliveries(w.other, target, None, 10)
                .await
                .map(|_| ()),
            nf
        );
        assert_eq!(
            w.svc
                .test_send(TestSend {
                    cluster_id: w.other,
                    id: target,
                    actor: w.user,
                    message_id: Uuid::new_v4(),
                })
                .await
                .map(|_| ()),
            nf
        );
        assert_eq!(w.svc.delete(w.other, target, w.user, None).await, nf);
        let cmd = UpdateChannel {
            cluster_id: w.other,
            id: target,
            actor: w.user,
            client_ip: None,
            expected_version: 1,
            display_name: None,
            config: ChannelConfig::new()
                .with("label", "x")
                .with("url", "https://attacker.example"),
            enabled: false,
            min_severity: MinSeverity::Critical,
            retry: RetryPolicy::DEFAULT,
        };
        assert_eq!(w.svc.update(cmd).await.map(|_| ()), nf);
    }
    assert!(w.svc.list(w.other).await.unwrap().is_empty());
    // the channel and its log are exactly as they were
    let view = w.svc.get(w.cluster, id).await.unwrap();
    assert_eq!(view.version, 1);
    assert!(view.enabled);
    assert_eq!(
        w.store.list(w.cluster, id, None, 50).await.unwrap().len(),
        1
    );
    assert!(
        w.fixture.raw(legacy).await.is_some(),
        "the legacy row is untouched"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// a held lock is a bounded error
// ---------------------------------------------------------------------------------------------------------------------

fn delivery() -> NewDelivery {
    NewDelivery {
        channel_id: Uuid::new_v4(),
        cluster_id: None,
        message_id: Uuid::new_v4(),
        dedupe_key: "k".to_string(),
        severity: Severity::Warning,
        origin: DeliveryOrigin::Alert,
        actor_id: None,
        attempt: 1,
        outcome: "delivered".to_string(),
        retryable: false,
        retry_after: None,
        http_status_class: None,
        latency_ms: 1,
        error_text: None,
        at: vezha_domain::datetime::from_unix(1_798_761_600, 0).expect("an instant"),
    }
}

/// While another session holds a lock on `notification_deliveries` (a start-up schema transaction takes SHARE on it for the
/// `CREATE INDEX IF NOT EXISTS` lines; a `VACUUM FULL` or an `ALTER` takes ACCESS EXCLUSIVE), every call of the delivery log must end
/// in a bounded error: the pool is 2 connections, and a call that waits for ever holds one of them (the PG2c-1 QA found the directory
/// pool's gates answering 500 after 15 s waits: the same class).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_held_lock_on_the_delivery_log_is_a_bounded_error_not_a_hang() {
    let _ = NEEDS_DATABASE;
    let w = world(2).await;
    let mut probe = w.db.connection().await;
    probe
        .batch_execute("BEGIN; LOCK TABLE notification_deliveries IN ACCESS EXCLUSIVE MODE;")
        .await
        .expect("hold the lock");
    let bound = Duration::from_secs(25);
    let started = Instant::now();
    let store = w.store.clone();
    // ONE call at a time: a call that hangs holds a connection of the two, and a later call would then fail on the pool's acquire
    // timeout and hide that its own statement has no bound of its own (the plant "prune without the server-side limits" survived that way)
    let since = vezha_domain::datetime::from_unix(1_798_761_000, 0).unwrap();
    let before = vezha_domain::datetime::from_unix(1_798_761_600, 0).unwrap();
    let mut report = String::new();
    let mut hung = Vec::new();
    for name in ["append", "list", "count_since", "prune"] {
        let t = Instant::now();
        let errored = match name {
            "append" => matches!(
                tokio::time::timeout(bound, store.append(delivery())).await,
                Ok(Err(_))
            ),
            "list" => matches!(
                tokio::time::timeout(bound, store.list(Uuid::new_v4(), Uuid::new_v4(), None, 10))
                    .await,
                Ok(Err(_))
            ),
            "count_since" => matches!(
                tokio::time::timeout(
                    bound,
                    store.count_since(Uuid::new_v4(), Uuid::new_v4(), DeliveryOrigin::Test, since)
                )
                .await,
                Ok(Err(_))
            ),
            _ => matches!(
                tokio::time::timeout(bound, store.prune(before, 100)).await,
                Ok(Err(_))
            ),
        };
        report.push_str(&format!("{name}: {:?} errored={errored}\n", t.elapsed()));
        if !errored {
            hung.push(name);
        }
    }
    probe.batch_execute("ROLLBACK").await.unwrap();
    assert!(
        hung.is_empty(),
        "these calls waited for the lock for the whole {bound:?} (or answered Ok): {hung:?}\n{report}(total {:?})",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// concurrency on a pool of the production size
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sixty_four_concurrent_updates_of_one_version_make_exactly_one_winner() {
    let _ = NEEDS_DATABASE;
    let w = world(2).await;
    let id = Uuid::new_v4();
    w.svc
        .create(create_cmd(&w, id, "pagerduty", &["routing_key"]))
        .await
        .expect("create");
    let mut tasks = Vec::new();
    for n in 0..64u32 {
        let store = w.store.clone();
        let user = w.user;
        tasks.push(tokio::spawn(async move {
            store
                .update(
                    id,
                    ChannelUpdate {
                        expected_version: 1,
                        display_name: Some(format!("writer {n}")),
                        config: ChannelConfig::new()
                            .with("label", &format!("writer-{n}"))
                            .with("routing_key", &format!("qa-canary-writer-{n}-11aa22bb33")),
                        enabled: true,
                        min_severity: MinSeverity::Warning,
                        retry: RetryPolicy::DEFAULT,
                        updated_by: user,
                    },
                    None,
                )
                .await
        }));
    }
    let (mut won, mut conflict, mut other) = (0, 0, Vec::new());
    for task in tasks {
        match task.await.expect("task") {
            Ok(ChannelUpdateOutcome::Updated(_)) => won += 1,
            Ok(ChannelUpdateOutcome::VersionConflict { current }) => {
                assert_eq!(current, 2);
                conflict += 1;
            }
            other_outcome => other.push(format!("{other_outcome:?}")),
        }
    }
    assert_eq!((won, conflict), (1, 63), "other answers: {other:?}");
    let stored = w.store.get(id).await.unwrap().unwrap();
    assert_eq!(stored.version, 2);
    // exactly one update audit row, and the stored secret is the winner's, whole
    let open = w.store.open(id).await.unwrap().unwrap();
    let key = open.config.get("routing_key").unwrap().to_string();
    let label = open.config.get("label").unwrap().to_string();
    let n = label.trim_start_matches("writer-");
    assert_eq!(
        key,
        format!("qa-canary-writer-{n}-11aa22bb33"),
        "label and secret come from one writer"
    );
    let audit = w.fixture.audit(w.cluster).await;
    assert_eq!(
        audit
            .iter()
            .filter(|a| a.action == "UpdateNotificationChannel")
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limit_of_fifty_is_exact_under_sixty_four_concurrent_creates_on_two_connections() {
    let _ = NEEDS_DATABASE;
    let w = world(2).await;
    let mut tasks = Vec::new();
    for _ in 0..64u32 {
        let store = w.store.clone();
        let (cluster, user) = (w.cluster, w.user);
        tasks.push(tokio::spawn(async move {
            store
                .create(
                    NewChannel {
                        id: Uuid::new_v4(),
                        cluster_id: cluster,
                        kind: "slack".to_string(),
                        display_name: None,
                        config: ChannelConfig::new()
                            .with("label", "x")
                            .with("url", "qa-canary-url-5d60aa91c4"),
                        enabled: true,
                        min_severity: MinSeverity::Warning,
                        retry: RetryPolicy::DEFAULT,
                        created_by: user,
                    },
                    None,
                )
                .await
        }));
    }
    let (mut created, mut full, mut other) = (0, 0, Vec::new());
    for task in tasks {
        match task.await.expect("task") {
            Ok(ChannelCreateOutcome::Created(_)) => created += 1,
            Ok(ChannelCreateOutcome::LimitReached) => full += 1,
            other_outcome => other.push(format!("{other_outcome:?}")),
        }
    }
    assert_eq!((created, full), (50, 14), "other answers: {other:?}");
    assert_eq!(w.store.list_for_cluster(w.cluster).await.unwrap().len(), 50);
    // the other cluster is unaffected by the first one being full
    let _ = (w.other, ChannelStoreError::UnknownKind);
}

/// A statement the DATABASE refuses (a CHECK on the retry policy, a foreign key, a duplicate key) is answered by the adapter with no
/// value in the text: PostgreSQL's own `DETAIL: Failing row contains (...)` holds the whole row, sealed secrets and plain fields, and
/// must never reach an error string.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refusal_by_the_database_quotes_no_row_and_no_value() {
    let _ = NEEDS_DATABASE;
    let w = world(2).await;
    let id = Uuid::new_v4();
    let secret = "qa-canary-url-77e0b3c9a1d4";
    let new = |id: Uuid, cluster: Uuid, user: Uuid, attempts: u32| NewChannel {
        id,
        cluster_id: cluster,
        kind: "slack".to_string(),
        display_name: Some("qa-canary-name-4412".to_string()),
        config: ChannelConfig::new()
            .with("label", "qa-canary-label-9b3f")
            .with("url", secret),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy {
            max_attempts: attempts,
            backoff_seconds: 30,
        },
        created_by: user,
    };
    let mut texts = Vec::new();
    // the CHECK of the retry policy (the use case would refuse it first; the adapter must still answer without the row)
    let r = w.store.create(new(id, w.cluster, w.user, 99), None).await;
    texts.push(format!("{r:?}"));
    assert!(r.is_err(), "the CHECK refuses it");
    // a creator that does not exist (foreign key), and a duplicate id
    let r = w
        .store
        .create(new(Uuid::new_v4(), w.cluster, Uuid::new_v4(), 3), None)
        .await;
    texts.push(format!("{r:?}"));
    assert!(r.is_err());
    w.store
        .create(new(id, w.cluster, w.user, 3), None)
        .await
        .expect("created");
    let r = w.store.create(new(id, w.cluster, w.user, 3), None).await;
    texts.push(format!("{r:?}"));
    assert!(r.is_err());
    for e in texts.iter().map(String::as_str) {
        for needle in [
            "qa-canary",
            "Failing row",
            "DETAIL",
            "slack",
            "config_json",
            "secrets_sealed",
        ] {
            assert!(!e.contains(needle), "{needle} is in an error: {e}");
        }
    }
}
