//! VEZHA-29 S-RAW-12c QA: the deferred-constraint-trigger proof run against EVERY converted WRITE site of the slice (not a sample), through the
//! real adapter ports, plus the fixed-mutation controls that show the proof is not vacuous.
//!
//! The ten converted write sites (the dev's table, TESTING.md S-RAW-12c section 2): `create_channel` (7), `update_channel` (8),
//! `delete_channel` (9), `deliveries::append` (10), `favorites::create` (12), `favorites::delete` (13), `mcp_store::insert_token` (19, through
//! `mint_token`), `policy::bump_policy` (34, through `save_policy`) and `policy::bump_version` (35 full tick, 36 plain, through `commit`). All
//! of them run inside `conn.transaction`, whose COMMIT is a statement of its own, so the trap cannot hide there whichever reader is used; the
//! proof here is that the converted site is an ERROR and stores nothing when the server refuses the COMMIT (a DEFERRED CONSTRAINT TRIGGER that
//! raises, planted only for the event the statement of the site fires), and that with the trigger removed the very same call succeeds (so the
//! error is the trigger's and the scenario is not broken in another way).
mod common;

use common::NEEDS_DATABASE;
use common::channels_db::{RealChannelFixture, channels};
use common::favorites_db::FavoritesDb;
use common::mcp_db::RealMcpFixture;
use common::policy_db::{self, policy_store};
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgMcpStore;
use vezha_application::mcp_store::{AdminAuditRow, McpStore, MintOutcome, MintToken, NewToken};
use vezha_application::testing::{
    CANARY_TOKEN, CANARY_TOKEN_2, CANARY_URL, ChannelFixture, FavoritesFixture, KIND_VAULT,
    McpFixture, McpServerSpec, POLICY_T0,
};
use vezha_application::{
    ChannelConfig, ChannelRepo, ChannelUpdate, DeliveryLog, MinSeverity, NewChannel,
    NewProcessFavorite, NotificationPolicyRepo, ProcessFavorites, RetryPolicy,
};
use vezha_application::{CommitOutcome, SaveOutcome, StateChange};
use vezha_domain::notification_policy::PolicySet;

const RAISE: &str = "CREATE OR REPLACE FUNCTION qa12c_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa12c: refused at the commit' USING ERRCODE = 'P0001'; END $$;";

async fn plant(db: &FavoritesDb, table: &str, events: &str) {
    let mut probe = db.connection().await;
    probe
        .batch_execute(&format!(
            "{RAISE} CREATE CONSTRAINT TRIGGER qa12c_{table} AFTER {events} ON {table} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION qa12c_raise();"
        ))
        .await
        .expect("plant the deferred constraint trigger");
}

async fn unplant(db: &FavoritesDb, table: &str) {
    let mut probe = db.connection().await;
    probe
        .batch_execute(&format!("DROP TRIGGER qa12c_{table} ON {table};"))
        .await
        .expect("remove the trigger");
}

fn favorite(user: Uuid, cluster: Uuid, pattern: &str) -> NewProcessFavorite {
    NewProcessFavorite {
        id: Uuid::new_v4(),
        user_id: user,
        cluster_id: cluster,
        cmdline_pattern: pattern.to_string(),
        display_name: "name".to_string(),
    }
}

/// sites 12 and 13: `favorites::create` (INSERT .. ON CONFLICT DO NOTHING RETURNING, `.optional()`), `favorites::delete` (DELETE .. RETURNING)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn favorites_create_and_delete_are_errors_under_a_refused_commit() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fx = db.fixture().await;
    let user = fx.user().await;
    let cluster = fx.cluster(user).await;
    let repo = db.repository(4);

    // site 12 create
    plant(&db, "process_favorites", "INSERT").await;
    let refused = favorite(user, cluster, "qa12c-a");
    let r = repo.create(refused.clone(), Some("198.51.100.1")).await;
    assert!(r.is_err(), "create answered {r:?} for a refused commit");
    assert!(
        repo.ownership(refused.id).await.unwrap().is_none(),
        "the refused favourite is stored"
    );
    unplant(&db, "process_favorites").await;
    let ok = favorite(user, cluster, "qa12c-a");
    assert!(
        repo.create(ok.clone(), Some("198.51.100.1")).await.is_ok(),
        "the control: the same create without the trigger"
    );
    // site 13 delete
    plant(&db, "process_favorites", "DELETE").await;
    let r = repo.delete(ok.id, user, Some("198.51.100.1")).await;
    assert!(r.is_err(), "delete answered {r:?} for a refused commit");
    assert!(
        repo.ownership(ok.id).await.unwrap().is_some(),
        "the favourite is gone although the commit was refused"
    );
    unplant(&db, "process_favorites").await;
    assert_eq!(
        repo.delete(ok.id, user, Some("198.51.100.1")).await,
        Ok(true),
        "the control: the same delete without the trigger"
    );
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

fn change_of(version: i64, actor: Uuid) -> ChannelUpdate {
    ChannelUpdate {
        expected_version: version,
        display_name: Some("Ops2".to_string()),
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

/// sites 7, 8, 9 (`create_channel`, `update_channel`, `delete_channel`) and 10 (`deliveries::append`)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn channels_and_deliveries_are_errors_under_a_refused_commit() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fx = RealChannelFixture::new(&db).await;
    let user = fx.user().await;
    let cluster = fx.cluster(user).await;
    let repo = channels(&db, 4, 11);
    let id = Uuid::new_v4();

    // site 7 create
    plant(&db, "notification_channels", "INSERT").await;
    let r = repo.create(vault(id, cluster, user), None).await;
    assert!(r.is_err(), "create answered {r:?} for a refused commit");
    assert!(
        repo.get(id).await.unwrap().is_none(),
        "the channel is stored"
    );
    unplant(&db, "notification_channels").await;
    assert!(
        repo.create(vault(id, cluster, user), None).await.is_ok(),
        "the control: the same create without the trigger"
    );

    // site 8 update
    plant(&db, "notification_channels", "UPDATE").await;
    let r = repo.update(id, change_of(1, user), None).await;
    assert!(r.is_err(), "update answered {r:?} for a refused commit");
    let stored = repo.get(id).await.unwrap().expect("the channel");
    assert!(stored.enabled, "the refused update changed the channel");
    unplant(&db, "notification_channels").await;
    assert!(
        repo.update(id, change_of(1, user), None).await.is_ok(),
        "the control: the same update without the trigger"
    );

    // site 10 append (a delivery of this channel)
    let entry = || vezha_application::NewDelivery {
        channel_id: id,
        cluster_id: Some(cluster),
        message_id: Uuid::new_v4(),
        dedupe_key: "k".to_string(),
        severity: vezha_application::Severity::Critical,
        origin: vezha_application::DeliveryOrigin::Alert,
        actor_id: None,
        attempt: 1,
        outcome: "delivered".to_string(),
        retryable: false,
        retry_after: None,
        http_status_class: None,
        latency_ms: 5,
        error_text: None,
        at: vezha_domain::datetime::from_unix(1_800_000_000, 0).unwrap(),
    };
    plant(&db, "notification_deliveries", "INSERT").await;
    let log: &dyn DeliveryLog = repo.as_ref();
    let r = log.append(entry()).await;
    assert!(r.is_err(), "append answered {r:?} for a refused commit");
    unplant(&db, "notification_deliveries").await;
    assert!(
        log.append(entry()).await.is_ok(),
        "the control: the same append without the trigger"
    );

    // site 9 delete
    plant(&db, "notification_channels", "DELETE").await;
    let r = repo.delete(cluster, id, user, None).await;
    assert!(r.is_err(), "delete answered {r:?} for a refused commit");
    assert!(
        repo.get(id).await.unwrap().is_some(),
        "the channel is gone although the commit was refused"
    );
    unplant(&db, "notification_channels").await;
    assert_eq!(
        repo.delete(cluster, id, user, None).await.ok(),
        Some(true),
        "the control: the same delete without the trigger"
    );
}

fn audit_row(cluster: Uuid, actor: Uuid, resource: Uuid) -> AdminAuditRow {
    AdminAuditRow {
        cluster_id: cluster,
        actor_id: actor,
        action: "McpTokenCreate".to_string(),
        resource_type: "McpToken".to_string(),
        resource_id: Some(resource),
        metadata_json: r#"{"k":"v"}"#.to_string(),
        ip: None,
    }
}

fn token(cluster: Uuid, user: Uuid, n: u8) -> NewToken {
    NewToken {
        id: Uuid::new_v4(),
        cluster_id: cluster,
        created_by: user,
        name: format!("t{n}"),
        prefix: format!("vzm_{n}"),
        hash: vec![n; 32],
        ttl_secs: 3600,
    }
}

/// site 19 (`insert_token`, the helper of the mint unit)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn mint_is_an_error_under_a_refused_commit() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let store = std::sync::Arc::new(PgMcpStore::new(db.pool(4)));
    let fx = RealMcpFixture::connect(db.url()).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;

    plant(&db, "mcp_tokens", "INSERT").await;
    let refused = token(cluster, owner, 1);
    let audit = audit_row(cluster, owner, refused.id);
    let r = store
        .mint_token(MintToken {
            token: &refused,
            servers: &[server],
            max_active: 20,
            audit: &audit,
        })
        .await;
    assert!(r.is_err(), "mint answered {r:?} for a refused commit");
    assert!(
        store
            .find_token_by_hash(&refused.hash)
            .await
            .unwrap()
            .is_none(),
        "the token is stored"
    );
    unplant(&db, "mcp_tokens").await;
    let again = token(cluster, owner, 1);
    let audit = audit_row(cluster, owner, again.id);
    let r = store
        .mint_token(MintToken {
            token: &again,
            servers: &[server],
            max_active: 20,
            audit: &audit,
        })
        .await;
    assert!(
        matches!(r, Ok(MintOutcome::Minted(_))),
        "the control: the same mint without the trigger: {r:?}"
    );
}

/// sites 34 (`bump_policy`), 35 (`bump_version`, full tick) and 36 (`bump_version`, plain): the UPDATE of `notification_policy_clusters`
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn policy_bumps_are_errors_under_a_refused_commit() {
    let _ = NEEDS_DATABASE;
    let (db, _fx, cluster) = policy_db::world().await;
    let store = policy_store(&db, 4);
    let policy = PolicySet::routed(Vec::new());

    // a first save creates the row (no trigger yet)
    let first = store
        .save_policy(cluster, &policy, 0, POLICY_T0)
        .await
        .expect("the first save");
    assert!(matches!(first, SaveOutcome::Saved { .. }), "{first:?}");

    plant(&db, "notification_policy_clusters", "UPDATE").await;
    // site 34: a save at the stored version bumps it by an UPDATE .. RETURNING
    let r = store.save_policy(cluster, &policy, 1, POLICY_T0).await;
    assert!(
        r.is_err(),
        "save_policy answered {r:?} for a refused commit"
    );
    // site 36: a plain commit
    let read = store
        .load_slice(cluster, &policy_db::request(Vec::new(), POLICY_T0, false))
        .await
        .unwrap();
    let plain = StateChange::empty(read.version, POLICY_T0);
    let r = store.commit(cluster, plain).await;
    assert!(
        r.is_err(),
        "commit (plain) answered {r:?} for a refused commit"
    );
    // site 35: a commit that finishes a full tick
    let mut full = StateChange::empty(read.version, POLICY_T0);
    full.full_tick_done = true;
    let r = store.commit(cluster, full).await;
    assert!(
        r.is_err(),
        "commit (full tick) answered {r:?} for a refused commit"
    );
    unplant(&db, "notification_policy_clusters").await;

    // the controls: the same three calls without the trigger
    let after = store
        .load_slice(cluster, &policy_db::request(Vec::new(), POLICY_T0, false))
        .await
        .unwrap();
    assert_eq!(
        after.version, read.version,
        "the refused calls changed the version"
    );
    let r = store
        .save_policy(cluster, &policy, read.version, POLICY_T0)
        .await;
    assert!(matches!(r, Ok(SaveOutcome::Saved { .. })), "{r:?}");
    let read = store
        .load_slice(cluster, &policy_db::request(Vec::new(), POLICY_T0, false))
        .await
        .unwrap();
    let r = store
        .commit(cluster, StateChange::empty(read.version, POLICY_T0))
        .await;
    assert!(matches!(r, Ok(CommitOutcome::Committed { .. })), "{r:?}");
    let read = store
        .load_slice(cluster, &policy_db::request(Vec::new(), POLICY_T0, false))
        .await
        .unwrap();
    let mut full = StateChange::empty(read.version, POLICY_T0);
    full.full_tick_done = true;
    let r = store.commit(cluster, full).await;
    assert!(matches!(r, Ok(CommitOutcome::Committed { .. })), "{r:?}");
}
