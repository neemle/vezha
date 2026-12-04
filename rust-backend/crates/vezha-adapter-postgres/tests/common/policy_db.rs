//! The fixture of the notification policy store contract over the real tables (VEZHA-208 S9b): a cluster is a row of
//! `clusters` (the favourites fixture makes users and clusters), and deleting it is the application's cluster delete.
//! Also the small builders the database-tier tests of the store share.

use std::sync::Arc;

use async_trait::async_trait;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::RunQueryDsl;
use uuid::Uuid;
use vezha_adapter_postgres::PgNotificationPolicy;
use vezha_application::testing::{FavoritesFixture, POLICY_T0, PolicyFixture};
use vezha_application::{NewLogEntry, NewOutbox, RowWrite, SliceRequest, StateChange};
use vezha_domain::notification_policy::{
    Alert, AlertKey, AlertState, Decision, Notice, NoticeKind, Recorded, Secs, Severity, Target,
    notice_identity,
};

use super::favorites_db::{FavoritesDb, RealFavoritesFixture};

/// The fixture over a database made by [`FavoritesDb::create`].
pub struct RealPolicyFixture {
    base: RealFavoritesFixture,
}

impl RealPolicyFixture {
    pub async fn new(db: &FavoritesDb) -> Self {
        Self {
            base: db.fixture().await,
        }
    }
}

/// The store over a pool of `db`.
pub fn policy_store(db: &FavoritesDb, max_size: usize) -> Arc<PgNotificationPolicy> {
    Arc::new(PgNotificationPolicy::new(db.pool(max_size)))
}

#[async_trait]
impl PolicyFixture for RealPolicyFixture {
    async fn cluster(&self) -> Uuid {
        let owner = FavoritesFixture::user(&self.base).await;
        FavoritesFixture::cluster(&self.base, owner).await
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        FavoritesFixture::remove_cluster(&self.base, cluster).await;
    }
}

/// A database of its own, a fixture over it and one cluster.
pub async fn world() -> (FavoritesDb, RealPolicyFixture, Uuid) {
    let db = FavoritesDb::create().await;
    let fixture = RealPolicyFixture::new(&db).await;
    let cluster = fixture.cluster().await;
    (db, fixture, cluster)
}

#[derive(QueryableByName)]
struct Text1 {
    #[diesel(sql_type = Text)]
    text: String,
}

/// The first column (`AS text`) of the first row of `sql`, read on a connection of the test's own.
pub async fn text_of(db: &FavoritesDb, sql: &str) -> String {
    let mut conn = db.connection().await;
    let rows: Vec<Text1> = diesel::sql_query(sql).load(&mut conn).await.expect(sql);
    rows.into_iter()
        .next()
        .map(|row| row.text)
        .unwrap_or_default()
}

pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub fn key(cluster: Uuid, rule: u128) -> AlertKey {
    AlertKey {
        cluster,
        server: id(2),
        rule: id(rule),
        dim: "d".to_string(),
    }
}

/// A row of the alert `rule`, opened (and stamped) at `opened_at`, that wants to be woken at `wake`.
pub fn alert_row(
    cluster: Uuid,
    rule: u128,
    opened_at: Secs,
    wake: Option<Secs>,
) -> RowWrite<AlertState> {
    let k = key(cluster, rule);
    let alert = Alert {
        key: k.clone(),
        severity: Severity::Warning,
        labels: Default::default(),
        flapping: false,
    };
    let mut value = AlertState::new(&alert, opened_at);
    value.opened_at = opened_at;
    RowWrite {
        key: k.dedupe_key(),
        value,
        wake_at: wake,
    }
}

pub fn a_notice(cluster: Uuid, step: u32) -> Notice {
    Notice {
        kind: NoticeKind::Alert,
        keys: vec![key(cluster, 1)],
        severity: Severity::Warning,
        target: Target::Channel(id(11)),
        route: Some(id(5)),
        step,
        opened_at: POLICY_T0,
    }
}

pub fn request(keys: Vec<AlertKey>, now: Secs, due: bool) -> SliceRequest {
    SliceRequest {
        now,
        keys,
        due,
        due_limit: 1_000,
        allow_full: false,
        policy: false,
    }
}

/// One commit that writes a state row, a notice and a log row.
pub fn full_change(cluster: Uuid, expected: i64) -> StateChange {
    let mut change = StateChange::empty(expected, POLICY_T0);
    let row = alert_row(cluster, 1, POLICY_T0, Some(POLICY_T0 + 60));
    change.alerts.upsert.push(row);
    let notice = a_notice(cluster, 0);
    let identity = notice_identity(&notice);
    change.outbox.push(NewOutbox { identity, notice });
    change.log.push(NewLogEntry {
        at: POLICY_T0,
        word: "opened".to_string(),
        alert: key(cluster, 1).dedupe_key(),
        decision: Decision::Record {
            key: key(cluster, 1),
            what: Recorded::Opened(Severity::Warning),
        },
    });
    change
}
