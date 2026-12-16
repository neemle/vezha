//! VEZHA-29 S-RAW-12 QA: the one behaviour the slice's differential found changed, a `notification_channels` table with NO `display_name`
//! column (the old reads tolerated it, `try_get("display_name").ok()`; the typed reads select the column and fail closed). The slice says the
//! situation is unreachable in a running deployment because the baseline migration adds the column. Checked against the migrator:
//!
//! * `a_table_from_before_the_column_gets_it_at_the_first_migrated_start`: a database the OLD start-up built (the table of the old schema
//!   constant: no `display_name`, no `verified`, no lifetime counters), then the migrator over the business set, as a service start does:
//!   the baseline is applied (it is idempotent text, `ADD COLUMN IF NOT EXISTS`), is RECORDED, and every typed read of the personal path
//!   answers.
//! * `a_recorded_baseline_does_not_heal_a_column_that_was_dropped_afterwards`: the other way in: the baseline is recorded and an operator
//!   dropped the column by hand. The migrator applies nothing (the baseline is not applied twice), so the column stays missing and every read
//!   of the personal path is an error (a 500 in the route): the only way to the situation, an operator's DDL on a live database.

mod common;

use common::favorites_db::FavoritesDb;
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::{MigrationSet, PgPersonalChannels, migrate_up};
use vezha_application::personal_channels::{NewPersonalChannel, PersonalChannels};
use vezha_domain::datetime;

fn email(user: Uuid) -> NewPersonalChannel {
    NewPersonalChannel {
        id: Uuid::new_v4(),
        user_id: user,
        channel_type: "Email".into(),
        config_json: r#"{"email":"legacy@vezha.test"}"#.into(),
        display_name: Some("Legacy".into()),
        created_at: datetime::from_unix(time::OffsetDateTime::now_utc().unix_timestamp(), 0)
            .expect("an instant"),
    }
}

async fn columns(db: &FavoritesDb) -> Vec<String> {
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    #[derive(QueryableByName)]
    struct Name {
        #[diesel(sql_type = diesel::sql_types::Text)]
        column_name: String,
    }
    let mut conn = db.connection().await;
    let mut names: Vec<String> = diesel::sql_query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'notification_channels'",
    )
    .load::<Name>(&mut conn)
    .await
    .expect("columns")
    .into_iter()
    .map(|n| n.column_name)
    .collect();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_table_from_before_the_column_gets_it_at_the_first_migrated_start() {
    // `create` builds the OLD start-up's database: the baseline text applied directly, nothing recorded
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(
        "ALTER TABLE notification_channels DROP COLUMN display_name, DROP COLUMN verified, \
         DROP COLUMN verify_failures, DROP COLUMN verify_locked_until",
    )
    .await
    .expect("the table as the first releases left it");
    let before = columns(&db).await;
    assert!(!before.contains(&"display_name".to_string()), "{before:?}");

    let outcome = migrate_up(
        db.url(),
        MigrationSet::Business,
        &common::migrator_db::limits(),
    )
    .await
    .expect("the first migrated start");
    eprintln!("migrator outcome on a database the old start-up built: {outcome:?}");
    let after = columns(&db).await;
    for column in [
        "display_name",
        "verified",
        "verify_failures",
        "verify_locked_until",
        "kind",
    ] {
        assert!(
            after.contains(&column.to_string()),
            "{column} is added: {after:?}"
        );
    }
    // the typed reads of the path answer
    let store = PgPersonalChannels::new(db.pool(2));
    let user = {
        use common::personal_db::RealPersonalFixture;
        use vezha_application::testing::PersonalFixture;
        RealPersonalFixture::connect(db.url()).await.user().await
    };
    let channel = email(user);
    store.create_channel(&channel, 10).await.expect("create");
    let listed = store.list_channels(user).await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].display_name.as_deref(), Some("Legacy"));
    assert!(
        store
            .find_channel(channel.id)
            .await
            .expect("find")
            .is_some()
    );
    // a second start applies nothing
    let again = migrate_up(
        db.url(),
        MigrationSet::Business,
        &common::migrator_db::limits(),
    )
    .await
    .expect("the second start");
    eprintln!("second start: {again:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_recorded_baseline_does_not_heal_a_column_that_was_dropped_afterwards() {
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    conn.batch_execute("ALTER TABLE notification_channels DROP COLUMN display_name")
        .await
        .expect("an operator's DDL");
    migrate_up(
        db.url(),
        MigrationSet::Business,
        &common::migrator_db::limits(),
    )
    .await
    .expect("the start after the drop");
    let after = columns(&db).await;
    eprintln!("columns after a start that follows the drop: {after:?}");
    assert!(
        !after.contains(&"display_name".to_string()),
        "the baseline is recorded and not applied twice: the column stays missing"
    );
    let store = PgPersonalChannels::new(db.pool(2));
    let user = {
        use common::personal_db::RealPersonalFixture;
        use vezha_application::testing::PersonalFixture;
        RealPersonalFixture::connect(db.url()).await.user().await
    };
    assert!(
        store.list_channels(user).await.is_err(),
        "a table with no display_name is a failed read, never an empty list"
    );
    assert!(store.find_channel(Uuid::new_v4()).await.is_err());
}
