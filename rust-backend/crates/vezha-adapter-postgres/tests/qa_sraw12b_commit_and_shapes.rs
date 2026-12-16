//! VEZHA-29 S-RAW-12b QA, database tier. Three things the slice's own suites do not pin:
//!
//! * `the_stream_methods_and_the_late_commit_error`: WHICH `RunQueryDsl` / `SimpleAsyncConnection` methods of diesel-async 0.10 can hide
//!   an error the server raises AFTER the first row of an AUTOCOMMIT write (the COMMIT of a deferred constraint trigger), and that a
//!   write inside an explicit transaction is immune whichever of them reads it. Measured on a table of the test's own, not on the
//!   adapter, so it holds for every site of the crate and is the first thing to turn red when diesel-async changes.
//! * `the_audit_insert_under_a_refused_commit`: the S-RAW-12b fix on the real adapter (`McpStore::insert_audit_row`): the answer and the
//!   rows stored are RECORDED (printed) before they are asserted, so a run on the tree before the fix shows `Ok(id)` with 0 rows.
//! * `the_create_of_a_personal_channel_on_every_table_shape_we_can_make`: the removed legacy shapes (F-3): the table with each column of
//!   the baseline dropped in turn (a refusal that stores nothing, or a create the column does not matter to), and
//!   `a_database_of_an_older_release_is_healed_by_the_migrator_and_then_takes_a_channel`: the three S-RAW-1 QA release schemas, the
//!   create BEFORE the migrator (what the removed shapes were for) and AFTER it (what every real start does first).

mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use common::migrator_db::{EmptyDb, limits};
use common::personal_db::RealPersonalFixture;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Integer};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{
    MigrationSet, PgConfig, PgMcpStore, PgPersonalChannels, PgPool, migrate_up,
};
use vezha_application::mcp_store::{AuditRow, McpStore};
use vezha_application::personal_channels::{
    ChannelInsert, CreateStep, NewPersonalChannel, PersonalChannels, StepError,
};
use vezha_application::testing::{McpFixture, PersonalFixture};
use vezha_domain::datetime;

#[derive(QueryableByName, Debug)]
struct N {
    #[diesel(sql_type = Integer)]
    n: i32,
}

#[derive(QueryableByName, Debug)]
struct Count {
    #[diesel(sql_type = BigInt)]
    c: i64,
}

const RAISE: &str = "CREATE FUNCTION qa_s12b_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa: refused at the commit' USING ERRCODE = 'P0001'; END $$;";

async fn rows_of(conn: &mut AsyncPgConnection, table: &str) -> i64 {
    diesel::sql_query(format!("SELECT count(*) AS c FROM {table}"))
        .get_result::<Count>(conn)
        .await
        .expect("count")
        .c
}

/// diesel-async 0.10, on a table of the test's own with a DEFERRED constraint trigger that raises: what each reader of the answer says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_stream_methods_and_the_late_commit_error() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut probe = db.connection().await;
    probe
        .batch_execute(&format!(
            "CREATE TABLE qa_s12b_t (id INT PRIMARY KEY, n INT NOT NULL DEFAULT 0); {RAISE} \
             CREATE CONSTRAINT TRIGGER qa_s12b_def AFTER INSERT OR UPDATE ON qa_s12b_t DEFERRABLE INITIALLY DEFERRED \
             FOR EACH ROW EXECUTE FUNCTION qa_s12b_raise();"
        ))
        .await
        .expect("plant");
    let insert = |id: i32| format!("INSERT INTO qa_s12b_t (id, n) VALUES ({id}, 1) RETURNING n");
    let mut conn = db.connection().await;
    let mut seen: Vec<(&str, String)> = Vec::new();

    // autocommit
    let r = diesel::sql_query(insert(1))
        .get_result::<N>(&mut conn)
        .await;
    seen.push((
        "autocommit get_result",
        format!("{:?}", r.as_ref().map(|r| r.n)),
    ));
    let get_result_is_ok = r.is_ok();
    let r = diesel::sql_query(insert(2))
        .get_result::<N>(&mut conn)
        .await
        .optional();
    seen.push((
        "autocommit get_result.optional()",
        format!("{:?}", r.as_ref().map(|r| r.as_ref().map(|r| r.n))),
    ));
    let optional_is_ok = r.is_ok();
    let r = diesel::sql_query(insert(3))
        .get_results::<N>(&mut conn)
        .await;
    seen.push((
        "autocommit get_results",
        format!("{:?}", r.as_ref().map(Vec::len)),
    ));
    let get_results_is_err = r.is_err();
    let r = diesel::sql_query(insert(4)).load::<N>(&mut conn).await;
    seen.push(("autocommit load", format!("{:?}", r.as_ref().map(Vec::len))));
    let load_is_err = r.is_err();
    let r = diesel::sql_query("INSERT INTO qa_s12b_t (id, n) VALUES (5, 1)")
        .execute(&mut conn)
        .await;
    seen.push(("autocommit execute", format!("{r:?}")));
    let execute_is_err = r.is_err();
    let r = conn
        .batch_execute("INSERT INTO qa_s12b_t (id, n) VALUES (6, 1)")
        .await;
    seen.push(("autocommit batch_execute", format!("{r:?}")));
    let batch_is_err = r.is_err();

    // an explicit transaction, whichever way the statement is read
    let r = conn
        .transaction::<_, diesel::result::Error, _>(async |tx| {
            diesel::sql_query(insert(7)).get_result::<N>(tx).await
        })
        .await;
    seen.push((
        "transaction, get_result LAST",
        format!("{:?}", r.as_ref().map(|r| r.n)),
    ));
    let tx_last_is_err = r.is_err();
    let r = conn
        .transaction::<_, diesel::result::Error, _>(async |tx| {
            let row = diesel::sql_query(insert(8)).get_result::<N>(tx).await?;
            diesel::sql_query("SELECT 1 AS n")
                .get_result::<N>(tx)
                .await?;
            Ok(row.n)
        })
        .await;
    seen.push(("transaction, get_result then a read", format!("{r:?}")));
    let tx_then_is_err = r.is_err();

    for (what, answer) in &seen {
        eprintln!("{what:<40} {answer}");
    }
    let stored = rows_of(&mut probe, "qa_s12b_t").await;
    eprintln!("rows stored by all of the above: {stored}");

    // the PREMISE: the two readers that drop the stream answer Ok for a write the server rolled back
    assert!(get_result_is_ok, "get_result: {seen:?}");
    assert!(optional_is_ok, "get_result.optional(): {seen:?}");
    // everything that reads to the end sees the error
    assert!(get_results_is_err, "get_results: {seen:?}");
    assert!(load_is_err, "load: {seen:?}");
    assert!(execute_is_err, "execute: {seen:?}");
    assert!(batch_is_err, "batch_execute: {seen:?}");
    assert!(tx_last_is_err, "transaction, get_result last: {seen:?}");
    assert!(
        tx_then_is_err,
        "transaction, get_result then a read: {seen:?}"
    );
    assert_eq!(stored, 0, "nothing was stored by any of them");
}

/// The fix on the real adapter, recorded before it is asserted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_insert_under_a_refused_commit() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = common::mcp_db::RealMcpFixture::connect(db.url()).await;
    let owner = McpFixture::user(&fixture).await;
    let cluster = McpFixture::cluster(&fixture, owner).await;
    let store = PgMcpStore::new(db.pool(4));
    let row = AuditRow {
        cluster_id: cluster,
        actor_id: owner,
        action: "McpCall",
        resource_type: "Cluster",
        resource_id: Some(cluster),
        status: "started",
        metadata_json: r#"{"status":"started","tool":"read_file"}"#,
        ip: None,
    };
    let mut probe = db.connection().await;
    probe
        .batch_execute(&format!(
            "{RAISE} CREATE CONSTRAINT TRIGGER qa_s12b_def AFTER INSERT ON audit_log DEFERRABLE INITIALLY DEFERRED \
             FOR EACH ROW EXECUTE FUNCTION qa_s12b_raise();"
        ))
        .await
        .expect("plant");
    let answer = store.insert_audit_row(&row).await;
    let stored = McpFixture::audit(&fixture, cluster).await.len();
    eprintln!(
        "insert_audit_row under a deferred constraint trigger: {answer:?}; rows stored: {stored}"
    );
    assert!(
        answer.is_err(),
        "answered {answer:?} for a row the server rolled back; rows stored {stored}"
    );
    assert_eq!(stored, 0);
}

fn channel(user: Uuid, kind: &str) -> NewPersonalChannel {
    NewPersonalChannel {
        id: Uuid::new_v4(),
        user_id: user,
        channel_type: kind.into(),
        config_json: r#"{"email":"qa@vezha.test"}"#.into(),
        display_name: Some("qa".into()),
        created_at: datetime::from_unix(time::OffsetDateTime::now_utc().unix_timestamp(), 0)
            .expect("an instant"),
    }
}

fn describe(result: &Result<ChannelInsert, StepError<CreateStep>>) -> String {
    match result {
        Ok(inserted) => format!("{inserted:?}"),
        Err(refused) => format!("Err({:?})", refused.step),
    }
}

/// Each column of the baseline `notification_channels` dropped in turn: the create of an Email and of a Telegram channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_create_of_a_personal_channel_on_every_table_shape_we_can_make() {
    let _ = NEEDS_DATABASE;
    let columns = [
        "config_json",
        "created_at",
        "verified",
        "display_name",
        "kind",
        "user_id",
        "type",
        "verify_failures",
        "verify_locked_until",
    ];
    let mut matrix: Vec<String> = Vec::new();
    for column in columns {
        for kind in ["Email", "Telegram"] {
            let db = FavoritesDb::create().await;
            let fixture = RealPersonalFixture::connect(db.url()).await;
            let user = fixture.user().await;
            let mut probe = db.connection().await;
            probe
                .batch_execute(&format!(
                    "ALTER TABLE notification_channels DROP COLUMN \"{column}\" CASCADE"
                ))
                .await
                .unwrap_or_else(|e| panic!("drop {column}: {e}"));
            let store = PgPersonalChannels::new(db.pool(2));
            let result = store.create_channel(&channel(user, kind), 10).await;
            let stored = rows_of(&mut probe, "notification_channels").await;
            matrix.push(format!(
                "without {column:<20} {kind:<9} -> {:<22} rows stored {stored}",
                describe(&result)
            ));
            match (&result, column) {
                (Err(refused), "config_json") => {
                    assert_eq!(refused.step, CreateStep::ConfigColumn, "{column} {kind}");
                    assert_eq!(stored, 0);
                }
                (
                    Ok(_),
                    "config_json" | "created_at" | "verified" | "display_name" | "user_id" | "type",
                ) => {
                    panic!("a table without {column} took a {kind} channel")
                }
                (Err(_), _) => {
                    assert_eq!(stored, 0, "{column} {kind}: a failed create stored a row")
                }
                (Ok(_), _) => assert_eq!(
                    stored, 1,
                    "{column} {kind}: an answered create stored nothing"
                ),
            }
        }
    }
    for line in &matrix {
        eprintln!("{line}");
    }
}

/// The typed create stores the display name (the legacy test that pinned it, in sixteen table shapes, was removed with the shapes; the port
/// contract creates every channel with `display_name: None`, so nothing else pins it at the adapter).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_display_name_is_stored_by_the_create_of_both_kinds() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let user = fixture.user().await;
    let store = PgPersonalChannels::new(db.pool(2));
    for kind in ["Email", "Telegram"] {
        let mut named = channel(user, kind);
        named.display_name = Some(format!("Night shift {kind}"));
        assert!(matches!(
            store.create_channel(&named, 10).await,
            Ok(ChannelInsert::Created)
        ));
        let found = store
            .find_channel(named.id)
            .await
            .expect("find")
            .expect("stored");
        assert_eq!(found.display_name, named.display_name, "{kind}");
        assert!(!found.verified, "{kind}: a new channel is unverified");
        let mut bare = channel(user, kind);
        bare.display_name = None;
        store.create_channel(&bare, 10).await.expect("create");
        let found = store
            .find_channel(bare.id)
            .await
            .expect("find")
            .expect("stored");
        assert_eq!(found.display_name, None, "{kind}");
    }
}

const RELEASES: [(&str, &str); 3] = [
    (
        "b16f0bdb",
        include_str!("fixtures/qa_sraw1_release_b16f0bdb.schema.txt"),
    ),
    (
        "c9a6e83e",
        include_str!("fixtures/qa_sraw1_release_c9a6e83e.schema.txt"),
    ),
    (
        "9d613421",
        include_str!("fixtures/qa_sraw1_release_9d613421.schema.txt"),
    ),
];

/// A database an OLDER release built (its schema script, as that release applied it), then the first start of this one (the migrator).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_database_of_an_older_release_is_healed_by_the_migrator_and_then_takes_a_channel() {
    let _ = NEEDS_DATABASE;
    for (release, schema) in RELEASES {
        let db = EmptyDb::create().await;
        let mut conn = db.connect().await;
        conn.batch_execute(schema)
            .await
            .unwrap_or_else(|e| panic!("{release}: {e}"));
        let config = PgConfig::new(db.url(), 2).expect("config");
        let store = PgPersonalChannels::new(PgPool::build(&config).expect("pool"));
        let user = RealPersonalFixture::connect(db.url()).await.user().await;
        let before_email = store.create_channel(&channel(user, "Email"), 10).await;
        let before_telegram = store.create_channel(&channel(user, "Telegram"), 10).await;
        let before_rows = rows_of(&mut conn, "notification_channels").await;
        eprintln!(
            "{release}: BEFORE the migrator: Email {}, Telegram {}, rows {before_rows}",
            describe(&before_email),
            describe(&before_telegram)
        );
        let outcome = migrate_up(db.url(), MigrationSet::Business, &limits())
            .await
            .unwrap_or_else(|e| panic!("{release}: the first migrated start: {e}"));
        let email = store.create_channel(&channel(user, "Email"), 10).await;
        let telegram = store.create_channel(&channel(user, "Telegram"), 10).await;
        let listed = store.list_channels(user).await;
        eprintln!(
            "{release}: AFTER the migrator ({} applied): Email {}, Telegram {}, listed {:?}",
            outcome.applied.len(),
            describe(&email),
            describe(&telegram),
            listed.as_ref().map(Vec::len)
        );
        assert!(
            matches!(email, Ok(ChannelInsert::Created)),
            "{release}: {email:?}"
        );
        assert!(
            matches!(telegram, Ok(ChannelInsert::Created)),
            "{release}: {telegram:?}"
        );
        let listed = listed.expect("list");
        assert_eq!(listed.len() as i64, before_rows + 2, "{release}");
        let again = migrate_up(db.url(), MigrationSet::Business, &limits())
            .await
            .expect("the second start");
        assert!(again.applied.is_empty(), "{release}: {again:?}");
    }
}
