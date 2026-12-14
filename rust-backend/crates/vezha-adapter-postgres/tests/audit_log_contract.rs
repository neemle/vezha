//! VEZHA-29 S-RAW-13: the contract suite of the audit log port (`vezha_application::testing::port_contract_audit_log`), the same text that
//! runs against the in-memory double in the application crate, run against the REAL adapter (`PgAuditLog`) on a database of its own (the
//! baseline schema, `common::favorites_db`). A double and an adapter that disagree on one line of it are a bug in one of them. Database
//! tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts, the ones a security control owes:
//!
//! * the stored metadata is what the OLD statement (`$6::TEXT::JSONB`) stored, for a corpus of texts (and where the typed form is
//!   stricter, it REFUSES: never another value);
//! * `created_at` is the DATABASE's clock, never a value the application sends;
//! * no row is lost or duplicated: concurrent writers on a small pool store exactly what they wrote, and a call that is DROPPED
//!   (a bound of the caller fired, the client went away) stored its row once or not at all, never twice and never a part of one;
//! * a database that cannot be reached is an `Err(Unavailable)`, never an `Ok`; a statement that fails is an `Err` and stores nothing;
//! * a failed page names the step that failed, so the route keeps the text it always had for it.
//!
//! (The text and the plans of the statements are `audit_log_plans.rs`.)
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::audit_db::RealAuditFixture;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::{Bool, Nullable, Text, Uuid as SqlUuid};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::schema::audit_log;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::RepoError;
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditWindow, PageStep};
use vezha_application::testing::{AuditFixture, port_contract_audit_log};

#[derive(QueryableByName)]
struct Flag {
    #[diesel(sql_type = Bool)]
    flag: bool,
}

#[derive(QueryableByName)]
struct Txt {
    #[diesel(sql_type = Text)]
    t: String,
}

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    n: i64,
}

async fn world(db: &FavoritesDb, pool_size: usize) -> (Arc<PgAuditLog>, RealAuditFixture) {
    let port = Arc::new(PgAuditLog::new(db.pool(pool_size)));
    let fixture = RealAuditFixture::connect(db.url()).await;
    (port, fixture)
}

fn entry(cluster: Uuid, actor: Uuid, action: &str, metadata: Option<&str>) -> AuditEntry {
    AuditEntry {
        cluster_id: cluster,
        actor_id: actor,
        action: action.to_string(),
        resource_type: "Server".to_string(),
        resource_id: None,
        metadata_json: metadata.map(str::to_string),
        ip: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_audit_log_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (port, fixture) = world(&db, 4).await;
    port_contract_audit_log(port.as_ref(), &fixture).await;
}

/// The old statement, verbatim, as test code: what the typed insert must store the same value as.
const OLD_INSERT: &str = "INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
     VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, CASE WHEN $6::TEXT IS NOT NULL THEN $6::TEXT::JSONB ELSE NULL END, $7)";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_stored_metadata_is_what_the_old_statement_stored() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (port, fixture) = world(&db, 2).await;
    let cluster = fixture.cluster().await;
    let actor = fixture.user("meta@audit.test").await;
    let mut probe: AsyncPgConnection = db.connection().await;
    // what the callers produce (serde_json's own text) and the corners of JSON text
    let corpus = [
        r#"{}"#,
        r#"{"k":"v"}"#,
        r#"{"n":[1,2,{"x":null}],"s":"é \"q\" \\ \/ \n \t","t":true,"f":false}"#,
        r#"{"user_email":"owner@example.test","service":"nginx.service"}"#,
        r#"{"big":12345678901234567890,"neg":-9223372036854775808,"u":18446744073709551615}"#,
        r#"{"f":1.50,"e":1e3,"E":1E+2,"z":0.0,"nz":-0.0,"tiny":1.5e-7}"#,
        r#"{"dup":1,"dup":2}"#,
        r#"[1,"two",{"three":3}]"#,
        r#""just a string""#,
        r#"42"#,
        r#"null"#,
        r#"{"emoji":"😀","raw":"😀 ünï"}"#,
        r#"  {"spaced" :  [ 1 , 2 ]  }  "#,
        r#"{"cmd":"ls -la \u0001\u001f","tab":"a\tb"}"#,
    ];
    // (the deep text and the number no f64 holds: the server stores them, so the typed form does too, as the old statement did)
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    let corpus: Vec<&str> = corpus
        .iter()
        .copied()
        .chain([r#"{"big":1e400,"neg":-1e-400}"#, deep.as_str()])
        .collect();
    for (n, text) in corpus.iter().enumerate() {
        let action = format!("Typed{n}");
        let mut row = entry(cluster, actor, &action, Some(text));
        row.resource_id = Some(Uuid::new_v4());
        row.ip = Some("203.0.113.9".to_string());
        port.append(&row)
            .await
            .unwrap_or_else(|e| panic!("{text}: {e}"));
        let old_action = format!("Old{n}");
        diesel::sql_query(OLD_INSERT)
            .bind::<SqlUuid, _>(cluster)
            .bind::<SqlUuid, _>(actor)
            .bind::<Text, _>(old_action.clone())
            .bind::<Text, _>("Server")
            .bind::<Nullable<SqlUuid>, _>(row.resource_id)
            .bind::<Nullable<Text>, _>(Some(text.to_string()))
            .bind::<Nullable<Text>, _>(Some("203.0.113.9".to_string()))
            .execute(&mut probe)
            .await
            .unwrap_or_else(|e| panic!("the old statement refused {text}: {e}"));
        // jsonb equality AND the text the server prints
        let same: Vec<Flag> = diesel::sql_query(
            "SELECT (a.metadata = b.metadata AND a.metadata::text = b.metadata::text AND a.ip = b.ip \
                     AND a.resource_id = b.resource_id AND a.actor_type = b.actor_type) AS flag \
             FROM audit_log a, audit_log b WHERE a.action = $1 AND b.action = $2",
        )
        .bind::<Text, _>(action.clone())
        .bind::<Text, _>(old_action.clone())
        .load(&mut probe)
        .await
        .expect("compare");
        assert!(
            same.len() == 1 && same[0].flag,
            "the typed insert stored another value than the old statement for {text}"
        );
    }
    // a NULL metadata is NULL on both sides
    port.append(&entry(cluster, actor, "TypedNull", None))
        .await
        .expect("null");
    let nulls: Vec<Count> = diesel::sql_query(
        "SELECT count(*) AS n FROM audit_log WHERE action = 'TypedNull' AND metadata IS NULL",
    )
    .load(&mut probe)
    .await
    .expect("count");
    assert_eq!(nulls[0].n, 1);
}

/// A text the server refuses is refused (an error, nothing stored) exactly as the old statement refused it: the SERVER parses the text
/// (`$6::jsonb`), so the set of refused texts is the old statement's, not a parser of the application's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_text_the_server_refuses_is_refused_and_stores_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (port, fixture) = world(&db, 2).await;
    let cluster = fixture.cluster().await;
    let actor = fixture.user("strict@audit.test").await;
    let mut probe: AsyncPgConnection = db.connection().await;
    for text in [
        "{not json",
        "",
        "{\"a\":1,}",
        "{\"a\":1} trailing",
        r#"{"nul":"\u0000"}"#, // jsonb cannot hold NUL
    ] {
        port.append(&entry(cluster, actor, "Strict", Some(text)))
            .await
            .expect_err(text);
        // and the old statement refuses the same text
        diesel::sql_query(OLD_INSERT)
            .bind::<SqlUuid, _>(cluster)
            .bind::<SqlUuid, _>(actor)
            .bind::<Text, _>("Old".to_string())
            .bind::<Text, _>("Server")
            .bind::<Nullable<SqlUuid>, _>(None::<Uuid>)
            .bind::<Nullable<Text>, _>(Some(text.to_string()))
            .bind::<Nullable<Text>, _>(None::<String>)
            .execute(&mut probe)
            .await
            .expect_err(text);
    }
    assert!(
        fixture.stored(cluster).await.is_empty(),
        "a refused text stored nothing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_row_is_stamped_by_the_database_clock() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (port, fixture) = world(&db, 2).await;
    let cluster = fixture.cluster().await;
    let actor = fixture.user("clock@audit.test").await;
    let mut probe: AsyncPgConnection = db.connection().await;
    // the test asks the server what its own clock said before and after the call, and that the stored instant is inside that interval:
    // the instant is the server's `now()` of the statement, not an instant the application sent
    let before: Vec<Txt> = diesel::sql_query("SELECT clock_timestamp()::text AS t")
        .load(&mut probe)
        .await
        .expect("before");
    port.append(&entry(cluster, actor, "Clocked", None))
        .await
        .expect("append");
    let after: Vec<Txt> = diesel::sql_query("SELECT clock_timestamp()::text AS t")
        .load(&mut probe)
        .await
        .expect("after");
    let inside: Vec<Flag> = diesel::sql_query(
        "SELECT created_at BETWEEN $1::text::timestamptz AND $2::text::timestamptz AS flag FROM audit_log WHERE action = 'Clocked'",
    )
    .bind::<Text, _>(before[0].t.clone())
    .bind::<Text, _>(after[0].t.clone())
    .load(&mut probe)
    .await
    .expect("compare");
    assert!(
        inside.len() == 1 && inside[0].flag,
        "created_at is the server's own instant of the statement"
    );
    // and a column default, not a parameter: the statement the adapter sends has no `created_at`
    let text =
        vezha_adapter_postgres::audit_log::append_statement(&entry(cluster, actor, "x", None));
    assert!(!text.contains("created_at"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_row_is_lost_or_duplicated_under_concurrent_writers_on_a_small_pool() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    // a pool of 2 (the favourites class) for 32 writers. VEZHA-29 S-RAW-13c (QF-8b of the S-RAW-13b QA): the writers QUEUE for the two
    // connections, and on a loaded host one of them waited out the production acquire bound (5 s) and got `Unavailable(pool exhausted)`,
    // which is the pool's contract and not what this test is about (no row lost or duplicated): the queue is given the time it needs.
    let mut config = db.config(2);
    config.acquire_timeout = Duration::from_secs(120);
    let port = Arc::new(PgAuditLog::new(PgPool::build(&config).expect("a pool")));
    let fixture = RealAuditFixture::connect(db.url()).await;
    let cluster = fixture.cluster().await;
    let actor = fixture.user("crowd@audit.test").await;
    let mut tasks = Vec::new();
    for writer in 0..32 {
        let port = port.clone();
        tasks.push(tokio::spawn(async move {
            for n in 0..25 {
                port.append(&entry(
                    cluster,
                    actor,
                    &format!("W{writer}-{n}"),
                    Some(&format!(r#"{{"writer":{writer},"n":{n}}}"#)),
                ))
                .await
                .expect("append");
            }
        }));
    }
    for task in tasks {
        task.await.expect("a writer");
    }
    let stored = fixture.stored(cluster).await;
    assert_eq!(stored.len(), 32 * 25, "every write is one row");
    let mut actions: Vec<_> = stored.iter().map(|r| r.action.clone()).collect();
    actions.sort();
    actions.dedup();
    assert_eq!(actions.len(), 32 * 25, "no row is duplicated");
    let page = port
        .page(cluster, &AuditWindow::default(), 1, 0)
        .await
        .expect("page");
    assert_eq!(page.total, 800);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_dropped_call_stores_its_row_once_or_not_at_all() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (port, fixture) = world(&db, 2).await;
    let cluster = fixture.cluster().await;
    let actor = fixture.user("drop@audit.test").await;
    // 300 calls, each cut off after a different, tiny time: the future is dropped wherever it stands (waiting for a connection,
    // mid-statement)
    let mut tasks = Vec::new();
    for n in 0..300u64 {
        let port = port.clone();
        tasks.push(tokio::spawn(async move {
            let row = entry(cluster, actor, &format!("D{n}"), Some(r#"{"k":1}"#));
            let call = port.append(&row);
            let _ = tokio::time::timeout(Duration::from_micros(50 * (n % 40)), call).await;
        }));
    }
    for task in tasks {
        task.await.expect("a call");
    }
    // let anything still in flight on the server finish
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stored = fixture.stored(cluster).await;
    let mut actions: Vec<_> = stored.iter().map(|r| r.action.clone()).collect();
    let total = actions.len();
    actions.sort();
    actions.dedup();
    assert_eq!(actions.len(), total, "no row was stored twice");
    assert!(total <= 300);
    // and the pool is usable and holds no half-finished work afterwards
    port.append(&entry(cluster, actor, "After", None))
        .await
        .expect("the pool survived the dropped calls");
    assert!(
        stored.iter().all(|r| r
            .metadata
            .as_deref()
            .map(vezha_application::testing::compact)
            == Some(r#"{"k":1}"#.to_string())),
        "every stored row is a whole row"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_database_that_cannot_be_reached_is_an_unavailable_error_never_an_ok() {
    let _ = NEEDS_DATABASE;
    // a pool on a port nobody listens on
    let dead = PgPool::build(&common::config(
        "postgres://postgres@127.0.0.1:1/postgres",
        2,
    ))
    .expect("a lazy pool");
    let port = PgAuditLog::new(dead);
    let error = port
        .append(&entry(Uuid::new_v4(), Uuid::new_v4(), "Lost", None))
        .await
        .expect_err("nothing could be written");
    assert!(error.is_unavailable(), "{error:?}");
    let failure = port
        .page(Uuid::new_v4(), &AuditWindow::default(), 10, 0)
        .await
        .expect_err("nothing could be read");
    assert_eq!(failure.step, PageStep::Connect);
    assert!(failure.error.is_unavailable(), "{failure:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_page_names_the_step_that_failed() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (port, fixture) = world(&db, 2).await;
    let cluster = fixture.cluster().await;
    let actor = fixture.user("steps@audit.test").await;
    port.append(&entry(cluster, actor, "One", None))
        .await
        .expect("append");
    let mut conn: AsyncPgConnection = db.connection().await;
    // a column of the rows statement only
    conn.batch_execute("ALTER TABLE audit_log RENAME COLUMN ip TO qa_ip")
        .await
        .expect("rename");
    let failure = port
        .page(cluster, &AuditWindow::default(), 10, 0)
        .await
        .expect_err("the rows statement reads ip");
    assert_eq!(failure.step, PageStep::Rows, "{failure:?}");
    conn.batch_execute("ALTER TABLE audit_log RENAME COLUMN qa_ip TO ip")
        .await
        .expect("rename back");
    // a column of the count
    conn.batch_execute("ALTER TABLE audit_log RENAME COLUMN cluster_id TO qa_cluster")
        .await
        .expect("rename");
    let failure = port
        .page(cluster, &AuditWindow::default(), 10, 0)
        .await
        .expect_err("the count reads cluster_id");
    assert_eq!(failure.step, PageStep::Count, "{failure:?}");
    assert!(
        !matches!(failure.error, RepoError::Unavailable(_)),
        "{failure:?}"
    );
    conn.batch_execute("ALTER TABLE audit_log RENAME COLUMN qa_cluster TO cluster_id")
        .await
        .expect("rename back");
    let _ = audit_log::table;
    let ok = port
        .page(cluster, &AuditWindow::default(), 10, 0)
        .await
        .expect("repaired");
    assert_eq!(ok.total, 1);
}
