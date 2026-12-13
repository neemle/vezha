//! VEZHA-29 S-RAW-2b (the QA finding QF-1 of S-RAW-2): the three declarations of `COALESCE` of `src/functions.rs` against a real server,
//! over nullable columns of the real `servers` table: the plain type for a plain fallback, the nullable type for a nullable one, the
//! three-argument form. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;
use vezha_adapter_postgres::functions::{coalesce, coalesce_nullable, coalesce3};
use vezha_adapter_postgres::schema::{app_users, clusters, servers};

async fn seed_server(
    conn: &mut AsyncPgConnection,
    cluster: Uuid,
    alias: Option<&str>,
    hostname: Option<&str>,
) -> Uuid {
    let id = Uuid::new_v4();
    diesel::insert_into(servers::table)
        .values((
            servers::id.eq(id),
            servers::cluster_id.eq(cluster),
            servers::name.eq("s"),
            servers::alias.eq(alias),
            servers::hostname.eq(hostname),
        ))
        .execute(conn)
        .await
        .unwrap();
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn coalesce_reads_as_the_type_its_declaration_promises() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (user, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    diesel::insert_into(app_users::table)
        .values((
            app_users::id.eq(user),
            app_users::email.eq("coalesce@example.test"),
            app_users::password.eq("x"),
            app_users::name.eq("coalesce"),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::insert_into(clusters::table)
        .values((
            clusters::id.eq(cluster),
            clusters::owner_id.eq(user),
            clusters::name.eq("coalesce"),
            clusters::offline_threshold_seconds.eq(120),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let neither = seed_server(&mut conn, cluster, None, None).await;
    let host_only = seed_server(&mut conn, cluster, None, Some("host")).await;
    let both = seed_server(&mut conn, cluster, Some("alias"), Some("host")).await;

    // the plain fallback: a plain `String`, never an `Option`
    let a: String = servers::table
        .find(neither)
        .select(coalesce(servers::alias, "none"))
        .get_result(&mut conn)
        .await
        .unwrap();
    let b: String = servers::table
        .find(both)
        .select(coalesce(servers::alias, "none"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!((a.as_str(), b.as_str()), ("none", "alias"));

    // a plain column read through `.nullable()` with a plain fallback
    let paused: bool = servers::table
        .find(neither)
        .select(coalesce(servers::platform_paused.nullable(), false))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(!paused);

    // the nullable fallback: the result stays an `Option`, NULL when both are NULL
    let mut got: Vec<Option<String>> = Vec::new();
    for id in [neither, host_only, both] {
        got.push(
            servers::table
                .find(id)
                .select(coalesce_nullable(servers::alias, servers::hostname))
                .get_result(&mut conn)
                .await
                .unwrap(),
        );
    }
    assert_eq!(
        got,
        vec![None, Some("host".to_string()), Some("alias".to_string())]
    );

    // three arguments: the first that is not NULL, the plain last one when there is none
    let mut got: Vec<String> = Vec::new();
    for id in [neither, host_only, both] {
        got.push(
            servers::table
                .find(id)
                .select(coalesce3(servers::alias, servers::hostname, "none"))
                .get_result(&mut conn)
                .await
                .unwrap(),
        );
    }
    assert_eq!(got, vec!["none", "host", "alias"]);
}
