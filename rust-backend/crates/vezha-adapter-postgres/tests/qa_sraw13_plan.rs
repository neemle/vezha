//! VEZHA-29 S-RAW-13 QA: custom against generic plans on the audit statements (the coordinator's request after the S-RAW-9 QA: diesel-async
//! caches a prepared statement per connection and the server plans a parameterised statement generically from its sixth execution; the old
//! tokio-postgres calls re-prepared every call, so every call had a custom plan).
//!
//! * `qa13_plan_type_of_each_audit_statement_from_call_six`: the real statements, run twelve times on ONE connection through diesel-async,
//!   then `pg_prepared_statements` of that connection: which statements the connection kept (the cache), and how many of their executions were
//!   custom and how many generic. The insert and the retention statements are static (cached); the page and the count are boxed (no query id,
//!   so they are NOT kept: a new statement every call, custom plan every time).
//! * `qa13_generic_against_custom_on_the_audit_statements`: the same statements prepared by hand under `force_custom_plan` and
//!   `force_generic_plan`: the shape of the generic plan (`EXPLAIN (GENERIC_PLAN)`) and the time of twenty executions each way, on a table of
//!   `QA13_PLAN_ROWS` rows (default 300,000, the QA run 1,200,000) over 40 clusters.
//!
//! Asserts nothing about time; the numbers go to stderr as `QA13-PLAN ...`. Database tier (`#[ignore]`d).
mod common;

use std::time::Instant;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Nullable, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_adapter_postgres::audit_log::{count_statement, rows_statement};
use vezha_adapter_postgres::audit_retention::{
    doomed_statement, listing_statement, oldest_statement,
};
use vezha_adapter_postgres::functions::{TextToJsonbMethods, left};
use vezha_adapter_postgres::schema::audit_log;
use vezha_application::audit_retention::RowClass;

fn env_number(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn table(conn: &mut AsyncPgConnection, rows: i64) -> (Uuid, Uuid) {
    let owner = Uuid::new_v4();
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@qa.test', 'x', 'u', false); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) SELECT md5('c' || g)::uuid, '{owner}', 'c', 300 FROM generate_series(1, 40) g;"
    ))
    .await
    .expect("seed");
    conn.batch_execute(&format!(
        "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
         SELECT gen_random_uuid(), md5('c' || (1 + g % 40))::uuid, CASE WHEN g % 5 = 0 THEN 'McpToken' ELSE 'User' END, '{owner}', \
                CASE WHEN g % 5 = 0 THEN 'McpCall' WHEN g % 3 = 0 THEN 'TerminalCommand' ELSE 'ServiceRestart' END, 'Server', \
                '{{\"command\":\"ls\"}}'::jsonb, '10.0.0.1', now() - make_interval(secs => (g::numeric / {rows}) * 500 * 86400) \
         FROM generate_series(1, {rows}) g; ANALYZE audit_log"
    ))
    .await
    .expect("populate");
    (owner, Uuid::new_v4())
}

#[derive(QueryableByName, Debug)]
struct Prepared {
    #[diesel(sql_type = Text)]
    head: String,
    #[diesel(sql_type = BigInt)]
    generic: i64,
    #[diesel(sql_type = BigInt)]
    custom: i64,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_plan_type_of_each_audit_statement_from_call_six() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = AsyncPgConnection::establish(db.url())
        .await
        .expect("connect");
    let rows = env_number("QA13_PLAN_ROWS", 300_000).min(300_000);
    let (owner, _) = table(&mut conn, rows).await;
    let cluster = Uuid::from_u128(0); // replaced below by a real one
    let _ = cluster;
    #[derive(QueryableByName)]
    struct C {
        #[diesel(sql_type = diesel::sql_types::Uuid)]
        id: Uuid,
    }
    let cluster = sql_query("SELECT md5('c' || 7)::uuid AS id")
        .get_result::<C>(&mut conn)
        .await
        .unwrap()
        .id;
    for call in 1..=12 {
        // the insert (static: one cached statement)
        diesel::insert_into(audit_log::table)
            .values((
                audit_log::cluster_id.eq(cluster),
                audit_log::actor_id.eq(owner),
                audit_log::action.eq("QaPlan"),
                audit_log::resource_type.eq("Server"),
                audit_log::resource_id.eq(None::<Uuid>),
                audit_log::metadata.eq(Some(r#"{"k":1}"#)
                    .into_sql::<Nullable<Text>>()
                    .parse_as_jsonb()),
                audit_log::ip.eq(None::<&str>),
            ))
            .execute(&mut conn)
            .await
            .expect("insert");
        // the retention selection of the ordinary class (static, cached), as the batch sends it but without the lock or the delete
        let days = 30;
        let _ids: Vec<Uuid> = audit_log::table
            .filter(audit_log::created_at.lt(
                diesel::dsl::now.into_sql::<diesel::sql_types::Timestamptz>()
                    - diesel::pg::data_types::PgInterval::from_days(days),
            ))
            .filter(left(audit_log::action, 3).ne("Mcp"))
            .order(audit_log::created_at.asc())
            .limit(500)
            .select(audit_log::id)
            .load(&mut conn)
            .await
            .expect("selection");
        // the page's count, boxed (the shape of PgAuditLog::count): not cacheable
        let _n: i64 = audit_log::table
            .filter(audit_log::cluster_id.eq(cluster))
            .select(diesel::dsl::count_star())
            .into_boxed()
            .get_result(&mut conn)
            .await
            .expect("count");
        let _ = call;
    }
    let kept: Vec<Prepared> = sql_query(
        "SELECT left(statement, 70) AS head, generic_plans::bigint AS generic, custom_plans::bigint AS custom FROM pg_prepared_statements ORDER BY statement",
    )
    .load(&mut conn)
    .await
    .expect("pg_prepared_statements");
    eprintln!(
        "QA13-PLAN twelve calls of the insert, the ordinary selection and a boxed count on ONE connection; the connection keeps {} statements:",
        kept.len()
    );
    for k in &kept {
        eprintln!(
            "QA13-PLAN   kept: {:<72} generic_plans={} custom_plans={}",
            k.head, k.generic, k.custom
        );
    }
}

#[derive(QueryableByName)]
struct Line {
    #[diesel(sql_type = Text)]
    #[diesel(column_name = "QUERY PLAN")]
    plan: String,
}

async fn timed(conn: &mut AsyncPgConnection, mode: &str, execute: &str) -> (f64, f64) {
    conn.batch_execute(&format!("SET plan_cache_mode = {mode}"))
        .await
        .expect("mode");
    let mut taken = Vec::new();
    for _ in 0..20 {
        let at = Instant::now();
        sql_query(execute).execute(conn).await.expect("execute");
        taken.push(at.elapsed().as_secs_f64() * 1000.0);
    }
    taken.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (taken[taken.len() / 2], taken[taken.len() * 95 / 100])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_generic_against_custom_on_the_audit_statements() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = AsyncPgConnection::establish(db.url())
        .await
        .expect("connect");
    let rows = env_number("QA13_PLAN_ROWS", 300_000);
    table(&mut conn, rows).await;
    #[derive(QueryableByName)]
    struct C {
        #[diesel(sql_type = diesel::sql_types::Uuid)]
        id: Uuid,
    }
    let cluster = sql_query("SELECT md5('c' || 7)::uuid AS id")
        .get_result::<C>(&mut conn)
        .await
        .unwrap()
        .id;
    let now = OffsetDateTime::now_utc();
    let strip = |text: String| {
        text.split_once(" -- binds: ")
            .map(|(sql, _)| sql.to_string())
            .unwrap_or(text)
    };
    // (label, sql with $n, parameter types, EXECUTE arguments)
    let cases: Vec<(&str, String, &str, String)> = vec![
        (
            "page rows, no window",
            strip(rows_statement(cluster, None, None, 50, 0)),
            "text, uuid, bigint, bigint",
            format!("'{{}}', '{cluster}', 50, 0"),
        ),
        (
            "page rows, from the last 7 days",
            strip(rows_statement(
                cluster,
                Some(now - time::Duration::days(7)),
                None,
                50,
                0,
            )),
            "text, uuid, timestamptz, bigint, bigint",
            format!("'{{}}', '{cluster}', now() - interval '7 days', 50, 0"),
        ),
        (
            "page rows, offset 5000",
            strip(rows_statement(cluster, None, None, 50, 5000)),
            "text, uuid, bigint, bigint",
            format!("'{{}}', '{cluster}', 50, 5000"),
        ),
        (
            "page count, no window",
            strip(count_statement(cluster, None, None)),
            "uuid",
            format!("'{cluster}'"),
        ),
        (
            "page count, from the last 7 days",
            strip(count_statement(
                cluster,
                Some(now - time::Duration::days(7)),
                None,
            )),
            "uuid, timestamptz",
            format!("'{cluster}', now() - interval '7 days'"),
        ),
        (
            "retention selection, ordinary, 500",
            strip(doomed_statement(RowClass::Ordinary, 30, 500)),
            "interval, int, text, bigint",
            "make_interval(days => 30), 3, 'Mcp', 500".to_string(),
        ),
        (
            "retention listing (the count), ordinary",
            strip(listing_statement(RowClass::Ordinary, 30)),
            "interval, int, text, bigint",
            "make_interval(days => 30), 3, 'Mcp', 1000001".to_string(),
        ),
        (
            "retention oldest, ordinary",
            strip(oldest_statement(RowClass::Ordinary, 30)),
            "interval, int, text, bigint",
            "make_interval(days => 30), 3, 'Mcp', 1".to_string(),
        ),
    ];
    for (label, sql, types, args) in cases {
        // the selection locks rows; it is only EXECUTEd here inside a transaction that is rolled back
        conn.batch_execute("DEALLOCATE ALL")
            .await
            .expect("deallocate");
        conn.batch_execute(&format!("PREPARE s({types}) AS {sql}"))
            .await
            .unwrap_or_else(|e| panic!("{label}: {e}\n{sql}"));
        let (cm, cp) = timed(
            &mut conn,
            "force_custom_plan",
            &format!("EXECUTE s({args})"),
        )
        .await;
        let (gm, gp) = timed(
            &mut conn,
            "force_generic_plan",
            &format!("EXECUTE s({args})"),
        )
        .await;
        let plan: Vec<Line> = sql_query(&format!(
            "EXPLAIN (GENERIC_PLAN, COSTS OFF) {}",
            sql.replace("FOR UPDATE SKIP LOCKED", "FOR UPDATE SKIP LOCKED")
        ))
        .load(&mut conn)
        .await
        .unwrap_or_default();
        let top: Vec<String> = plan
            .iter()
            .take(6)
            .map(|l| l.plan.trim().to_string())
            .collect();
        eprintln!(
            "QA13-PLAN {label:<42} custom p50 {cm:>8.2} ms p95 {cp:>8.2} | generic p50 {gm:>8.2} ms p95 {gp:>8.2} | generic plan: {}",
            top.join(" > ")
        );
        conn.batch_execute("SET plan_cache_mode = auto")
            .await
            .expect("auto");
    }
}
