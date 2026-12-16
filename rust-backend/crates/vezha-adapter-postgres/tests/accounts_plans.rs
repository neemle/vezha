//! VEZHA-29 S-RAW-11: the QUERY PLANS of the two statements of EVERY authenticated request (`Accounts::by_email`, the first statement of
//! `ensure_oidc_user_db`, and `by_id`) and of the licence assignment list, the typed DSL's text against the text the backend sent before the
//! move (`http/auth_support.rs` and `http/licences.rs` of `6627b51f`, copied here as constants), on a table that looks like production: 150,000
//! accounts, 12,000 clusters, 300,000 assignments. `EXPLAIN (ANALYZE, BUFFERS)` runs on EXACTLY the statement the repository sends (the
//! adapter's `*_statement` functions render the same builders' text and binds).
//!
//! The acceptance is D9 of the raw-SQL plan: NO plan regression (the same index, no sequential scan of a table the old plan did not scan, a
//! number of blocks that does not depend on the size of the table); the latencies are the lab of `qa_sraw11_lab_tests` in the backend. The
//! numbers go to the record (`rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-11`). Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use uuid::Uuid;
use vezha_adapter_postgres::{assignments_statement, by_email_statement, by_id_statement};

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

/// `$n` of a statement filled with the bound values `debug_query` lists (`SELECT .. -- binds: [a, b]`): a uuid, a text or a number.
fn inline(statement: &str) -> String {
    let (sql, binds) = statement
        .split_once(" -- binds: ")
        .expect("a statement with its binds");
    let binds = binds
        .trim()
        .strip_prefix('[')
        .and_then(|b| b.strip_suffix(']'))
        .expect("a list of binds");
    let binds: Vec<String> = binds
        .split(", ")
        .filter(|b| !b.is_empty())
        .map(|b| {
            let b = b.trim();
            if b.len() == 36 && b.matches('-').count() == 4 {
                format!("'{b}'::uuid")
            } else if let Some(text) = b.strip_prefix('"').and_then(|b| b.strip_suffix('"')) {
                format!("'{text}'")
            } else {
                assert!(
                    b.parse::<i64>().is_ok(),
                    "a bound value that is neither a uuid, a text nor a number: {b}"
                );
                b.to_string()
            }
        })
        .collect();
    let mut out = sql.to_string();
    for (at, value) in binds.iter().enumerate().rev() {
        out = out.replace(&format!("${}", at + 1), value);
    }
    assert!(!out.contains('$'), "an unbound placeholder is left: {out}");
    out
}

#[derive(Debug)]
struct Plan {
    sequential: Vec<String>,
    indexes: Vec<String>,
    nodes: Vec<String>,
    blocks: u64,
    millis: f64,
    text: String,
}

fn walk(node: &Value, plan: &mut Plan) {
    if let Some(kind) = node["Node Type"].as_str() {
        plan.nodes.push(kind.to_string());
    }
    if node["Node Type"] == "Seq Scan"
        && let Some(relation) = node["Relation Name"].as_str()
    {
        plan.sequential.push(relation.to_string());
    }
    if let Some(index) = node["Index Name"].as_str() {
        plan.indexes.push(index.to_string());
    }
    if let Some(children) = node["Plans"].as_array() {
        for child in children {
            walk(child, plan);
        }
    }
}

const EXPLAIN_FUNCTION: &str = "CREATE FUNCTION explain_json(q text) RETURNS text LANGUAGE plpgsql AS $f$ \
    DECLARE r json; BEGIN EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || q INTO r; RETURN r::text; END $f$";

async fn explain(conn: &mut AsyncPgConnection, sql: &str) -> Plan {
    let escaped = sql.replace('\'', "''");
    let json = text(conn, &format!("SELECT explain_json('{escaped}') AS text")).await;
    let parsed: Value = serde_json::from_str(&json).expect("a JSON plan");
    let top = &parsed[0];
    let mut plan = Plan {
        sequential: Vec::new(),
        indexes: Vec::new(),
        nodes: Vec::new(),
        blocks: top["Plan"]["Shared Hit Blocks"].as_u64().unwrap_or(0)
            + top["Plan"]["Shared Read Blocks"].as_u64().unwrap_or(0),
        millis: top["Execution Time"].as_f64().unwrap_or(f64::MAX),
        text: json,
    };
    walk(&top["Plan"], &mut plan);
    plan.indexes.sort();
    plan.indexes.dedup();
    plan.sequential.sort();
    plan.sequential.dedup();
    plan
}

/// The statements as the backend sent them before the move (`http/auth_support.rs`, `6627b51f`), the parameter inlined as the custom plan the
/// pools' `plan_cache_mode = force_custom_plan` (S-RAW-2c) plans it with.
fn old_by_email(email: &str) -> String {
    format!(
        "SELECT id, email, password, name, is_admin, created_at, license_level, license_expires_at, platform_paused, ip_mismatch_policy, \
         blocked_at, deleted_at FROM app_users WHERE email = '{email}'"
    )
}

fn old_by_id(id: Uuid) -> String {
    format!(
        "SELECT id, email, password, name, is_admin, created_at, license_level, license_expires_at, platform_paused, ip_mismatch_policy, \
         blocked_at, deleted_at FROM app_users WHERE id = '{id}'::uuid"
    )
}

fn old_assignments(server: Uuid) -> String {
    format!(
        "SELECT sla.id, sla.server_id, sla.license_id, sla.activates_at, sla.deactivated_at, \
         (sla.deactivated_at IS NULL AND sla.activates_at > CURRENT_DATE) AS is_pending_today, l.level, l.duration_months, l.end_date \
         FROM server_license_assignments sla JOIN licenses l ON l.id = sla.license_id WHERE sla.server_id = '{server}'::uuid \
         ORDER BY sla.activates_at DESC"
    )
}

async fn seed(conn: &mut AsyncPgConnection) {
    let sql = format!(
        "{EXPLAIN_FUNCTION};
         INSERT INTO app_users (id, email, password, name) SELECT md5('u' || n)::uuid, 'user' || n || '@plans.test', 'x', 'u' FROM generate_series(0, 149999) n;
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds)
              SELECT md5('c' || n)::uuid, md5('u' || n)::uuid, 'c' || n, 60 FROM generate_series(0, 11999) n;
         INSERT INTO servers (id, cluster_id, name) SELECT md5('s' || n)::uuid, md5('c' || (n % 12000))::uuid, 's' || n FROM generate_series(0, 59999) n;
         INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
              SELECT md5('l' || n)::uuid, md5('u' || (n % 150000))::uuid, 'Total', CURRENT_DATE - 100, 12, CURRENT_DATE + 265, md5('u' || 0)::uuid FROM generate_series(0, 299999) n;
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at)
              SELECT md5('a' || n)::uuid, md5('s' || (n % 60000))::uuid, md5('l' || n)::uuid, CURRENT_DATE - (n % 400), CASE WHEN n % 5 = 0 THEN NULL ELSE CURRENT_DATE - (n % 300) END
                FROM generate_series(0, 299999) n;
         ANALYZE;"
    );
    conn.batch_execute(&sql).await.expect("the seed");
}

fn uuid_of(text: &str) -> Uuid {
    format!(
        "{}-{}-{}-{}-{}",
        &text[0..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..32]
    )
    .parse()
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_statements_of_every_request_use_the_indexes_the_old_statements_used() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    seed(&mut conn).await;
    conn.batch_execute("SET plan_cache_mode = force_custom_plan")
        .await
        .unwrap();

    // ---- by e-mail and by id: the statements of EVERY authenticated request (HOT) ----
    for n in [0_u32, 77_777, 149_999] {
        let email = format!("user{n}@plans.test");
        let new_sql = inline(&by_email_statement(&email));
        let (new, old) = (
            explain(&mut conn, &new_sql).await,
            explain(&mut conn, &old_by_email(&email)).await,
        );
        eprintln!(
            "by_email {n}: old {:?} {} blocks {:.3} ms | new {:?} {} blocks {:.3} ms",
            old.nodes, old.blocks, old.millis, new.nodes, new.blocks, new.millis
        );
        assert_eq!(new.indexes, old.indexes, "the same index: {}", new.text);
        assert!(!old.indexes.is_empty(), "the old plan reads an index");
        assert!(
            new.sequential.is_empty(),
            "no sequential scan: {}",
            new.text
        );
        assert!(
            new.blocks <= old.blocks + 1,
            "blocks {} vs {}",
            new.blocks,
            old.blocks
        );
        // the new plan is the old one under a Limit node (`LIMIT 1` on a unique index: the scan stops at the row it finds, as it did)
        let without_limit: Vec<&String> = new.nodes.iter().filter(|n| *n != "Limit").collect();
        assert_eq!(
            without_limit,
            old.nodes.iter().collect::<Vec<_>>(),
            "the plan is the old one (the Limit node aside): {}",
            new.text
        );

        let id = uuid_of(&text(&mut conn, &format!("SELECT md5('u' || {n}) AS text")).await);
        let new_sql = inline(&by_id_statement(id));
        let (new, old) = (
            explain(&mut conn, &new_sql).await,
            explain(&mut conn, &old_by_id(id)).await,
        );
        eprintln!(
            "by_id {n}: old {:?} {} blocks {:.3} ms | new {:?} {} blocks {:.3} ms",
            old.nodes, old.blocks, old.millis, new.nodes, new.blocks, new.millis
        );
        assert_eq!(new.indexes, old.indexes, "the same index: {}", new.text);
        assert!(
            new.sequential.is_empty(),
            "no sequential scan: {}",
            new.text
        );
        assert!(new.blocks <= old.blocks + 1);
    }
    // an e-mail that is not there: the same plan, no row
    let (new, old) = (
        explain(&mut conn, &inline(&by_email_statement("nobody@plans.test"))).await,
        explain(&mut conn, &old_by_email("nobody@plans.test")).await,
    );
    assert_eq!(new.indexes, old.indexes);
    assert!(new.sequential.is_empty());

    // ---- the assignment list of a server ----
    for n in [3_u32, 31_337, 59_999] {
        let server = uuid_of(&text(&mut conn, &format!("SELECT md5('s' || {n}) AS text")).await);
        let new_sql = inline(&assignments_statement(server));
        let (new, old) = (
            explain(&mut conn, &new_sql).await,
            explain(&mut conn, &old_assignments(server)).await,
        );
        eprintln!(
            "assignments {n}: old {:?} {:?} {} blocks {:.3} ms | new {:?} {:?} {} blocks {:.3} ms",
            old.indexes,
            old.nodes,
            old.blocks,
            old.millis,
            new.indexes,
            new.nodes,
            new.blocks,
            new.millis
        );
        assert_eq!(
            new.sequential, old.sequential,
            "no new sequential scan: {}",
            new.text
        );
        assert_eq!(new.indexes, old.indexes, "the same indexes: {}", new.text);
        assert!(
            new.blocks <= old.blocks + 2,
            "blocks {} vs {}",
            new.blocks,
            old.blocks
        );
    }
}
