//! VEZHA-29 S-RAW-7, plan 4.2 item 3 and D9: the QUERY PLANS of the two HOT statements of the agent side, the typed DSL's text against the text
//! the backend sent before the move (`grpc_modes/agent_frames.rs:410` and `grpc_modes/policy.rs:152`, copied here as constants), on a
//! database that looks like production: 3,000 clusters of 4 servers (12,000 servers), an owner account each, `ANALYZE`d.
//! `EXPLAIN (FORMAT JSON, COSTS OFF)` runs on EXACTLY the statement the adapter sends (`touch_statement` / `policy_row_statement` render the same
//! builders as the call, binds written in); the read is also run with `ANALYZE, BUFFERS` and the blocks are compared. A plan is compared by its SHAPE:
//! the node types, the indexes read, whether a table is scanned. The statements that are not compared here: the licence facts (the access
//! repository's own statement, compared in PG2c-2, the same function), the bootstrap token take (a primary-key delete), the pin (a primary-key
//! update). Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::prelude::*;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use uuid::Uuid;
use vezha_adapter_postgres::schema::{app_users, clusters, servers};
use vezha_adapter_postgres::{policy_row_statement, touch_statement};

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

/// `$n` of a statement filled with the bound values `debug_query` lists: a uuid.
fn inline(statement: &str) -> String {
    let (sql, binds) = statement
        .split_once(" -- binds: ")
        .expect("a statement with its binds");
    let binds = binds
        .trim()
        .strip_prefix('[')
        .and_then(|b| b.strip_suffix(']'))
        .expect("a list of binds");
    let mut out = sql.to_string();
    for (at, bind) in binds
        .split(", ")
        .enumerate()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        // a text bind is shown quoted (`""`), a uuid as its text
        let literal = if let Some(text) = bind.strip_prefix('"').and_then(|b| b.strip_suffix('"')) {
            format!("'{text}'::text")
        } else {
            assert!(bind.len() == 36, "a uuid bind: {bind}");
            format!("'{bind}'::uuid")
        };
        out = out.replace(&format!("${}", at + 1), &literal);
    }
    out
}

#[derive(Debug)]
struct Plan {
    nodes: Vec<String>,
    indexes: Vec<String>,
    sequential: Vec<String>,
    blocks: u64,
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

const EXPLAIN_FUNCTION: &str = "CREATE FUNCTION explain_json(q text, run_it boolean) RETURNS text LANGUAGE plpgsql AS $f$ \
    DECLARE r json; BEGIN EXECUTE CASE WHEN run_it THEN 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' ELSE 'EXPLAIN (COSTS OFF, FORMAT JSON) ' END || q INTO r; RETURN r::text; END $f$";

async fn explain(conn: &mut AsyncPgConnection, sql: &str, analyse: bool) -> Plan {
    let escaped = sql.replace('\'', "''");
    let json = text(
        conn,
        &format!("SELECT explain_json('{escaped}', {analyse}) AS text"),
    )
    .await;
    let parsed: Value = serde_json::from_str(&json).expect("a JSON plan");
    let top = &parsed[0];
    let mut plan = Plan {
        nodes: Vec::new(),
        indexes: Vec::new(),
        sequential: Vec::new(),
        blocks: top["Plan"]["Shared Hit Blocks"].as_u64().unwrap_or(0)
            + top["Plan"]["Shared Read Blocks"].as_u64().unwrap_or(0),
    };
    walk(&top["Plan"], &mut plan);
    plan.indexes.sort();
    plan
}

/// `agent_frames.rs:410` before the move.
const OLD_TOUCH: &str = "UPDATE servers SET last_seen_at = NOW() WHERE id = '{id}'::uuid";

/// `policy.rs:152` before the move (the owner-standing columns spliced in).
const OLD_POLICY: &str = "SELECT s.cluster_id, s.platform_paused, COALESCE(s.pinned_ip, '') AS pinned_ip, s.ip_stick_mode, s.ingest_mode, c.owner_id, \
     c.enabled_collectors_json, u.id AS owner_row_id, u.blocked_at AS owner_blocked_at, u.deleted_at AS owner_deleted_at, \
     u.platform_paused AS owner_platform_paused, u.is_admin AS owner_is_admin \
     FROM servers s JOIN clusters c ON c.id = s.cluster_id LEFT JOIN app_users u ON u.id = c.owner_id WHERE s.id = '{id}'::uuid";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_hot_statements_of_the_agent_side_have_the_plans_of_the_old_text() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    // 3,000 owners and clusters, 4 servers each
    let owners: Vec<Uuid> = (0..3000).map(|_| Uuid::new_v4()).collect();
    for chunk in owners.chunks(1000) {
        let rows: Vec<_> = chunk
            .iter()
            .map(|id| {
                (
                    app_users::id.eq(*id),
                    app_users::email.eq(format!("{id}@plans.test")),
                    app_users::password.eq("x"),
                    app_users::name.eq("plans"),
                )
            })
            .collect();
        diesel::insert_into(app_users::table)
            .values(&rows)
            .execute(&mut conn)
            .await
            .expect("accounts");
    }
    let cluster_ids: Vec<Uuid> = (0..3000).map(|_| Uuid::new_v4()).collect();
    for chunk in cluster_ids
        .iter()
        .zip(&owners)
        .collect::<Vec<_>>()
        .chunks(1000)
    {
        let rows: Vec<_> = chunk
            .iter()
            .map(|(cluster, owner)| {
                (
                    clusters::id.eq(**cluster),
                    clusters::owner_id.eq(**owner),
                    clusters::name.eq("plans"),
                    clusters::offline_threshold_seconds.eq(60),
                )
            })
            .collect();
        diesel::insert_into(clusters::table)
            .values(&rows)
            .execute(&mut conn)
            .await
            .expect("clusters");
    }
    let mut server_ids = Vec::new();
    for chunk in cluster_ids.chunks(500) {
        let rows: Vec<_> = chunk
            .iter()
            .flat_map(|cluster| (0..4).map(move |n| (*cluster, n)))
            .map(|(cluster, n)| {
                let id = Uuid::new_v4();
                (
                    id,
                    (
                        servers::id.eq(id),
                        servers::cluster_id.eq(cluster),
                        servers::name.eq(format!("plans-{n}")),
                    ),
                )
            })
            .collect();
        server_ids.extend(rows.iter().map(|(id, _)| *id));
        let values: Vec<_> = rows.into_iter().map(|(_, row)| row).collect();
        diesel::insert_into(servers::table)
            .values(&values)
            .execute(&mut conn)
            .await
            .expect("servers");
    }
    conn.batch_execute("ANALYZE").await.expect("analyze");
    conn.batch_execute(EXPLAIN_FUNCTION)
        .await
        .expect("the explain helper");

    let server = server_ids[server_ids.len() / 2];
    // the policy read: the same plan, the same blocks
    let old = explain(
        &mut conn,
        &OLD_POLICY.replace("{id}", &server.to_string()),
        true,
    )
    .await;
    let new = explain(&mut conn, &inline(&policy_row_statement(server)), true).await;
    eprintln!("policy row: old {old:?}\n            new {new:?}");
    assert_eq!(
        new.indexes, old.indexes,
        "the policy read reads the indexes the old text read"
    );
    assert_eq!(
        new.sequential, old.sequential,
        "the policy read scans what the old text scanned (nothing)"
    );
    assert!(old.sequential.is_empty(), "a keyed read scans no table");
    assert!(
        new.blocks <= old.blocks + old.blocks / 10 + 1,
        "the policy read touches no more blocks than the old text: {} against {}",
        new.blocks,
        old.blocks
    );

    // the refresh: a keyed update, the same plan (a write: planned, not executed)
    let old = explain(
        &mut conn,
        &OLD_TOUCH.replace("{id}", &server.to_string()),
        false,
    )
    .await;
    let new = explain(&mut conn, &inline(&touch_statement(server)), false).await;
    eprintln!("last_seen update: old {old:?}\n                  new {new:?}");
    assert_eq!(
        new.nodes, old.nodes,
        "the refresh has the plan shape of the old text"
    );
    assert_eq!(new.indexes, old.indexes);
    assert!(new.sequential.is_empty(), "the refresh scans no table");
    assert_eq!(
        new.indexes,
        vec!["servers_pkey".to_string()],
        "by the primary key"
    );
}
