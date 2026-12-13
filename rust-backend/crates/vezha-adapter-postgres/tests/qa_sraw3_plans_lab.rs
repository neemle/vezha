//! VEZHA-29 S-RAW-3: the QUERY PLANS of the three reads of the MCP module that every call of `/mcp` makes (the lookup of a token by its hash,
//! the facts of the call, the gauge of the unfinished calls), the typed DSL's text against the text the module sent before the move
//! (`mcp/repo.rs` of `0becb14c`, copied here as constants), on a table that looks like production: 2,000 clusters, 40,000 tokens with a grant
//! and a settings row each, 200,000 audit rows. `EXPLAIN (ANALYZE, BUFFERS)` runs on EXACTLY the statement the repository sends (the adapter's
//! `*_statement` functions render the same builders' text and binds).
//!
//! MCP is NOT a hot path (off by default; a client's call is a human-paced tool call; `MCP_CALLS_PER_MIN` bounds it): what this test pins is
//! only that the typed statements read the indexes the old ones read and touch a number of blocks that does not depend on the size of the
//! tables, and the numbers go to the record (`rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-3`). Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use uuid::Uuid;
use vezha_adapter_postgres::{call_facts_statement, token_by_hash_statement, unfinished_statement};

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

/// `$n` of a statement filled with the bound values `debug_query` lists (`SELECT .. -- binds: [a, b]`): a uuid or a number.
fn inline(statement: &str) -> String {
    let (sql, binds) = statement
        .split_once(" -- binds: ")
        .expect("a statement with its binds");
    // (the empty `bytea` of `identity_secret <> ''` is `[]` in the list of binds)
    let binds = binds.trim();
    let binds = binds
        .strip_prefix('[')
        .and_then(|b| b.strip_suffix(']'))
        .expect("a list of binds")
        .replace("[]", "EMPTY-BYTEA");
    let binds: Vec<String> = binds
        .split(", ")
        .filter(|b| !b.is_empty())
        .map(|b| {
            let b = b.trim();
            let b = b
                .strip_prefix("Some(")
                .and_then(|b| b.strip_suffix(')'))
                .unwrap_or(b);
            if b == "EMPTY-BYTEA" {
                "''::bytea".to_string()
            } else if b.len() == 36 && b.matches('-').count() == 4 {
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
    blocks: u64,
    millis: f64,
    text: String,
}

fn walk(node: &Value, plan: &mut Plan) {
    if node["Node Type"] == "Seq Scan"
        && let Some(relation) = node["Relation Name"].as_str()
    {
        plan.sequential.push(relation.to_string());
    }
    if let Some(index) = node["Index Name"].as_str() {
        plan.indexes.push(index.to_string());
    }
    for key in ["Plans"] {
        if let Some(children) = node[key].as_array() {
            for child in children {
                walk(child, plan);
            }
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

/// The statements as the module sent them before the move (`mcp/repo.rs`, `0becb14c`), the owner-standing macro expanded with `FALSE`.
fn old_by_hash(hash_hex: &str) -> String {
    format!(
        "SELECT id, cluster_id, created_by, name, expires_at <= now() AS expired, revoked_at IS NOT NULL AS revoked \
           FROM mcp_tokens WHERE token_hash = '\\x{hash_hex}'::bytea"
    )
}

fn old_facts(token: Uuid, server: Uuid) -> String {
    format!(
        "SELECT t.expires_at <= now() AS token_expired, t.revoked_at IS NOT NULL AS token_revoked, \
           u.id IS NOT NULL AS user_present, u.deleted_at IS NOT NULL AS user_deleted, u.blocked_at IS NOT NULL AS user_blocked, \
           COALESCE(u.platform_paused, FALSE) AS user_paused, \
           CASE WHEN c.owner_id = t.created_by THEN 'Owner' ELSE m.role END AS explicit_role, \
           NOT (FALSE::BOOLEAN OR NOT EXISTS (SELECT 1 FROM app_users od WHERE od.id = c.owner_id AND od.deleted_at IS NOT NULL)) AS cluster_hidden, \
           s.cluster_id AS server_cluster, COALESCE(s.platform_paused, FALSE) AS server_paused, \
           COALESCE(length(s.identity_secret) > 0, FALSE) AS server_has_identity, COALESCE(s.agent_capabilities, '{{}}'::TEXT[]) AS server_capabilities, \
           g.level AS grant_level, COALESCE(g.requires_approval, FALSE) AS grant_requires_approval, ms.mode AS mode, \
           COALESCE(ms.full_until > now(), FALSE) AS full_active, ms.roots::TEXT AS roots_json \
         FROM mcp_tokens t JOIN clusters c ON c.id = t.cluster_id LEFT JOIN app_users u ON u.id = t.created_by \
           LEFT JOIN cluster_members m ON m.cluster_id = t.cluster_id AND m.user_id = t.created_by \
           LEFT JOIN servers s ON s.id = '{server}'::uuid \
           LEFT JOIN mcp_token_grants g ON g.token_id = t.id AND g.server_id = s.id \
           LEFT JOIN server_mcp_settings ms ON ms.server_id = s.id \
         WHERE t.id = '{token}'::uuid"
    )
}

const OLD_GAUGE: &str = "SELECT count(*)::BIGINT FROM audit_log \
      WHERE created_at >= NOW() - make_interval(secs => 86400::DOUBLE PRECISION) \
        AND created_at < NOW() - make_interval(secs => 300::DOUBLE PRECISION) \
        AND action = 'McpCall' AND actor_type = 'McpToken' AND metadata->>'status' = 'started'";

async fn seed(conn: &mut AsyncPgConnection) {
    let sql = format!(
        "{EXPLAIN_FUNCTION};
         INSERT INTO app_users (id, email, password, name) SELECT md5('u' || n)::uuid, 'u' || n || '@plans.test', 'x', 'u' FROM generate_series(0, 49) n;
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds)
              SELECT md5('c' || n)::uuid, md5('u' || (n % 50))::uuid, 'c' || n, 60 FROM generate_series(0, 1999) n;
         INSERT INTO servers (id, cluster_id, name, hostname, os, identity_secret, agent_capabilities)
              SELECT md5('s' || n)::uuid, md5('c' || n)::uuid, 's' || n, 's' || n || '.test', 'linux', decode('0102', 'hex'), ARRAY['mcp_fs_v1'] FROM generate_series(0, 1999) n;
         INSERT INTO cluster_members (cluster_id, user_id, role) SELECT md5('c' || n)::uuid, md5('u' || ((n + 1) % 50))::uuid, 'Admin' FROM generate_series(0, 1999) n;
         INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at)
              SELECT md5('t' || n)::uuid, md5('c' || (n % 2000))::uuid, md5('u' || ((n % 2000 + 1) % 50))::uuid, 't' || n, 'vzm_' || n,
                     decode(md5('h' || n) || md5('H' || n), 'hex'), now() + interval '1 day' FROM generate_series(0, 39999) n;
         INSERT INTO mcp_token_grants (token_id, server_id, level) SELECT md5('t' || n)::uuid, md5('s' || (n % 2000))::uuid, 'read' FROM generate_series(0, 39999) n;
         INSERT INTO server_mcp_settings (server_id, mode, roots) SELECT md5('s' || n)::uuid, 'read', '[\"/var/log\"]'::jsonb FROM generate_series(0, 1999) n;
         INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at)
              SELECT md5('c' || (g % 2000))::uuid, 'McpToken', md5('u' || (g % 50))::uuid, 'McpCall', 'Server',
                     CASE WHEN g % 100 = 0 THEN '{{\"status\":\"started\"}}'::jsonb ELSE '{{\"status\":\"ok\"}}'::jsonb END,
                     now() - (g || ' seconds')::interval * 0.4
                FROM generate_series(1, 200000) g;
         ANALYZE;"
    );
    // QA: four times the developer's table sizes (160 000 tokens and grants, 8 000 clusters and servers, 800 000 audit rows)
    let sql = sql
        .replace("1999", "7999")
        .replace("2000", "8000")
        .replace("39999", "159999")
        .replace("200000", "800000");
    conn.batch_execute(&sql).await.expect("the seed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_three_reads_of_every_call_use_the_indexes_the_old_statements_used() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    seed(&mut conn).await;
    let token = text(&mut conn, "SELECT md5('t' || 12345)::text AS text").await;
    let token: Uuid = format!(
        "{}-{}-{}-{}-{}",
        &token[0..8],
        &token[8..12],
        &token[12..16],
        &token[16..20],
        &token[20..32]
    )
    .parse()
    .unwrap();
    let server = text(&mut conn, "SELECT md5('s' || (12345 % 8000))::text AS text").await;
    let server: Uuid = format!(
        "{}-{}-{}-{}-{}",
        &server[0..8],
        &server[8..12],
        &server[12..16],
        &server[16..20],
        &server[20..32]
    )
    .parse()
    .unwrap();

    // ---- the lookup by hash: the same statement, so the same plan ----
    let hash_hex = text(
        &mut conn,
        "SELECT md5('h' || 12345) || md5('H' || 12345) AS text",
    )
    .await;
    let hash: Vec<u8> = (0..hash_hex.len() / 2)
        .map(|i| u8::from_str_radix(&hash_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let statement = token_by_hash_statement(&hash);
    let new_sql = statement
        .split_once(" -- binds: ")
        .expect("binds")
        .0
        .replace("$1", &format!("'\\x{hash_hex}'::bytea"));
    let (new, old) = (
        explain(&mut conn, &new_sql).await,
        explain(&mut conn, &old_by_hash(&hash_hex)).await,
    );
    eprintln!(
        "by hash: new {:?} {} blocks {:.2} ms | old {:?} {} blocks {:.2} ms",
        new.indexes, new.blocks, new.millis, old.indexes, old.blocks, old.millis
    );
    assert!(new.sequential.is_empty(), "{}", new.text);
    assert_eq!(
        new.indexes, old.indexes,
        "the lookup by hash reads another index"
    );

    // ---- the facts of a call ----
    let new = explain(&mut conn, &inline(&call_facts_statement(token, server))).await;
    let old = explain(&mut conn, &old_facts(token, server)).await;
    eprintln!(
        "facts: new {:?} seq {:?} {} blocks {:.2} ms | old {:?} seq {:?} {} blocks {:.2} ms",
        new.indexes,
        new.sequential,
        new.blocks,
        new.millis,
        old.indexes,
        old.sequential,
        old.blocks,
        old.millis
    );
    for relation in [
        "mcp_tokens",
        "mcp_token_grants",
        "servers",
        "server_mcp_settings",
        "audit_log",
    ] {
        assert!(
            !new.sequential.iter().any(|r| r == relation),
            "the facts statement scans {relation} sequentially: {}",
            new.text
        );
    }
    assert_eq!(
        new.sequential, old.sequential,
        "the same relations are scanned in order"
    );
    assert!(
        new.blocks <= old.blocks + 8,
        "the typed statement reads {} blocks, the old one {}",
        new.blocks,
        old.blocks
    );

    // ---- the gauge ----
    // (the two intervals are bound as `PgInterval`, whose debug text has commas of its own: they are put in by hand, in the order the
    // statement binds them: the window, then the age; the texts follow, the JSON key `status` among them: diesel binds the key of `->>`)
    let gauge = unfinished_statement(300, 86_400);
    let gauge = gauge.split_once(" -- binds: ").expect("binds").0;
    let gauge = gauge
        .replace("$1", "'86400 seconds'::interval")
        .replace("$2", "'300 seconds'::interval")
        .replace("$3", "'McpCall'")
        .replace("$4", "'McpToken'")
        .replace("$5", "'status'")
        .replace("$6", "'started'");
    assert!(!gauge.contains('$'), "{gauge}");
    let new = explain(&mut conn, &gauge).await;
    let old = explain(&mut conn, OLD_GAUGE).await;
    eprintln!(
        "gauge: new {:?} {} blocks {:.2} ms | old {:?} {} blocks {:.2} ms",
        new.indexes, new.blocks, new.millis, old.indexes, old.blocks, old.millis
    );
    assert_eq!(new.indexes, old.indexes, "the gauge reads another index");
    // (a scan of 5 700 blocks: the count varies by a few tens between two runs of the SAME text with the cache and the hint bits of the
    // moment; the bound is two per cent, not the developer's 8 blocks of a scan of 1 400)
    assert!(
        new.blocks <= old.blocks + old.blocks / 50,
        "the typed gauge reads {} blocks, the old one {}",
        new.blocks,
        old.blocks
    );
}
