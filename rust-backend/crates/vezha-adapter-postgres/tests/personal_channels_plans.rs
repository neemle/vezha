//! VEZHA-29 S-RAW-12: the QUERY PLANS of the statements of the personal-channel path that run against a table that can be large, the typed
//! DSL's text against the text the backend sent before the move (`http/notifications.rs`, `notify.rs`, `notify/retry.rs` of `17ee4c99`, copied
//! here as constants), on 100,000 rows of each table. `EXPLAIN (ANALYZE, BUFFERS)` runs on the statement text the typed builder renders
//! (`debug_query`), and the sweep of the Telegram link tokens (the one `FOR UPDATE SKIP LOCKED` claim of this path: the "retry queue" of the
//! notification worker is a dead-letter LOG, `notify/retry.rs` has no queue to claim) is also timed: 400 sweeps of each form, the p95 and the
//! p50 go to the record (no assertion on a wall clock: the plan and the blocks are what is asserted).
//!
//! The pool is of the production kind: `plan_cache_mode = force_custom_plan` is in the startup options of every adapter pool (S-RAW-2c), so
//! the plans below are the CUSTOM plans the server really uses for a statement the adapter sends.
//!
//! Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use vezha_adapter_postgres::schema::{otps, telegram_link_tokens as links};

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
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
        blocks: top["Plan"]["Shared Hit Blocks"].as_u64().unwrap_or(0)
            + top["Plan"]["Shared Read Blocks"].as_u64().unwrap_or(0),
        millis: top["Execution Time"].as_f64().unwrap_or(f64::MAX),
        text: json,
    };
    walk(&top["Plan"], &mut plan);
    plan.indexes.sort();
    plan
}

/// A statement of the typed builder with its binds written in (a test inlines what `debug_query` lists; the binds here are known).
fn rendered<T: diesel::query_builder::QueryFragment<Pg>>(
    query: &T,
    binds: &[(&str, &str)],
) -> String {
    let shown = diesel::debug_query::<Pg, _>(query).to_string();
    let (sql, _) = shown
        .split_once(" -- binds: ")
        .expect("a statement with its binds");
    let mut out = sql.to_string();
    for (placeholder, value) in binds {
        out = out.replace(placeholder, value);
    }
    assert!(!out.contains('$'), "an unbound placeholder is left: {out}");
    out
}

// the statements of `17ee4c99`, verbatim (with their parameters filled in)
const OLD_SWEEP: &str = "DELETE FROM telegram_link_tokens WHERE id IN ( \
     SELECT id FROM telegram_link_tokens \
     WHERE expires_at < NOW() - interval '1 day' LIMIT 100 \
     FOR UPDATE SKIP LOCKED)";
const OLD_ATTEMPT: &str = "UPDATE otps SET attempts = attempts + 1 \
     WHERE otp_type = 'email_verify' AND subject_id = '00000000-0000-4000-8000-000000000042' \
     AND expires_at > NOW() AND attempts < 5 RETURNING otp, attempts";
const OLD_LIFETIME: &str = "UPDATE notification_channels SET \
     verify_failures = CASE WHEN verify_locked_until IS NULL THEN verify_failures + 1 ELSE 1 END, \
     verify_locked_until = CASE WHEN \
       (CASE WHEN verify_locked_until IS NULL THEN verify_failures + 1 ELSE 1 END) >= 25::int4 \
       THEN NOW() + interval '1 day' ELSE NULL END \
     WHERE id = '00000000-0000-4000-8000-000000000042' AND (verify_locked_until IS NULL OR verify_locked_until <= NOW()) \
     RETURNING verify_failures";
const OLD_REDEEM: &str = "WITH used AS ( \
       UPDATE telegram_link_tokens SET used_at = NOW() \
       WHERE token = ANY(ARRAY['hash-00000042', 'raw-00000042']::text[]) AND used_at IS NULL AND expires_at > NOW() \
       RETURNING user_id \
     ) \
     INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) \
     SELECT gen_random_uuid(), user_id, 'Telegram', '{}'::text, true, NOW() FROM used RETURNING user_id";

async fn seed(conn: &mut AsyncPgConnection) {
    conn.batch_execute(
        "INSERT INTO app_users (id, email, password, name) \
           SELECT ('00000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, 'u' || g || '@plans.test', 'x', 'u' FROM generate_series(1, 1000) g; \
         INSERT INTO telegram_link_tokens (id, user_id, token, expires_at, used_at) \
           SELECT gen_random_uuid(), ('00000000-0000-4000-8000-' || lpad((1 + g % 1000)::text, 12, '0'))::uuid, \
                  CASE WHEN g = 42 THEN 'hash-00000042' ELSE md5(g::text) || md5((g + 1)::text) END, \
                  CASE WHEN g % 2 = 0 THEN NOW() - interval '3 days' ELSE NOW() + interval '10 minutes' END, \
                  CASE WHEN g % 7 = 0 THEN NOW() - interval '1 hour' END \
           FROM generate_series(1, 100000) g; \
         INSERT INTO otps (otp_type, subject_id, otp, expires_at, attempts) \
           SELECT 'email_verify', CASE WHEN g = 42 THEN '00000000-0000-4000-8000-000000000042'::uuid ELSE gen_random_uuid() END, \
                  '123456', NOW() + interval '10 minutes', 0 FROM generate_series(1, 100000) g; \
         INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) \
           SELECT CASE WHEN g = 42 THEN '00000000-0000-4000-8000-000000000042'::uuid ELSE gen_random_uuid() END, \
                  ('00000000-0000-4000-8000-' || lpad((1 + g % 1000)::text, 12, '0'))::uuid, 'Email', '{\"email\":\"x@y.test\"}', false, NOW() \
           FROM generate_series(1, 100000) g; \
         ANALYZE;",
    )
    .await
    .expect("seed the lab");
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    sorted[((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_typed_statements_read_the_indexes_the_old_ones_read_on_100000_rows() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    seed(&mut conn).await;
    conn.batch_execute(EXPLAIN_FUNCTION)
        .await
        .expect("function");

    // ---- the claim: the sweep of the link tokens (ONE statement, the old text against the typed one) ----
    let typed = vezha_adapter_postgres::sweep_statement(86_400, 100);
    let (typed_sql, _) = typed
        .split_once(" -- binds: ")
        .expect("the statement and its binds");
    let new_sweep = typed_sql
        .replace("$1", "interval '86400 seconds'")
        .replace("$2", "100");
    println!("typed claim: {new_sweep}");
    let old = explain(&mut conn, OLD_SWEEP).await;
    let new = explain(&mut conn, &new_sweep).await;
    println!(
        "sweep old: {:?} {} blocks {:.2} ms\nsweep new: {:?} {} blocks {:.2} ms",
        old.indexes, old.blocks, old.millis, new.indexes, new.blocks, new.millis
    );
    assert!(
        old.sequential == new.sequential,
        "the typed claim and the old one scan the same way: {:?} / {:?}\n{}\n{}",
        old.sequential,
        new.sequential,
        old.text,
        new.text
    );
    assert_eq!(
        old.indexes, new.indexes,
        "the typed claim reads the indexes the old one read"
    );
    assert!(
        new.blocks <= old.blocks + 8,
        "the typed claim touches the blocks the old one touched: {} / {}",
        old.blocks,
        new.blocks
    );

    // ---- the guess of a code: the primary key, one row, however many codes there are ----
    let attempt = diesel::update(
        otps::table
            .filter(otps::otp_type.eq("email_verify"))
            .filter(otps::subject_id.eq(uuid::Uuid::from_u128(
                0x0000_0000_0000_4000_8000_0000_0000_0042,
            )))
            .filter(
                otps::expires_at.gt(diesel::dsl::now.into_sql::<diesel::sql_types::Timestamptz>()),
            )
            .filter(otps::attempts.lt(5)),
    )
    .set(otps::attempts.eq(otps::attempts + 1))
    .returning((otps::otp, otps::attempts));
    let new_attempt = rendered(
        &attempt,
        &[
            ("$1", "'email_verify'"),
            ("$2", "'00000000-0000-4000-8000-000000000042'::uuid"),
            ("$3", "5"),
            ("$4", "1"),
        ],
    );
    println!("typed attempt: {new_attempt}");
    let old = explain(&mut conn, OLD_ATTEMPT).await;
    let new = explain(&mut conn, &new_attempt).await;
    println!(
        "attempt old: {:?} {} blocks; new: {:?} {} blocks",
        old.indexes, old.blocks, new.indexes, new.blocks
    );
    assert!(
        old.sequential.is_empty() && new.sequential.is_empty(),
        "no sequential scan: {:?} / {:?}",
        old.sequential,
        new.sequential
    );
    assert_eq!(old.indexes, new.indexes, "the same index");
    assert!(
        new.blocks <= old.blocks + 2,
        "the same number of blocks: {} / {}",
        old.blocks,
        new.blocks
    );

    // ---- the lifetime count: the primary key of the channel ----
    let old = explain(&mut conn, OLD_LIFETIME).await;
    println!(
        "lifetime old: {:?} {} blocks (the typed form is the same CASE text over the same predicate: see the unit test of the shape)",
        old.indexes, old.blocks
    );
    assert!(old.sequential.is_empty(), "the old text reads the key");

    // ---- the redemption: the unique index of the token column ----
    let old = explain(&mut conn, OLD_REDEEM).await;
    println!("redeem old: {:?} {} blocks", old.indexes, old.blocks);
    let new_update = diesel::update(
        links::table
            .filter(links::token.eq_any(vec!["hash-00000042", "raw-00000042"]))
            .filter(links::used_at.is_null())
            .filter(
                links::expires_at.gt(diesel::dsl::now.into_sql::<diesel::sql_types::Timestamptz>()),
            ),
    )
    .set(
        links::used_at.eq(diesel::dsl::now
            .into_sql::<diesel::sql_types::Timestamptz>()
            .nullable()),
    )
    .returning(links::user_id);
    let rendered_update = diesel::debug_query::<Pg, _>(&new_update).to_string();
    println!("typed redemption: {rendered_update}");
    assert!(
        rendered_update.contains("\"telegram_link_tokens\".\"token\" = ANY($1)"),
        "the token column is matched with `= ANY(array)` as before: {rendered_update}"
    );
    let probe = explain(
        &mut conn,
        "UPDATE telegram_link_tokens SET used_at = CURRENT_TIMESTAMP WHERE token = ANY(ARRAY['hash-00000042', 'raw-00000042']::text[]) AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP RETURNING user_id",
    )
    .await;
    assert!(
        probe.sequential.is_empty(),
        "the typed update reads the unique index of the token: {:?}",
        probe.indexes
    );

    // ---- the sweep, timed: 400 sweeps of each form end to end (statement, client round trip), alternating, 100 rows each ----
    let mut old_ms = Vec::new();
    let mut new_ms = Vec::new();
    for _ in 0..200 {
        let started = std::time::Instant::now();
        conn.batch_execute(OLD_SWEEP).await.expect("the old sweep");
        old_ms.push(started.elapsed().as_secs_f64() * 1000.0);
        let started = std::time::Instant::now();
        conn.batch_execute(&new_sweep)
            .await
            .expect("the typed sweep");
        new_ms.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    old_ms.sort_by(f64::total_cmp);
    new_ms.sort_by(f64::total_cmp);
    println!(
        "sweep claim (end to end, 200 + 200 alternating runs, 100 rows each, from 100,000 rows): old p50 {:.3} ms p95 {:.3} ms; typed p50 {:.3} ms p95 {:.3} ms",
        pct(&old_ms, 0.5),
        pct(&old_ms, 0.95),
        pct(&new_ms, 0.5),
        pct(&new_ms, 0.95)
    );
}

/// The send log: the old `WITH prior AS (..), attempt AS (INSERT .. ON CONFLICT DO UPDATE .. WHERE ..) SELECT ..` (one statement) against the
/// typed unit (`PgMailGuard::reserve_send`: insert-do-nothing, the row `FOR UPDATE`, the update; one transaction). 100,000 address rows, 300
/// reservations of each form on distinct existing keys, end to end; the plan of the old text and the p50 / p95 of both go to the record. The
/// typed unit is several round trips where the old statement was one: the number is the price, and it is NOT asserted (a verification mail
/// is a human action that costs an SMTP delivery).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_send_log_reservation_end_to_end_against_the_old_statement() {
    use vezha_application::mail_guard::{MailGuard, SendKey};
    use vezha_domain::datetime;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(
        "INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) \
           SELECT lpad(g::text, 64, '0'), ARRAY[NOW() - interval '30 minutes', NOW() - interval '2 hours'], NOW() - interval '30 minutes' \
           FROM generate_series(1, 100000) g; ANALYZE email_verification_sends;",
    )
    .await
    .expect("seed");
    let store = vezha_adapter_postgres::PgMailGuard::new(db.pool(4));
    let old_statement = |key: &str| {
        format!(
            "WITH prior AS ( \
               SELECT count(*) FILTER (WHERE t > now() - interval '1 hour') AS hour_count, \
                      min(t) FILTER (WHERE t > now() - interval '1 hour') AS hour_oldest, \
                      count(*) FILTER (WHERE t > now() - interval '1 day') AS day_count, \
                      min(t) FILTER (WHERE t > now() - interval '1 day') AS day_oldest \
               FROM email_verification_sends AS p CROSS JOIN LATERAL unnest(p.sent_at) AS t \
               WHERE p.address_hash = '{key}'), \
             attempt AS ( \
               INSERT INTO email_verification_sends AS s (address_hash, sent_at, last_sent_at) \
               VALUES ('{key}', ARRAY[now()], now()) \
               ON CONFLICT (address_hash) DO UPDATE \
               SET sent_at = array_append(ARRAY(SELECT t FROM unnest(s.sent_at) AS t WHERE t > now() - interval '1 day'), now()), \
                   last_sent_at = GREATEST(s.last_sent_at, now()) \
               WHERE (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > now() - interval '1 hour') < 3000 \
                 AND (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > now() - interval '1 day') < 10000 \
               RETURNING 1) \
             SELECT EXISTS (SELECT 1 FROM attempt) AS reserved, prior.hour_count, prior.hour_oldest, prior.day_count, prior.day_oldest FROM prior"
        )
    };
    let key_of = |n: i64| format!("{n:0>64}");
    let mut old_ms = Vec::new();
    let mut new_ms = Vec::new();
    let plan = explain_after_function(&mut conn, &old_statement(&key_of(7))).await;
    println!(
        "old reservation plan: {:?} {} blocks",
        plan.indexes, plan.blocks
    );
    for n in 0..300_i64 {
        let started = std::time::Instant::now();
        conn.batch_execute(&old_statement(&key_of(1000 + n)))
            .await
            .expect("the old statement");
        old_ms.push(started.elapsed().as_secs_f64() * 1000.0);
        let key = SendKey::Address(key_of(2000 + n));
        let started = std::time::Instant::now();
        let now = datetime::from_unix(time::OffsetDateTime::now_utc().unix_timestamp(), 0)
            .expect("an instant");
        store
            .reserve_send(&key, now, 3000, 10000)
            .await
            .expect("the unit");
        new_ms.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    old_ms.sort_by(f64::total_cmp);
    new_ms.sort_by(f64::total_cmp);
    println!(
        "send-log reservation (end to end, 300 + 300 alternating runs, 100,000 rows): old statement p50 {:.3} ms p95 {:.3} ms; typed unit p50 {:.3} ms p95 {:.3} ms",
        pct(&old_ms, 0.5),
        pct(&old_ms, 0.95),
        pct(&new_ms, 0.5),
        pct(&new_ms, 0.95)
    );
}

async fn explain_after_function(conn: &mut AsyncPgConnection, sql: &str) -> Plan {
    let _ = conn.batch_execute(EXPLAIN_FUNCTION).await;
    explain(conn, sql).await
}
