//! VEZHA-29 S-RAW-12 QA: the EXPLAIN and the latency the slice did not measure (TESTING.md `S-RAW-12`, section 6, "not EXPLAINed" cells and the
//! +26% on the send-log reservation), on 100,000 rows of each table, with the production kind of pool (`force_custom_plan` in its options).
//!
//! * `the_unexplained_statements_read_the_same_indexes_as_the_old_ones`: the lifetime attempt (the typed `CASE` update against the old text),
//!   the redemption (the typed `UPDATE .. WHERE token = ANY(..)` against the old CTE) and the three statements of the reservation unit
//!   (insert-do-nothing, the locked read, the write back) against the old single statement: indexes and buffers (asserted: the primary key
//!   and no sequential scan; the clock is printed only).
//! * `the_reservation_three_ways`: the SAME old statement sent through (a) a connection of its own with the simple protocol (what the slice's
//!   table measured), (b) a checkout of the adapter's pool (what the typed unit pays for the checkout: the per-checkout health check of
//!   S-RAW-2c), and the typed unit (c): p50 / p95 over 300 runs each, three rounds. Printed, never asserted.
//! * `a_hot_address_under_a_flood`: 40 callers on ONE address key (every one admitted) through a pool of the production size (2): the
//!   throughput of the old statement and of the typed unit, and the latency of an UNRELATED read through the same pool while it runs (the
//!   blast radius of a row lock held across several round trips). Printed, never asserted.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Bool, Nullable, Text, Timestamptz};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_adapter_postgres::schema::{notification_channels as nc, telegram_link_tokens as links};
use vezha_adapter_postgres::{PgMailGuard, PgPersonalChannels};
use vezha_application::mail_guard::{MailGuard, SendKey};
use vezha_application::personal_channels::PersonalChannels;
use vezha_domain::datetime;

/// The three tests seed 100,000 rows and time statements; the tier runs the tests of a binary eight at a time: one at a time here, so that
/// the numbers are not each other's load (and the others' tests are not theirs).
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    plan.indexes.dedup();
    plan
}

/// The statement of a typed builder with its placeholders replaced (highest number first, so `$1` never eats `$10`).
fn rendered<T: diesel::query_builder::QueryFragment<Pg>>(
    query: &T,
    binds: &[(&str, &str)],
) -> String {
    let shown = diesel::debug_query::<Pg, _>(query).to_string();
    let (sql, _) = shown
        .split_once(" -- binds: ")
        .expect("a statement with its binds");
    let mut sorted: Vec<_> = binds.to_vec();
    sorted.sort_by_key(|(p, _)| std::cmp::Reverse(p[1..].parse::<u32>().unwrap_or(0)));
    let mut out = sql.to_string();
    for (placeholder, value) in sorted {
        out = out.replace(placeholder, value);
    }
    assert!(!out.contains('$'), "an unbound placeholder is left: {out}");
    out
}

const CHANNEL: &str = "00000000-0000-4000-8000-000000000042";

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
                  NOW() + interval '10 minutes', NULL \
           FROM generate_series(1, 100000) g; \
         INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) \
           SELECT CASE WHEN g = 42 THEN '00000000-0000-4000-8000-000000000042'::uuid ELSE gen_random_uuid() END, \
                  ('00000000-0000-4000-8000-' || lpad((1 + g % 1000)::text, 12, '0'))::uuid, 'Email', '{\"email\":\"x@y.test\"}', false, NOW() \
           FROM generate_series(1, 100000) g; \
         INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) \
           SELECT lpad(g::text, 64, '0'), ARRAY[NOW() - interval '30 minutes', NOW() - interval '2 hours'], NOW() - interval '30 minutes' \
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
async fn the_unexplained_statements_read_the_same_indexes_as_the_old_ones() {
    let _one = ONE_AT_A_TIME.lock().await;
    use diesel::dsl::case_when;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    seed(&mut conn).await;
    conn.batch_execute(EXPLAIN_FUNCTION)
        .await
        .expect("function");

    // ---- the lifetime attempt: the typed CASE update (the builder of the adapter, written here) against the old text ----
    macro_rules! next_failures {
        () => {
            case_when(
                nc::verify_locked_until.is_null(),
                nc::verify_failures + 1_i32,
            )
            .otherwise(1_i32)
        };
    }
    let channel = Uuid::parse_str(CHANNEL).unwrap();
    let t = OffsetDateTime::now_utc();
    let typed = diesel::update(
        nc::table
            .filter(nc::id.eq(channel))
            .filter(nc::kind.is_null())
            .filter(
                nc::verify_locked_until
                    .is_null()
                    .or(nc::verify_locked_until.le(t)),
            ),
    )
    .set((
        nc::verify_failures.eq(next_failures!()),
        nc::verify_locked_until.eq(case_when(
            next_failures!().ge(25),
            Some(t).into_sql::<Nullable<Timestamptz>>(),
        )
        .otherwise(None::<OffsetDateTime>.into_sql::<Nullable<Timestamptz>>())),
    ))
    .returning(nc::verify_failures);
    let shown = diesel::debug_query::<Pg, _>(&typed).to_string();
    println!("typed lifetime attempt: {shown}");
    // the placeholders in the order of the statement text: 1 (CASE +), 2 (ELSE), 3, 4 (the CASE again), 5 (>= cap), 6 (the lock), 7 (ELSE NULL), then id, now
    let typed_sql = {
        let (sql, _) = shown.split_once(" -- binds: ").expect("binds");
        let mut out = sql.to_string();
        let numbered = sql.matches('$').count();
        let values: Vec<String> = (1..=numbered)
            .map(|n| match n {
                1 | 3 => "1".to_string(),
                2 | 4 => "1".to_string(),
                5 => "25".to_string(),
                6 => "NOW() + interval '1 day'".to_string(),
                7 => "NULL::timestamptz".to_string(),
                8 => format!("'{CHANNEL}'::uuid"),
                9 => "NOW()".to_string(),
                _ => panic!("a placeholder this lab does not know: ${n} in {sql}"),
            })
            .collect();
        for n in (1..=numbered).rev() {
            out = out.replace(&format!("${n}"), &values[n - 1]);
        }
        out
    };
    println!("typed lifetime attempt, bound: {typed_sql}");
    let old = explain(&mut conn, OLD_LIFETIME).await;
    let new = explain(&mut conn, &typed_sql).await;
    println!(
        "lifetime old: {:?} {} blocks {:.3} ms | typed: {:?} {} blocks {:.3} ms",
        old.indexes, old.blocks, old.millis, new.indexes, new.blocks, new.millis
    );
    assert!(
        old.sequential.is_empty() && new.sequential.is_empty(),
        "{:?} {:?}",
        old.text,
        new.text
    );
    assert_eq!(old.indexes, new.indexes, "the same index");
    assert!(
        new.blocks <= old.blocks + 2,
        "{} / {}",
        old.blocks,
        new.blocks
    );

    // ---- the redemption: the typed UPDATE against the update of the old CTE ----
    let typed = diesel::update(
        links::table
            .filter(links::token.eq_any(vec!["hash-00000042", "raw-00000042"]))
            .filter(links::used_at.is_null())
            .filter(links::expires_at.gt(diesel::dsl::now.into_sql::<Timestamptz>())),
    )
    .set(links::used_at.eq(diesel::dsl::now.into_sql::<Timestamptz>().nullable()))
    .returning(links::user_id);
    let typed_sql = rendered(
        &typed,
        &[("$1", "ARRAY['hash-00000042', 'raw-00000042']::text[]")],
    );
    println!("typed redemption, bound: {typed_sql}");
    let old = explain(&mut conn, OLD_REDEEM).await;
    let new = explain(&mut conn, &typed_sql).await;
    println!(
        "redeem old (whole CTE): {:?} {} blocks {:.3} ms | typed update: {:?} {} blocks {:.3} ms",
        old.indexes, old.blocks, old.millis, new.indexes, new.blocks, new.millis
    );
    assert!(
        new.sequential.is_empty(),
        "the typed update reads the unique index: {:?}",
        new.text
    );
    assert!(
        old.indexes.iter().all(|i| new.indexes.contains(i)),
        "the typed update reads every index the old update read: {:?} / {:?}",
        old.indexes,
        new.indexes
    );

    // ---- the reservation: the three statements of the unit, on an existing key ----
    let key = format!("{:0>64}", 7);
    let locked_read = explain(
        &mut conn,
        &format!("SELECT sent_at, last_sent_at FROM email_verification_sends WHERE address_hash = '{key}' FOR UPDATE"),
    )
    .await;
    let write_back = explain(
        &mut conn,
        &format!("UPDATE email_verification_sends SET sent_at = ARRAY[now()], last_sent_at = now() WHERE address_hash = '{key}'"),
    )
    .await;
    let insert = explain(
        &mut conn,
        &format!("INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES ('{key}', ARRAY[now()], now()) ON CONFLICT DO NOTHING"),
    )
    .await;
    let old = explain(&mut conn, &old_statement(&key)).await;
    println!(
        "reservation old (one statement): {:?} {} blocks {:.3} ms | typed unit: insert {:?} {} blocks, locked read {:?} {} blocks, write {:?} {} blocks (sum {})",
        old.indexes,
        old.blocks,
        old.millis,
        insert.indexes,
        insert.blocks,
        locked_read.indexes,
        locked_read.blocks,
        write_back.indexes,
        write_back.blocks,
        insert.blocks + locked_read.blocks + write_back.blocks
    );
    for plan in [&locked_read, &write_back, &insert] {
        assert!(
            plan.sequential.is_empty(),
            "no sequential scan: {}",
            plan.text
        );
        assert!(
            plan.indexes
                .iter()
                .all(|i| i == "email_verification_sends_pkey"),
            "the primary key only: {:?}",
            plan.indexes
        );
    }
    assert!(
        old.sequential.is_empty()
            && old.indexes == vec!["email_verification_sends_pkey".to_string()]
    );
}

fn old_statement(key: &str) -> String {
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
           WHERE (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > now() - interval '1 hour') < 3000000 \
             AND (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > now() - interval '1 day') < 10000000 \
           RETURNING 1) \
         SELECT EXISTS (SELECT 1 FROM attempt) AS reserved, prior.hour_count, prior.hour_oldest, prior.day_count, prior.day_oldest FROM prior"
    )
}

#[derive(QueryableByName)]
#[allow(dead_code)]
struct Reserved {
    #[diesel(sql_type = Bool)]
    reserved: bool,
    #[diesel(sql_type = BigInt)]
    hour_count: i64,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    hour_oldest: Option<OffsetDateTime>,
    #[diesel(sql_type = BigInt)]
    day_count: i64,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    day_oldest: Option<OffsetDateTime>,
}

fn now_ts() -> datetime::Timestamp {
    datetime::from_unix(OffsetDateTime::now_utc().unix_timestamp(), 0).expect("an instant")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_reservation_three_ways() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    seed(&mut conn).await;
    let pool = db.pool(2);
    let store = PgMailGuard::new(db.pool(2));
    let key_of = |n: i64| format!("{n:0>64}");
    for round in 1..=3 {
        let (mut direct, mut pooled, mut typed) = (Vec::new(), Vec::new(), Vec::new());
        for n in 0..300_i64 {
            // (a) the old text, a connection of its own, the simple protocol
            let started = Instant::now();
            conn.batch_execute(&old_statement(&key_of(1000 + n)))
                .await
                .expect("direct");
            direct.push(started.elapsed().as_secs_f64() * 1000.0);
            // (b) the old text through a checkout of the adapter's pool (extended protocol, the pool's checkout health check)
            let started = Instant::now();
            {
                let mut c = pool.get().await.expect("a checkout");
                let rows: Vec<Reserved> = diesel::sql_query(old_statement(&key_of(2000 + n)))
                    .load(&mut *c)
                    .await
                    .expect("pooled");
                assert_eq!(rows.len(), 1);
            }
            pooled.push(started.elapsed().as_secs_f64() * 1000.0);
            // (c) the typed unit
            let started = Instant::now();
            store
                .reserve_send(
                    &SendKey::Address(key_of(3000 + n)),
                    now_ts(),
                    3_000_000,
                    10_000_000,
                )
                .await
                .expect("typed");
            typed.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        for v in [&mut direct, &mut pooled, &mut typed] {
            v.sort_by(f64::total_cmp);
        }
        println!(
            "round {round}: old text on its own connection p50 {:.3} p95 {:.3} ms | old text through the pool p50 {:.3} p95 {:.3} ms | typed unit p50 {:.3} p95 {:.3} ms (typed vs pooled-old: p50 {:+.0}%, p95 {:+.0}%)",
            pct(&direct, 0.5),
            pct(&direct, 0.95),
            pct(&pooled, 0.5),
            pct(&pooled, 0.95),
            pct(&typed, 0.5),
            pct(&typed, 0.95),
            (pct(&typed, 0.5) / pct(&pooled, 0.5) - 1.0) * 100.0,
            (pct(&typed, 0.95) / pct(&pooled, 0.95) - 1.0) * 100.0
        );
    }
}

/// One hot address: 40 callers, every one admitted, through a pool of the production size, for two seconds per form; and an unrelated read of
/// the same pool (what a favourites or MCP call would be) timed every 20 ms meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hot_address_under_a_flood() {
    let _one = ONE_AT_A_TIME.lock().await;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    seed(&mut conn).await;
    drop(conn);
    let hot = format!("{:0>64}", 5);
    for form in ["old text through the pool", "typed unit"] {
        // the production pool class: 2 connections
        // ONE pool for the flood, the old text and the unrelated read, as the favourites class is one pool for the mail guard, the
        // personal channels and the rest of what shares it
        let pool = db.pool(2);
        let store = Arc::new(PgMailGuard::new(pool.clone()));
        let channels = Arc::new(PgPersonalChannels::new(pool.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let mut tasks = Vec::new();
        for _ in 0..40 {
            let (stop, done, failed) = (stop.clone(), done.clone(), failed.clone());
            let (pool, store, hot) = (pool.clone(), store.clone(), hot.clone());
            let typed = form == "typed unit";
            tasks.push(tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    let ok = if typed {
                        store
                            .reserve_send(
                                &SendKey::Address(hot.clone()),
                                now_ts(),
                                3_000_000,
                                10_000_000,
                            )
                            .await
                            .is_ok()
                    } else {
                        match pool.get().await {
                            Ok(mut c) => diesel::sql_query(old_statement(&hot))
                                .load::<Reserved>(&mut *c)
                                .await
                                .is_ok(),
                            Err(_) => false,
                        }
                    };
                    if ok {
                        done.fetch_add(1, Ordering::SeqCst);
                    } else {
                        failed.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }));
        }
        // the unrelated read: for the old form it goes through the SAME pool as the flood; for the typed one through a sibling repository
        // over the SAME pool as well (both forms share one pool of two with the flood)
        let probe_pool = if form == "typed unit" {
            None
        } else {
            Some(pool.clone())
        };
        let mut probe_ms = Vec::new();
        let mut probe_failed = 0;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            let t = Instant::now();
            let ok = match &probe_pool {
                Some(pool) => match pool.get().await {
                    Ok(mut c) => diesel::sql_query("SELECT 'x' AS text")
                        .load::<One>(&mut *c)
                        .await
                        .is_ok(),
                    Err(_) => false,
                },
                None => channels.channel_owner(Uuid::new_v4()).await.is_ok(),
            };
            if ok {
                probe_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            } else {
                probe_failed += 1;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.store(true, Ordering::SeqCst);
        for task in tasks {
            let _ = task.await;
        }
        probe_ms.sort_by(f64::total_cmp);
        println!(
            "hot address, {form}: {} reservations in 2 s ({} failed); the unrelated read: {} answered p50 {:.1} p95 {:.1} max {:.1} ms, {probe_failed} failed",
            done.load(Ordering::SeqCst),
            failed.load(Ordering::SeqCst),
            probe_ms.len(),
            pct(&probe_ms, 0.5),
            pct(&probe_ms, 0.95),
            probe_ms.last().copied().unwrap_or(0.0)
        );
    }
}
