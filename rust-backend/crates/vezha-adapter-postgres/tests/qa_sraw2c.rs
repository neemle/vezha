//! VEZHA-29 S-RAW-2c QA (database tier): the plan cache mode on EVERY connection of a pool, the start-up WARN of the mode against what the
//! real server really does with a corpus of the QA's own, and the new failure window of the pool's recycle policy
//! (`verify_idle_after`: no verifying `SELECT 1` for a connection handed out in the last seconds).
//!
//! No test here depends on how fast the host is: a window is either an hour (every checkout takes the local check only) or zero (every
//! checkout is verified); the kill / black-hole measurements print tables (`--nocapture`) and assert only that no caller is ever given a
//! WRONG ANSWER and that the pool serves again.
//!
//! Lab tests (`qa_sraw2c_lab_*`, `real_netfault_qa_sraw2c_lab_*`) are driven by the environment (`QA2C_*`) and print; they assert no clock.
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::favorites_db::FavoritesDb;
use common::{NEEDS_DATABASE, database_url};
use diesel::QueryableByName;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Text};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::schema::clusters;
use vezha_adapter_postgres::{PgConfig, PgPool, PlanCacheMode, RepoError, SocketGuard};

const ONE_HOUR: Duration = Duration::from_secs(3600);

const SEED: &str = "
INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy)
  VALUES ('a0000000-0000-4000-8000-000000000001', 'qa@sraw2c.test', 'x', 'Qa', false, now(), 'Free', false, 'Deny');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at)
  SELECT md5('c' || g)::uuid, 'a0000000-0000-4000-8000-000000000001', 'c-' || g, 60, now() FROM generate_series(1, 200) g;
";

#[derive(QueryableByName)]
struct Id {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    id: Uuid,
}

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

#[derive(QueryableByName)]
struct Txt {
    #[diesel(sql_type = Text)]
    v: String,
}

async fn admin() -> AsyncPgConnection {
    AsyncPgConnection::establish(&database_url())
        .await
        .expect("the admin connection")
}

async fn seeded() -> (FavoritesDb, Vec<(Uuid, String)>) {
    let db = FavoritesDb::create().await;
    let mut c = db.connection().await;
    c.batch_execute(SEED).await.expect("the seed");
    let ids: Vec<Id> = diesel::sql_query("SELECT id FROM clusters ORDER BY name")
        .load(&mut c)
        .await
        .expect("ids");
    let rows = ids.into_iter().map(|i| i.id).collect::<Vec<_>>();
    let mut out = Vec::new();
    for id in rows {
        let name: String = clusters::table
            .filter(clusters::id.eq(id))
            .select(clusters::name)
            .first(&mut c)
            .await
            .expect("name");
        out.push((id, name));
    }
    (db, out)
}

/// What a repository does around one typed statement (`call::checkout` / `call::finish`).
async fn lookup(pool: &PgPool, id: Uuid) -> Result<String, RepoError> {
    let mut conn = pool.get().await?;
    conn.condemn();
    let result = clusters::table
        .filter(clusters::id.eq(id))
        .select(clusters::name)
        .first::<String>(&mut *conn)
        .await
        .map_err(RepoError::from);
    match &result {
        Ok(_) => conn.absolve(),
        Err(e) if !e.condemns_the_connection() => conn.absolve(),
        Err(_) => {}
    }
    result
}

/// Terminates every backend of `database` but the caller's.
async fn kill_all(a: &mut AsyncPgConnection, database_name: &str) -> i64 {
    let n: Count = diesel::sql_query(format!(
        "SELECT count(pg_terminate_backend(pid))::bigint AS n FROM pg_stat_activity WHERE datname = '{database_name}' AND pid <> pg_backend_pid()"
    ))
    .get_result(a)
    .await
    .expect("terminate");
    n.n
}

fn database_of(url: &str) -> String {
    let head = url.split('?').next().unwrap();
    head.rsplit('/').next().unwrap().to_string()
}

async fn show(conn: &mut AsyncPgConnection) -> String {
    let t: Txt = diesel::sql_query("SELECT current_setting('plan_cache_mode') AS v")
        .get_result(conn)
        .await
        .expect("show");
    t.v
}

// ------------------------------------------------------------------------------------------------------------------------------
// 1. The mode on every pooled connection, through every way a connection can be reset or replaced
// ------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw2c_every_connection_keeps_the_mode_through_reset_discard_kill_and_a_window() {
    let _ = NEEDS_DATABASE;
    let (db, rows) = seeded().await;
    for window in [Duration::ZERO, ONE_HOUR] {
        let pool = PgPool::build(
            &db.config(4)
                .with_socket_guard(SocketGuard::production())
                .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
                .with_verify_idle_after(window),
        )
        .expect("a pool");
        // four connections AT ONCE: every pooled connection, not only the first
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(pool.get().await.expect("a connection"));
        }
        for conn in &mut held {
            assert_eq!(show(conn).await, "force_custom_plan", "window {window:?}");
        }
        // a connection's own `SET` is its own (the pool does not forbid it), and every way back to the session default returns to the
        // pool's value: the startup `options` are the DEFAULT of the session, not a setting the next RESET removes
        let c = &mut held[0];
        diesel::sql_query("SET plan_cache_mode = auto")
            .execute(&mut **c)
            .await
            .unwrap();
        assert_eq!(show(c).await, "auto");
        diesel::sql_query("RESET plan_cache_mode")
            .execute(&mut **c)
            .await
            .unwrap();
        assert_eq!(show(c).await, "force_custom_plan", "RESET of the name");
        let c = &mut held[1];
        diesel::sql_query("SET plan_cache_mode = force_generic_plan")
            .execute(&mut **c)
            .await
            .unwrap();
        diesel::sql_query("RESET ALL")
            .execute(&mut **c)
            .await
            .unwrap();
        assert_eq!(show(c).await, "force_custom_plan", "RESET ALL");
        let c = &mut held[2];
        diesel::sql_query("SET plan_cache_mode = auto")
            .execute(&mut **c)
            .await
            .unwrap();
        diesel::sql_query("DISCARD ALL")
            .execute(&mut **c)
            .await
            .unwrap();
        assert_eq!(show(c).await, "force_custom_plan", "DISCARD ALL");
        // `SET LOCAL` and `set_config(.., true)` end with their transaction
        let c = &mut held[3];
        c.batch_execute("BEGIN; SET LOCAL plan_cache_mode = auto; COMMIT")
            .await
            .unwrap();
        assert_eq!(show(c).await, "force_custom_plan", "SET LOCAL");
        for conn in held {
            drop(conn);
        }
        // every backend killed: the connections that replace them carry the mode too (recycled or reconnected)
        assert!(kill_all(&mut admin().await, &database_of(db.url())).await >= 1);
        let mut seen = 0;
        for attempt in 0..40 {
            match pool.setting("plan_cache_mode").await {
                Ok(v) => {
                    assert_eq!(v, "force_custom_plan", "after a kill, window {window:?}");
                    seen += 1;
                }
                // a killed connection under a window may be the one error of the first checkouts; the pool serves afterwards
                Err(e) => assert!(attempt < 8, "the pool never served again: {e}"),
            }
        }
        assert!(seen >= 30, "served {seen} of 40, window {window:?}");
        assert_eq!(
            lookup(&pool, rows[3].0).await.ok().as_deref(),
            Some(rows[3].1.as_str())
        );
    }
}

// ------------------------------------------------------------------------------------------------------------------------------
// 2. The WARN's own reading of the plan cache mode against the real server
// ------------------------------------------------------------------------------------------------------------------------------

fn enc_all(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn enc_min(text: &str) -> String {
    text.replace('%', "%25")
        .replace(' ', "%20")
        .replace('=', "%3D")
        .replace('\t', "%09")
        .replace('\\', "%5C")
        .replace('\'', "%27")
        .replace('"', "%22")
}

fn option_texts() -> Vec<String> {
    let names = ["plan_cache_mode", "PLAN_CACHE_MODE", "Plan_Cache_Mode"];
    let values = [
        "force_custom_plan",
        "FORCE_CUSTOM_PLAN",
        "Force_Custom_Plan",
        "auto",
        "AUTO",
        "Auto",
        "force_generic_plan",
        "FORCE_GENERIC_PLAN",
    ];
    let mut out = Vec::new();
    for n in names {
        for v in values {
            out.push(format!("-c {n}={v}"));
        }
    }
    for v in values {
        out.push(format!("-cplan_cache_mode={v}"));
        out.push(format!("-c  plan_cache_mode={v}"));
        out.push(format!("-c plan_cache_mode={v} "));
        out.push(format!(" -c plan_cache_mode={v}"));
        out.push(format!("-c\tplan_cache_mode={v}"));
        out.push(format!("--plan_cache_mode={v}"));
        out.push(format!("--plan-cache-mode={v}"));
        out.push(format!("--PLAN_CACHE_MODE={v}"));
        out.push(format!("--Plan-Cache-Mode={v}"));
        out.push(format!("-c work_mem=1MB -c plan_cache_mode={v}"));
        out.push(format!("-c plan_cache_mode={v} -c work_mem=1MB"));
        out.push(format!(
            "-c statement_timeout=5s -c lock_timeout=2s -c plan_cache_mode={v}"
        ));
        out.push(format!("-c plan_cache_mode={v} -c tcp_keepalives_idle=10"));
        out.push(format!("-c plan_cache_mode=\\ {v}"));
        out.push(format!("-c plan_cache_mode={v}\\ "));
        out.push(format!("-c plan_cache_mode='{v}'"));
        out.push(format!("-c plan_cache_mode=\"{v}\""));
        out.push(format!("-c 'plan_cache_mode={v}'"));
        out.push(format!("-c plan_cache_mode=  {v}"));
        out.push(format!("-c plan_cache_mode  ={v}"));
        out.push(format!(
            "-c plan_cache_mode={v} -c plan_cache_mode=force_custom_plan"
        ));
        out.push(format!(
            "-c plan_cache_mode=force_custom_plan -c plan_cache_mode={v}"
        ));
        out.push(format!(
            "-c plan_cache_mode=auto -c plan_cache_mode={v} -c plan_cache_mode=force_custom_plan"
        ));
        out.push(format!(
            "-c plan_cache_mode=force_custom_plan -c plan_cache_mode=auto -c plan_cache_mode={v}"
        ));
        out.push(format!("--plan_cache_mode=auto -c plan_cache_mode={v}"));
        out.push(format!("-c plan_cache_mode={v} --plan-cache-mode=auto"));
        out.push(format!(
            "-c plan_cache_mode={v} --plan_cache_mode=force_custom_plan"
        ));
        out.push(format!("-c plan-cache-mode={v}"));
        out.push(format!("-c plan_cache_mode={v}x"));
        out.push(format!("-c plan_cache_mode={v}_"));
        out.push(format!("-c plan_cache_modes={v}"));
        out.push(format!("-c xplan_cache_mode={v}"));
    }
    for odd in [
        "-c plan_cache_mode=",
        "-c plan_cache_mode",
        "-c plan_cache_mode=force_custom",
        "-c plan_cache_mode=custom",
        "-c plan_cache_mode=on",
        "-c plan_cache_mode=0",
        "-c plan_cache_mode=true",
        "-c plan_cache_mode=auto,force_custom_plan",
        "-c plan_cache_mode=force_custom_plan;",
        "-c plan_cache_mode=force_custom_plan -c",
        "-c work_mem=1MB",
        "-c statement_timeout=5s",
        "-c lock_timeout=1s -c statement_timeout=2s",
        "-c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000",
        "-c enable_seqscan=off",
        "-c search_path=public",
        "-c application_name=qa",
        "-c plan_cache_mode_x=auto",
        "-c force_custom_plan=plan_cache_mode",
        "-c application_name=plan_cache_mode=auto",
        "-c application_name=a\\ -c\\ plan_cache_mode=auto",
        "-c work_mem=1MB\\ -c\\ plan_cache_mode=auto",
        "",
        " ",
    ] {
        out.push(odd.to_string());
    }
    out
}

/// (label, connection string) of every shape: each option text through four spellings of the connection string.
fn warn_shapes(host: &str, port: u16) -> Vec<(String, String)> {
    let mut shapes = Vec::new();
    for text in option_texts() {
        shapes.push((
            format!("url-all-encoded | {text:?}"),
            format!(
                "postgres://postgres@{host}:{port}/postgres?options={}",
                enc_all(&text)
            ),
        ));
        shapes.push((
            format!("url-min-encoded | {text:?}"),
            format!(
                "postgres://postgres@{host}:{port}/postgres?options={}",
                enc_min(&text)
            ),
        ));
        shapes.push((
            format!("url-plus | {text:?}"),
            format!(
                "postgres://postgres@{host}:{port}/postgres?options={}",
                enc_min(&text).replace("%20", "+")
            ),
        ));
        // the .NET form keeps host, port, database, user and password only: an `Options` key is dropped, so the pool's own options apply
        shapes.push((
            format!("dotnet-options | {text:?}"),
            format!(
                "Host={host};Port={port};Database=postgres;Username=postgres;Options={}",
                text.replace(';', ",")
            ),
        ));
    }
    // structure of the string rather than of the options
    let o = |s: &str| enc_all(s);
    for (label, url) in [
        (
            "url options twice, last auto",
            format!(
                "postgres://postgres@{host}:{port}/postgres?options={}&options={}",
                o("-c plan_cache_mode=force_custom_plan"),
                o("-c plan_cache_mode=auto")
            ),
        ),
        (
            "url options twice, last custom",
            format!(
                "postgres://postgres@{host}:{port}/postgres?options={}&options={}",
                o("-c plan_cache_mode=auto"),
                o("-c plan_cache_mode=force_custom_plan")
            ),
        ),
        (
            "url options twice, first only mode",
            format!(
                "postgres://postgres@{host}:{port}/postgres?options={}&options={}",
                o("-c plan_cache_mode=force_custom_plan"),
                o("-c work_mem=1MB")
            ),
        ),
        (
            "url query plan_cache_mode=auto (a driver key that does not exist)",
            format!("postgres://postgres@{host}:{port}/postgres?plan_cache_mode=auto"),
        ),
        (
            "url query plan_cache_mode=force_custom_plan",
            format!("postgres://postgres@{host}:{port}/postgres?plan_cache_mode=force_custom_plan"),
        ),
        (
            "url query %6Fptions (a percent-encoded key letter)",
            format!(
                "postgres://postgres@{host}:{port}/postgres?%6Fptions={}",
                o("-c plan_cache_mode=auto")
            ),
        ),
        (
            "url query Options (capital key)",
            format!(
                "postgres://postgres@{host}:{port}/postgres?Options={}",
                o("-c plan_cache_mode=auto")
            ),
        ),
        (
            "postgresql scheme, options auto",
            format!(
                "postgresql://postgres@{host}:{port}/postgres?options={}",
                o("-c plan_cache_mode=auto")
            ),
        ),
        (
            "url options= empty",
            format!("postgres://postgres@{host}:{port}/postgres?options="),
        ),
        (
            "url options with other key after",
            format!(
                "postgres://postgres@{host}:{port}/postgres?options={}&connect_timeout=5",
                o("-c plan_cache_mode=auto")
            ),
        ),
        (
            "url options with other key before",
            format!(
                "postgres://postgres@{host}:{port}/postgres?connect_timeout=5&options={}",
                o("-c plan_cache_mode=auto")
            ),
        ),
        (
            "url password that holds options=",
            format!("postgres://postgres:options%3Dx%26a@{host}:{port}/postgres"),
        ),
        (
            "url user that holds options=",
            format!("postgres://options%3Dx@{host}:{port}/postgres"),
        ),
        (
            "url database name that holds options",
            format!("postgres://postgres@{host}:{port}/postgres?application_name=options%3Dauto"),
        ),
        (
            "url fragment after options",
            format!(
                "postgres://postgres@{host}:{port}/postgres?options={}#x",
                o("-c plan_cache_mode=auto")
            ),
        ),
        (
            "dotnet form",
            format!("Host={host};Port={port};Database=postgres;Username=postgres"),
        ),
        (
            "dotnet form with Plan Cache Mode=auto",
            format!(
                "Host={host};Port={port};Database=postgres;Username=postgres;Plan Cache Mode=auto"
            ),
        ),
        (
            "plain url",
            format!("postgres://postgres@{host}:{port}/postgres"),
        ),
    ] {
        shapes.push((label.to_string(), url));
    }
    shapes
}

fn production_like(raw: &str) -> Option<PgConfig> {
    PgConfig::new(raw, 1).ok().map(|c| {
        c.with_socket_guard(SocketGuard::production())
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
    })
}

/// What the pool classes of the backend do with a string: the directory class (statement and lock bounds) with the fallback to the
/// unbounded configuration when the string sets `options` (`bootstrap::config::pool_config_with`).
fn pool_config_like_the_backend(raw: &str) -> Option<(PgConfig, Vec<&'static str>)> {
    let base = production_like(raw)?;
    let said: Vec<&'static str> = base
        .clone()
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(2))
        .disabled_bounds()
        .into_iter()
        .map(|b| b.name)
        .collect();
    let bounded = base
        .clone()
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(2));
    let mut chosen = if bounded.dial_string().is_ok() {
        bounded
    } else {
        base
    };
    chosen.connect_timeout = Duration::from_secs(3);
    chosen.acquire_timeout = Duration::from_secs(3);
    chosen.recycle_timeout = Duration::from_secs(1);
    chosen.reconnect_backoff = Duration::ZERO;
    Some((chosen, said))
}

/// **Item 2 of the brief**: the WARN names `plan_cache_mode` exactly when a connection of the pool the string makes really runs with a
/// mode other than `force_custom_plan`. The oracle is the SERVER: every shape is dialled through the pool the backend would build and
/// the connection's own `plan_cache_mode` is read back. A shape the driver or the server refuses is counted and listed, not compared
/// (the start fails loudly, there is nothing to warn about).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw2c_the_warn_names_the_mode_exactly_when_the_server_runs_another_mode() {
    let _ = NEEDS_DATABASE;
    let (host, port) = common::netfault::host_port(&database_url());
    let shapes = warn_shapes(&host, port);
    assert!(
        shapes.len() >= 300,
        "the corpus has {} shapes",
        shapes.len()
    );
    let (mut connected, mut refused) = (0usize, Vec::new());
    let (mut false_negative, mut false_positive) = (Vec::new(), Vec::new());
    let mut warned_n = 0usize;
    for (label, raw) in &shapes {
        let Some((config, said)) = pool_config_like_the_backend(raw) else {
            refused.push(format!("config refused: {label}"));
            continue;
        };
        let warned = said.contains(&"plan_cache_mode");
        let pool = match PgPool::build(&config) {
            Ok(p) => p,
            Err(_) => {
                refused.push(format!("pool refused: {label}"));
                continue;
            }
        };
        let effective = match pool.setting("plan_cache_mode").await {
            Ok(v) => v,
            Err(_) => {
                refused.push(format!("dial refused: {label}"));
                continue;
            }
        };
        connected += 1;
        warned_n += usize::from(warned);
        let lost = effective != "force_custom_plan";
        if lost && !warned {
            false_negative.push(format!("{label} -> the server runs `{effective}`"));
        }
        if warned && !lost {
            false_positive.push(format!("{label} -> the server runs `{effective}`"));
        }
        pool.close();
    }
    println!(
        "QA2C-WARN corpus {}: connected {connected}, refused {}, warned {warned_n}, false negatives {}, false positives {}",
        shapes.len(),
        refused.len(),
        false_negative.len(),
        false_positive.len()
    );
    for r in refused.iter().take(400) {
        println!("QA2C-WARN refused: {r}");
    }
    for r in &false_negative {
        println!("QA2C-WARN FALSE NEGATIVE: {r}");
    }
    for r in &false_positive {
        println!("QA2C-WARN FALSE POSITIVE: {r}");
    }
    assert!(connected >= 150, "only {connected} shapes connected");
    assert!(
        false_negative.is_empty(),
        "false negatives: {false_negative:#?}"
    );
    assert!(
        false_positive.is_empty(),
        "false positives: {false_positive:#?}"
    );
}

// ------------------------------------------------------------------------------------------------------------------------------
// 3. The recycle window: a backend killed under a pool that does not verify
// ------------------------------------------------------------------------------------------------------------------------------

/// **Item 3 of the brief**: a backend is terminated while its connection sits idle in the pool; after `delay` a typed lookup is made.
/// With every checkout verified (window zero) the caller NEVER sees the death; with a window it may see ONE error per dead connection and
/// never a wrong answer, and the pool serves the next call. Prints the table of the outcomes (the delays are the time the client had to
/// read the server's FIN: the local check `is_broken` runs on every checkout whatever the window).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw2c_a_killed_backend_is_an_error_or_a_replacement_never_a_wrong_answer() {
    let _ = NEEDS_DATABASE;
    let (db, rows) = seeded().await;
    let name = database_of(db.url());
    let trials = 30;
    let mut adm = admin().await; // opened once: the kill itself costs no connect, so the client has the least time to read the FIN
    const OVERLAP: u64 = u64::MAX;
    for (label, window) in [
        ("verify every checkout (old)", Duration::ZERO),
        ("window 1 h (new, always fast)", ONE_HOUR),
    ] {
        for delay_ms in [OVERLAP, 0u64, 1, 5, 50, 200] {
            let pool = PgPool::build(
                &db.config(2)
                    .with_socket_guard(SocketGuard::production())
                    .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
                    .with_verify_idle_after(window),
            )
            .unwrap();
            let (mut ok, mut err, mut wrong, mut kinds) =
                (0, 0, 0, std::collections::BTreeMap::<String, usize>::new());
            for t in 0..trials {
                let (id, expected) = &rows[t % rows.len()];
                // a connection that was just handed out and returned
                assert_eq!(&lookup(&pool, *id).await.expect("warm"), expected);
                let outcome = if delay_ms == OVERLAP {
                    // the kill and the lookup race: the lookup is sent while the server is still handling the signal
                    let (_, r) = tokio::join!(kill_all(&mut adm, &name), lookup(&pool, *id));
                    r
                } else {
                    kill_all(&mut adm, &name).await;
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    lookup(&pool, *id).await
                };
                match outcome {
                    Ok(v) if &v == expected => ok += 1,
                    Ok(_) => wrong += 1,
                    Err(e) => {
                        err += 1;
                        *kinds
                            .entry(format!("{e}").chars().take(60).collect())
                            .or_default() += 1;
                    }
                }
                // the pool serves again within two more calls
                let mut served = false;
                for _ in 0..3 {
                    if lookup(&pool, *id).await.as_ref() == Ok(expected) {
                        served = true;
                        break;
                    }
                }
                assert!(
                    served,
                    "the pool did not serve after a kill ({label}, {delay_ms} ms)"
                );
            }
            let racing = delay_ms == OVERLAP;
            let delay_ms = if delay_ms == OVERLAP {
                "overlap".to_string()
            } else {
                format!("{delay_ms} ms")
            };
            println!(
                "QA2C-KILL {label:32} delay {delay_ms:>8}: {trials} kills -> ok {ok}, error {err}, WRONG {wrong} {kinds:?}"
            );
            assert_eq!(wrong, 0, "a wrong answer ({label}, {delay_ms} ms)");
            // (not for the racing kill: a backend killed between the verifying `SELECT 1` and the statement is a failure under ANY policy)
            if window.is_zero() && !racing {
                assert_eq!(
                    err, 0,
                    "the verified pool surfaced a dead connection ({delay_ms} ms): {kinds:?}"
                );
            }
            pool.close();
        }
    }
}

/// A hot connection is NOT verified by a statement under a window, whatever the pool class, and a connection that was killed and whose
/// death the client has already READ is never handed out (the local check): the test waits for the death to arrive, then checks out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw2c_a_death_the_client_has_read_is_never_handed_out_even_inside_the_window() {
    let _ = NEEDS_DATABASE;
    let (db, rows) = seeded().await;
    let name = database_of(db.url());
    let pool = PgPool::build(
        &db.config(1)
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
            .with_verify_idle_after(ONE_HOUR),
    )
    .unwrap();
    for (round, (id, expected)) in rows.iter().enumerate().take(20) {
        assert_eq!(&lookup(&pool, *id).await.unwrap(), expected);
        kill_all(&mut admin().await, &name).await;
        // the local check (`is_broken`) sees the closed connection once the client's task has read the server's FIN, a few microseconds
        // on this host: a margin of 300 ms is an ORDER, not a measured threshold. From then on the dead connection must never be what a
        // checkout returns, not even the FIRST one: ten calls, none fails (killed by the plant that drops the local check from the fast
        // path: the first call then runs on the dead connection and ends with `connection closed`)
        tokio::time::sleep(Duration::from_millis(300)).await;
        for call in 0..10 {
            assert_eq!(
                &lookup(&pool, *id)
                    .await
                    .unwrap_or_else(|e| panic!("round {round}, call {call}: {e}")),
                expected
            );
        }
    }
}

// ------------------------------------------------------------------------------------------------------------------------------
// 4. Lab: hammer with a fault (kill storm / black hole), old policy against new
// ------------------------------------------------------------------------------------------------------------------------------

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[derive(Clone)]
struct Rec {
    at: u64,
    took: u64,
    error: Option<String>,
}

async fn hammer(
    pool: Arc<PgPool>,
    rows: Arc<Vec<(Uuid, String)>>,
    callers: usize,
    run: Duration,
    think: Duration,
) -> Vec<Rec> {
    let began = Instant::now();
    let mut tasks = Vec::new();
    for c in 0..callers {
        let pool = pool.clone();
        let rows = rows.clone();
        tasks.push(tokio::spawn(async move {
            let mut out = Vec::new();
            let mut i = c;
            while began.elapsed() < run {
                let (id, expected) = &rows[i % rows.len()];
                i += 7;
                let at = began.elapsed().as_millis() as u64;
                let t = Instant::now();
                let r = lookup(&pool, *id).await;
                let took = t.elapsed().as_millis() as u64;
                let error = match r {
                    Ok(v) if &v == expected => None,
                    Ok(v) => Some(format!("WRONG ANSWER {v}")),
                    Err(e) => Some(format!("{e}").chars().take(70).collect()),
                };
                out.push(Rec { at, took, error });
                if !think.is_zero() {
                    tokio::time::sleep(think).await;
                }
            }
            out
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    all.sort_by_key(|r| r.at);
    all
}

fn report(label: &str, recs: &[Rec], bucket_ms: u64) {
    let total = recs.len();
    let errs: Vec<&Rec> = recs.iter().filter(|r| r.error.is_some()).collect();
    let wrong = errs
        .iter()
        .filter(|r| r.error.as_deref().is_some_and(|e| e.starts_with("WRONG")))
        .count();
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    for e in &errs {
        *kinds.entry(e.error.clone().unwrap()).or_default() += 1;
    }
    let slow = recs.iter().map(|r| r.took).max().unwrap_or(0);
    let mut lat: Vec<u64> = recs.iter().map(|r| r.took).collect();
    lat.sort_unstable();
    let p = |q: f64| {
        lat.get(((lat.len() as f64 * q) as usize).min(lat.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0)
    };
    println!(
        "QA2C-HAMMER {label}: {total} calls, {} errors, WRONG {wrong}, max {slow} ms, p50 {} p95 {} p99 {}, first error at {:?} ms, last at {:?} ms",
        errs.len(),
        p(0.5),
        p(0.95),
        p(0.99),
        errs.first().map(|r| r.at),
        errs.last().map(|r| r.at + r.took),
    );
    for (k, n) in &kinds {
        println!("QA2C-HAMMER {label}:   {n:5} x {k}");
    }
    // buckets: ok/err/maxlat
    let last = recs.iter().map(|r| r.at).max().unwrap_or(0) / bucket_ms;
    let mut line = String::new();
    for b in 0..=last {
        let inb: Vec<&Rec> = recs.iter().filter(|r| r.at / bucket_ms == b).collect();
        let e = inb.iter().filter(|r| r.error.is_some()).count();
        let m = inb.iter().map(|r| r.took).max().unwrap_or(0);
        line.push_str(&format!("[{}:{}/{}e m{}]", b * bucket_ms, inb.len(), e, m));
    }
    println!("QA2C-HAMMER {label}: buckets {line}");
    assert_eq!(wrong, 0, "a wrong answer");
}

/// Kill storm: `QA2C_KILLS` times, every `QA2C_EVERY_MS`, every backend of the database is terminated while `QA2C_CALLERS` callers hammer
/// (`QA2C_THINK_MS` between calls) a pool of `QA2C_POOL`. `QA2C_WINDOW_MS` 0 is the old policy. Prints errors per kill event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: QA2C_* environment, prints a table"]
async fn qa_sraw2c_lab_kill_storm() {
    let _ = NEEDS_DATABASE;
    if std::env::var("QA2C_LAB").is_err() {
        return; // a lab: the database tier only checks that it builds and starts; QA2C_LAB=1 runs it
    }
    let (db, rows) = seeded().await;
    let name = database_of(db.url());
    let window = Duration::from_millis(env_u64("QA2C_WINDOW_MS", 5000));
    let kills = env_u64("QA2C_KILLS", 10);
    let every = Duration::from_millis(env_u64("QA2C_EVERY_MS", 1000));
    let pool = Arc::new(
        PgPool::build(
            &db.config(env_u64("QA2C_POOL", 4) as usize)
                .with_socket_guard(SocketGuard::production())
                .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
                .with_verify_idle_after(window),
        )
        .unwrap(),
    );
    let run = every * (kills as u32 + 1);
    let killer = tokio::spawn(async move {
        let mut adm = admin().await;
        tokio::time::sleep(every).await;
        for _ in 0..kills {
            kill_all(&mut adm, &name).await;
            tokio::time::sleep(every).await;
        }
    });
    let recs = hammer(
        pool.clone(),
        Arc::new(rows),
        env_u64("QA2C_CALLERS", 8) as usize,
        run,
        Duration::from_millis(env_u64("QA2C_THINK_MS", 0)),
    )
    .await;
    killer.await.unwrap();
    let label = format!(
        "kill-storm window={}ms pool={} callers={} think={}ms kills={kills}",
        window.as_millis(),
        env_u64("QA2C_POOL", 4),
        env_u64("QA2C_CALLERS", 8),
        env_u64("QA2C_THINK_MS", 0)
    );
    report(&label, &recs, 1000);
    let errors = recs.iter().filter(|r| r.error.is_some()).count();
    println!(
        "QA2C-HAMMER {label}: errors per kill event {:.2}",
        errors as f64 / kills as f64
    );
}

/// A real black hole (iptables, the netfault helper: `real_netfault` in the name keeps it out of the database tier): the hole opens at
/// `QA2C_AFTER_MS` and closes `QA2C_FOR_MS` later while callers hammer. Old policy against new.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: QA2C_* environment, prints a table; needs CAP_NET_ADMIN and VEZHA_TEST_NETFAULT=1"]
async fn real_netfault_qa_sraw2c_lab_hole_hammer() {
    let _ = NEEDS_DATABASE;
    if std::env::var("QA2C_LAB").is_err() {
        return;
    }
    let (db, rows) = seeded().await;
    let window = Duration::from_millis(env_u64("QA2C_WINDOW_MS", 5000));
    let after = Duration::from_millis(env_u64("QA2C_AFTER_MS", 2000));
    let hole_for = Duration::from_millis(env_u64("QA2C_FOR_MS", 5000));
    let run = Duration::from_millis(env_u64("QA2C_RUN_MS", 15000));
    let pool = Arc::new(
        PgPool::build(
            &db.config(env_u64("QA2C_POOL", 4) as usize)
                .with_socket_guard(SocketGuard::production())
                .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
                .with_verify_idle_after(window),
        )
        .unwrap(),
    );
    let url = db.url().to_string();
    let fault = std::thread::spawn(move || {
        let mut hole = common::netfault::NetHole::to(&url);
        std::thread::sleep(after);
        hole.open();
        std::thread::sleep(hole_for);
        hole.heal();
    });
    let recs = hammer(
        pool.clone(),
        Arc::new(rows),
        env_u64("QA2C_CALLERS", 8) as usize,
        run,
        Duration::from_millis(env_u64("QA2C_THINK_MS", 0)),
    )
    .await;
    fault.join().unwrap();
    let label = format!(
        "black-hole window={}ms pool={} callers={} hole={}ms after={}ms",
        window.as_millis(),
        env_u64("QA2C_POOL", 4),
        env_u64("QA2C_CALLERS", 8),
        hole_for.as_millis(),
        after.as_millis()
    );
    report(&label, &recs, 1000);
}

/// A plain hammer with no fault of its own (`QA2C_RUN_MS`): the server is restarted from outside by the lab's script.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: QA2C_* environment, prints a table; the server is restarted from outside"]
async fn qa_sraw2c_lab_hammer_while_the_server_restarts() {
    let _ = NEEDS_DATABASE;
    if std::env::var("QA2C_LAB").is_err() {
        return;
    }
    let (db, rows) = seeded().await;
    let window = Duration::from_millis(env_u64("QA2C_WINDOW_MS", 5000));
    let run = Duration::from_millis(env_u64("QA2C_RUN_MS", 20000));
    let pool = Arc::new(
        PgPool::build(
            &db.config(env_u64("QA2C_POOL", 4) as usize)
                .with_socket_guard(SocketGuard::production())
                .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
                .with_verify_idle_after(window),
        )
        .unwrap(),
    );
    println!("QA2C-READY");
    let recs = hammer(
        pool.clone(),
        Arc::new(rows),
        env_u64("QA2C_CALLERS", 8) as usize,
        run,
        Duration::from_millis(env_u64("QA2C_THINK_MS", 0)),
    )
    .await;
    let label = format!(
        "restart window={}ms pool={} callers={} think={}ms",
        window.as_millis(),
        env_u64("QA2C_POOL", 4),
        env_u64("QA2C_CALLERS", 8),
        env_u64("QA2C_THINK_MS", 0)
    );
    report(&label, &recs, 1000);
    std::mem::forget(db); // the server restarts under the test: the database is dropped with the container
}
