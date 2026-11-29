//! VEZHA-35 PG0b QA: what a checkout of the pool costs, and what the connection-string edge cases do on a real server.
//! Measurements print with `cargo test -p vezha-adapter-postgres --test qa_pg0b_measure -- --ignored --nocapture`.
mod common;

use std::time::{Duration, Instant};

use common::{NEEDS_DATABASE, config, current_setting, database_url};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use vezha_adapter_postgres::PgPool;

/// Every checkout of an idle connection runs the `Verified` recycle, which is one `SELECT 1` round trip on the server
/// before the caller's own statement (QA finding F3). This test prints the measured cost: a bare connection's
/// `SELECT 1`, a checkout alone, and a checkout plus the statement. The only assertions: it completes, and a sequential
/// caller keeps ONE connection.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_measure_the_cost_of_a_checkout() {
    let _ = NEEDS_DATABASE;
    const N: u32 = 2000;
    let mut bare = AsyncPgConnection::establish(&database_url()).await.unwrap();
    let one = || diesel::select(diesel::dsl::sql::<diesel::sql_types::Integer>("1"));
    let t = Instant::now();
    for _ in 0..N {
        one().get_result::<i32>(&mut bare).await.unwrap();
    }
    let bare_us = t.elapsed().as_micros() as f64 / f64::from(N);
    let pool = PgPool::build(&config(&database_url(), 2)).unwrap();
    drop(pool.get().await.unwrap());
    let t = Instant::now();
    for _ in 0..N {
        drop(pool.get().await.unwrap());
    }
    let checkout_us = t.elapsed().as_micros() as f64 / f64::from(N);
    let t = Instant::now();
    for _ in 0..N {
        let mut c = pool.get().await.unwrap();
        one().get_result::<i32>(&mut *c).await.unwrap();
    }
    let both_us = t.elapsed().as_micros() as f64 / f64::from(N);
    eprintln!(
        "qa checkout cost: bare SELECT 1 {bare_us:.0} us; checkout alone {checkout_us:.0} us; checkout + SELECT 1 {both_us:.0} us (x{:.2} of the bare statement)",
        both_us / bare_us
    );
    assert_eq!(
        pool.stats().size,
        1,
        "a sequential caller keeps one connection"
    );
}

/// What the `options` smuggling attempts and a URL fragment do on a real server (prints, asserts only that the pool's
/// own `statement_timeout` is never replaced by a smuggled one).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_measure_options_and_fragment_variants() {
    let _ = NEEDS_DATABASE;
    let base = database_url();
    for suffix in [
        "?%6Fptions=-c%20statement_timeout%3D0",
        "?OPTIONS=-c%20statement_timeout%3D0",
        "?options%00=x",
        "#frag",
        "?application_name=a%20b&options=-c%20search_path%3Dpg_catalog",
    ] {
        let url = format!("{base}{suffix}");
        let cfg = config(&url, 1).with_statement_timeout(Duration::from_millis(250));
        let dial = cfg.dial_string();
        let outcome = match PgPool::build(&cfg) {
            Err(e) => format!("build refused: {e}"),
            Ok(pool) => match pool.get().await {
                Err(e) => format!("connect failed: {e:?}"),
                Ok(mut c) => {
                    let shown = diesel::select(current_setting("statement_timeout"))
                        .get_result::<String>(&mut *c)
                        .await
                        .unwrap();
                    let path = diesel::select(current_setting("search_path"))
                        .get_result::<String>(&mut *c)
                        .await
                        .unwrap();
                    assert_ne!(
                        shown, "0",
                        "{suffix}: a smuggled options turned the timeout off"
                    );
                    format!("connected, statement_timeout={shown}, search_path={path}")
                }
            },
        };
        eprintln!(
            "qa options variant {suffix:?}: dial_string refused={} -> {outcome}",
            dial.is_err()
        );
    }
}
