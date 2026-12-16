//! VEZHA-29 S-RAW-11b (F-1 of the S-RAW-11 QA): the lab that shows the legacy read no longer moves the lookup. Opt-in (`SRAW11B_LAB=1`),
//! database tier, NO assertion on a clock: the numbers go to the record (`rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-11b`, section 3).
//!
//! The question of the QA's lab (`qa_sraw11_lab.rs`, which this one extends): a deployment that has the legacy `users` / `customers`
//! tables answers the first sign-in of an e-mail no account holds with a sequential scan (no index on `lower(users.email)`), 121 to 152 ms
//! over 300,000 legacy users. On the ACCOUNT pool, which the lookup and the standing read of every request share, 4 first sign-ins in flight
//! took the lookup's p95 from 6.8 to 181 ms and 12 took its p50 from 3.9 to 547 ms. Two arms, ALTERNATING in one process:
//!
//! * `BEFORE`: the old placement, reproduced by giving the repository ONE pool for both (`PgAccounts::new(pool, pool)`: the legacy read and
//!   the lookup meet on the same connections, exactly what the legacy read on the account pool was);
//! * `AFTER`: the production composition (`PgAccounts::new(account pool, favourites pool)`: the legacy read on the favourites pool).
//!
//! For each arm: the lookups of 8 callers with 0, 1, 4 and 12 first-sign-in loops running (the legacy read in a loop each), p50 / p95 / max
//! of the lookups, and the number of legacy reads done meanwhile. The medians of `SRAW11B_ROUNDS` (3) rounds.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::accounts_db::RealAccountFixture;
use common::favorites_db::FavoritesDb;
use diesel_async::SimpleAsyncConnection;
use vezha_adapter_postgres::PgAccounts;
use vezha_application::accounts::Accounts;
use vezha_application::testing::{AccountFixture, AccountSpec};

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[(((sorted.len() - 1) as f64) * p).round() as usize]
}

fn median(mut values: Vec<u64>) -> u64 {
    values.sort_unstable();
    values[values.len() / 2]
}

async fn lookups(store: &Arc<PgAccounts>, callers: usize, each: usize) -> Vec<u64> {
    let mut tasks = Vec::new();
    for _ in 0..callers {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let mut micros = Vec::with_capacity(each);
            for _ in 0..each {
                let at = Instant::now();
                let row = store.by_email("lab@qa.test").await.expect("a lookup");
                assert!(row.is_some());
                micros.push(at.elapsed().as_micros() as u64);
            }
            micros
        }));
    }
    let mut all = Vec::new();
    for task in tasks {
        all.extend(task.await.unwrap());
    }
    all.sort_unstable();
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with SRAW11B_LAB=1"]
async fn lab_the_legacy_read_of_a_burst_of_first_sign_ins_before_and_after_it_left_the_account_pool()
 {
    let _ = NEEDS_DATABASE;
    if std::env::var("SRAW11B_LAB").is_err() {
        eprintln!("lab skipped (SRAW11B_LAB unset)");
        return;
    }
    let rows: usize = std::env::var("SRAW11B_LEGACY_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300_000);
    let rounds: usize = std::env::var("SRAW11B_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let db = FavoritesDb::create().await;
    let fx = RealAccountFixture::connect(db.url()).await;
    fx.account(AccountSpec::live("lab@qa.test")).await;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
         CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
         INSERT INTO customers VALUES ('00000000-0000-4000-8000-000000000001', 'Total', NULL, false); \
         INSERT INTO users SELECT gen_random_uuid(), '00000000-0000-4000-8000-000000000001', 'legacy' || g || '@lab.test', 'h', 'n', false, now() FROM generate_series(1, {rows}) g; \
         ANALYZE users; ANALYZE customers;"
    ))
    .await
    .expect("the legacy tables");
    // `SRAW11B_NO_PARALLEL=1`: the database's own scans use one process each (what `SET LOCAL max_parallel_workers_per_gather = 0` in the
    // legacy read's transaction would make of them): the part of the lookup's cost that is the SERVER's CPU shared with the scans
    if std::env::var("SRAW11B_NO_PARALLEL").is_ok() {
        let name = db
            .url()
            .rsplit('/')
            .next()
            .and_then(|tail| tail.split('?').next())
            .expect("the database name");
        conn.batch_execute(&format!(
            "ALTER DATABASE \"{name}\" SET max_parallel_workers_per_gather = 0"
        ))
        .await
        .expect("no parallel scans");
        eprintln!("SRAW11B-F1 the database's scans are not parallel");
    }
    // the production sizes: the account class (the size it has in the budget of this tree) and the favourites class (2)
    let account_size: usize = std::env::var("SRAW11B_ACCOUNT_SIZE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    let shared = db.pool(account_size);
    let before = Arc::new(PgAccounts::new(shared.clone(), shared));
    let after = Arc::new(PgAccounts::new(db.pool(account_size), db.pool(2)));
    let arms: [(&str, &Arc<PgAccounts>); 2] = [
        ("BEFORE (one pool)", &before),
        ("AFTER (favourites)", &after),
    ];

    // one legacy read alone, each arm
    for (label, store) in arms {
        let mut alone = Vec::new();
        for _ in 0..5 {
            let at = Instant::now();
            assert!(
                store
                    .legacy_by_email("nobody@lab.test")
                    .await
                    .expect("legacy")
                    .is_none()
            );
            alone.push(at.elapsed().as_millis() as u64);
        }
        eprintln!("SRAW11B-F1 {label}: one legacy read alone over {rows} users, ms: {alone:?}");
    }
    for loops in [0usize, 1, 4, 12] {
        let mut p50 = vec![Vec::new(); 2];
        let mut p95 = vec![Vec::new(); 2];
        let mut max = vec![Vec::new(); 2];
        let mut legacy_done = vec![Vec::new(); 2];
        for round in 0..rounds {
            for k in 0..2 {
                // the starting arm rotates
                let slot = (round + k) % 2;
                let store = arms[slot].1;
                let stop = Arc::new(AtomicBool::new(false));
                let mut background = Vec::new();
                for _ in 0..loops {
                    let (store, stop) = (store.clone(), stop.clone());
                    background.push(tokio::spawn(async move {
                        let mut done = 0u64;
                        while !stop.load(Ordering::SeqCst) {
                            let _ = store.legacy_by_email("nobody@lab.test").await;
                            done += 1;
                        }
                        done
                    }));
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
                let measured = lookups(store, 8, 150).await;
                stop.store(true, Ordering::SeqCst);
                let mut done = 0;
                for b in background {
                    done += b.await.unwrap();
                }
                p50[slot].push(percentile(&measured, 0.5));
                p95[slot].push(percentile(&measured, 0.95));
                max[slot].push(*measured.last().unwrap());
                legacy_done[slot].push(done);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        for (slot, (label, _)) in arms.iter().enumerate() {
            eprintln!(
                "SRAW11B-F1 {label}: 8 lookup callers, {loops:>2} first-sign-in loops: lookup p50 {:>7} us  p95 {:>7} us  max {:>7} us  ({} legacy reads meanwhile, median of {rounds})",
                median(p50[slot].clone()),
                median(p95[slot].clone()),
                median(max[slot].clone()),
                median(legacy_done[slot].clone())
            );
        }
    }
}
