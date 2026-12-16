//! VEZHA-29 S-RAW-11 QA: the lab of the account pool's isolation, written by the QA role. Opt-in (`SRAW11_QA_LAB=1`), database tier, NO
//! assertion on a clock: the numbers go to the record.
//!
//! The question: the ACCOUNT pool (four connections) carries the user lookup AND the account standing of EVERY authenticated request and
//! was kept for `app_users` alone ("no writer, no gate read, nothing that can hold a connection"). Since S-RAW-11 it also carries
//! `legacy_by_email` (a join of the legacy `users` / `customers` over `lower(users.email)`, which has no index in the legacy schema the
//! baseline does not even create) for every sign-in of an e-mail no account holds. On a deployment that HAS the legacy tables that read is a
//! sequential scan: how long does it hold a connection, and what does a burst of first sign-ins do to the lookups that share the pool?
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
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    all.sort_unstable();
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_lab_a_burst_of_first_sign_ins_on_a_deployment_with_the_legacy_tables_against_the_lookups()
 {
    let _ = NEEDS_DATABASE;
    if std::env::var("SRAW11_QA_LAB").is_err() {
        eprintln!("qa lab skipped (SRAW11_QA_LAB unset)");
        return;
    }
    let rows: usize = std::env::var("SRAW11_QA_LEGACY_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300_000);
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
    let store = Arc::new(PgAccounts::new(db.pool(4), db.pool(2)));
    // one legacy read alone
    let mut alone = Vec::new();
    for _ in 0..5 {
        let at = Instant::now();
        let found = store
            .legacy_by_email("nobody@lab.test")
            .await
            .expect("legacy");
        assert!(found.is_none());
        alone.push(at.elapsed().as_millis() as u64);
    }
    eprintln!(
        "legacy_by_email of an unknown e-mail over {rows} legacy users, alone, ms: {alone:?}"
    );
    // the lookups alone
    let base = lookups(&store, 8, 300).await;
    eprintln!(
        "by_email, 8 callers, no legacy load: p50 {} us, p95 {} us, max {} us",
        percentile(&base, 0.5),
        percentile(&base, 0.95),
        base.last().unwrap()
    );
    for legacy_callers in [1usize, 2, 4, 12] {
        let stop = Arc::new(AtomicBool::new(false));
        let mut bg = Vec::new();
        for _ in 0..legacy_callers {
            let (store, stop) = (store.clone(), stop.clone());
            bg.push(tokio::spawn(async move {
                let mut n = 0u32;
                while !stop.load(Ordering::SeqCst) {
                    let _ = store.legacy_by_email("nobody@lab.test").await;
                    n += 1;
                }
                n
            }));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let loaded = lookups(&store, 8, 100).await;
        stop.store(true, Ordering::SeqCst);
        let mut legacy_done = 0;
        for b in bg {
            legacy_done += b.await.unwrap();
        }
        eprintln!(
            "by_email, 8 callers, {legacy_callers} first-sign-in loops running ({legacy_done} legacy reads done): p50 {} us, p95 {} us, max {} us",
            percentile(&loaded, 0.5),
            percentile(&loaded, 0.95),
            loaded.last().unwrap()
        );
    }
}
