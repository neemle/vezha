//! VEZHA-29 S-RAW-11b QA lab (opt-in with `QB_LAB=1`, no assertion on a clock): what the legacy read costs the OTHER callers of the
//! favourites class now that it runs there. The class has TWO connections in production and carries the licence writes of the
//! administrators, the provisioning of every first sign-in and the favourites; a crowd of first sign-ins of people the legacy tables do not
//! know (each one a legacy read: a sequential scan of the legacy `users`) queues in front of them.
//!
//! Prints the p50 / p95 / max of the licence unit `pause` / `unpause` (what an administrator waits for) with no legacy reader and with N
//! readers in a loop, and the number of legacy reads that were served in the window.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::favorites_db::FavoritesDb;
use common::licences_db::RealLicenceFixture;
use diesel_async::SimpleAsyncConnection;
use vezha_adapter_postgres::{PgAccounts, PgLicences, PgPool};
use vezha_application::accounts::Accounts;
use vezha_application::licences::Licences;
use vezha_application::testing::{LicenceFixture, LifecycleLicenceSpec};

fn percentile(sorted: &[u128], p: f64) -> u128 {
    sorted[(((sorted.len() - 1) as f64) * p) as usize]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with QB_LAB=1"]
async fn qb_lab_the_legacy_reads_beside_the_licence_writes_on_the_favourites_class() {
    if std::env::var("QB_LAB").is_err() {
        return;
    }
    let rows: usize = std::env::var("QB_LEGACY_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300_000);
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
         CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
         INSERT INTO customers VALUES ('00000000-0000-4000-8000-000000000001', 'Level360', NULL, false); \
         INSERT INTO users SELECT gen_random_uuid(), '00000000-0000-4000-8000-000000000001', 'legacy' || g || '@qb.test', 'h', 'L' || g, false, now() FROM generate_series(1, {rows}) g; \
         ANALYZE users"
    ))
    .await
    .expect("legacy tables");
    let fx = RealLicenceFixture::connect(db.url()).await;
    let customer = fx.account().await;
    let licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    // the production sizes: the favourites class two connections, the account class eight
    let mut config = common::config(db.url(), 2);
    config.acquire_timeout = Duration::from_secs(30);
    let favourites: PgPool = PgPool::build(&config).expect("favourites");
    let mut config = common::config(db.url(), 8);
    config.acquire_timeout = Duration::from_secs(30);
    let account: PgPool = PgPool::build(&config).expect("account");
    let accounts = Arc::new(PgAccounts::new(account, favourites.clone()));
    let licences = Arc::new(PgLicences::new(favourites));

    for readers in [0usize, 2, 12] {
        let stop = Arc::new(AtomicBool::new(false));
        let served = Arc::new(AtomicUsize::new(0));
        let failed = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for r in 0..readers {
            let (accounts, stop, served, failed) = (
                accounts.clone(),
                stop.clone(),
                served.clone(),
                failed.clone(),
            );
            tasks.push(tokio::spawn(async move {
                let mut i = 0usize;
                while !stop.load(Ordering::SeqCst) {
                    i += 1;
                    match accounts
                        .legacy_by_email(&format!("stranger{r}x{i}@qb.test"))
                        .await
                    {
                        Ok(_) => served.fetch_add(1, Ordering::SeqCst),
                        Err(_) => failed.fetch_add(1, Ordering::SeqCst),
                    };
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut micros = Vec::new();
        let mut errors = 0usize;
        let window = Instant::now();
        while window.elapsed() < Duration::from_secs(8) {
            let at = Instant::now();
            let ok = if micros.len() % 2 == 0 {
                licences.pause(licence, "lab").await.is_ok()
            } else {
                licences.unpause(licence).await.is_ok()
            };
            if !ok {
                errors += 1;
            }
            micros.push(at.elapsed().as_micros());
        }
        stop.store(true, Ordering::SeqCst);
        for t in tasks {
            let _ = t.await;
        }
        micros.sort_unstable();
        eprintln!(
            "QB-FAVLAB legacy rows {rows}, {readers} legacy readers: licence unit p50 {} us p95 {} us max {} us over {} calls ({} errors); legacy reads served {} failed {} in 8.3 s",
            percentile(&micros, 0.5),
            percentile(&micros, 0.95),
            micros.last().unwrap(),
            micros.len(),
            errors,
            served.load(Ordering::SeqCst),
            failed.load(Ordering::SeqCst)
        );
    }
}
