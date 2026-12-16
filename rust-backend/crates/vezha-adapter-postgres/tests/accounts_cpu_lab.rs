//! VEZHA-29 S-RAW-11b (F-4 of the S-RAW-11 QA): what ONE call of the typed lookup costs in this process, in CPU, in a debug build and in a
//! release build. Opt-in (`SRAW11B_LAB=1`), database tier, NO assertion on a clock: the numbers go to the record (`rust-backend/TESTING.md`,
//! `## VEZHA-29 S-RAW-11b`, section 5).
//!
//! The whole-request labs of the S-RAW-11 QA (and of this slice) are `cargo test` binaries, built at opt-level 0, and a request through the
//! test harness costs 6 to 12 ms of CPU of the process (the JWT verification, the router, the handler, the stub of the identity provider,
//! the pool and the driver): the request is CPU-bound there, so a lab of whole requests in a crowd measures the application's CPU in a debug
//! build, in which the typed diesel path (generic query building, monomorphised at the opt-level of the crate that uses it: this one) is many
//! times more expensive than in a release build. This lab asks the one question: what does `Accounts::by_email` (the first statement of every
//! authenticated request) cost the process per call, serial, one caller, on a warm connection, in CPU time (`/proc/self/stat`) and in wall
//! time? Run it from a debug build and from `--release` (the production profile is release): the ratio of the two is the part of the
//! crowd's cost that is the debug build's.
mod common;

use std::sync::Arc;
use std::time::Instant;

use common::NEEDS_DATABASE;
use common::accounts_db::RealAccountFixture;
use common::favorites_db::FavoritesDb;
use vezha_adapter_postgres::PgAccounts;
use vezha_application::accounts::Accounts;
use vezha_application::testing::{AccountFixture, AccountSpec};

/// User + system CPU of this process in microseconds, from `/proc/self/stat` (tick 10 ms: read it over thousands of calls).
fn process_cpu_micros() -> u128 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(rest) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return 0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let tick = |at: usize| {
        fields
            .get(at)
            .and_then(|v| v.parse::<u128>().ok())
            .unwrap_or(0)
    };
    (tick(11) + tick(12)) * 10_000
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with SRAW11B_LAB=1"]
async fn lab_the_cpu_one_typed_lookup_costs_this_process() {
    let _ = NEEDS_DATABASE;
    if std::env::var("SRAW11B_LAB").is_err() {
        eprintln!("lab skipped (SRAW11B_LAB unset)");
        return;
    }
    let calls: usize = std::env::var("SRAW11B_CALLS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6000);
    let db = FavoritesDb::create().await;
    let fx = RealAccountFixture::connect(db.url()).await;
    fx.account(AccountSpec::live("lab@qa.test")).await;
    let store = Arc::new(PgAccounts::new(db.pool(1), db.pool(1)));
    // warm: the connection is open and the statement is prepared
    for _ in 0..200 {
        assert!(store.by_email("lab@qa.test").await.unwrap().is_some());
    }
    for round in 0..3 {
        let cpu_before = process_cpu_micros();
        let at = Instant::now();
        for _ in 0..calls {
            assert!(store.by_email("lab@qa.test").await.unwrap().is_some());
        }
        let wall = at.elapsed().as_micros();
        let cpu = process_cpu_micros() - cpu_before;
        eprintln!(
            "SRAW11B-CPU round {round}: by_email x{calls}, 1 caller, 1 connection: {} us wall and {} us CPU per call (build: {})",
            wall / calls as u128,
            cpu / calls as u128,
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
        );
    }
}
