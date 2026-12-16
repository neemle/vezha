//! VEZHA-29 S-RAW-11: the LAB of the user lookup of every authenticated request (the first statement of `ensure_oidc_user_db`), the OLD path
//! (the statement `http/auth_support.rs` sent on a connection of the in-tree pool, `6627b51f`) against the NEW one (`Accounts::by_email`, the
//! typed statement on the ACCOUNT pool of the repositories), on 150,000 accounts, through the production composition (`TestApp`: the same
//! pools, bounds and plan-cache mode as the process).
//!
//! The acceptance is D9 of the raw-SQL plan (no plan regression: `accounts_plans.rs` of the adapter; p95 within +10 % of the OLD statement's).
//! Two models are measured, in rounds that ALTERNATE the arms in one process (the starting arm rotates, a median over the rounds of each
//! round's percentile: the host is shared and its speed moves by a factor of two between half hours):
//!
//! * `lookup`: the statement alone, N concurrent callers each asking for accounts at random (what the move changed);
//! * `request`: what ONE authenticated request asks of the database before its handler runs: the user lookup, then the account standing
//!   (`ClusterAccess::account_standing`, on the account pool in every arm). In the NEW arm both statements are on the account pool, in the
//!   OLD arm the lookup was on the in-tree pool (ten): this is the cell that says whether the account pool of the size it has is enough or
//!   the lookup needs a bigger one (the brief: reuse a class unless MEASURED necessary).
//!
//! The arms: `OLD`, `NEW` (the production composition as it is built: the account pool of `ACCOUNT_POOL_MAX_SIZE` connections) and, with
//! `SRAW11_SIZES=3,4,6`, one arm per size that rebuilds the account class with THAT many connections (the lookup and the standing read share
//! the pool, as the production composition does), so the size can be chosen by measurement without a rebuild per size.
//!
//! **VEZHA-29 S-RAW-11b (F-4 of the S-RAW-11 QA): the topology of the arms.** `TestApp` builds every pool from the in-tree size of a test
//! process (`TEST_POOL_MAX_SIZE`, four), and every adapter class is `min(that, its own size)`: the OLD arm's lookup used to run on a pool of
//! FOUR (the business API's is ten) and its standing read on the production account class (the new size, not the old two), and the
//! "production" arm's account class was `min(4, size)`. The OLD arm now owns its pools as the old code composed them (an in-tree pool of
//! ten for the lookup, an account class of two for the standing read), and the labs that go through `TestApp` give it the production
//! composition with `SRAW11B_LAB_BUSINESS_POOL=10` (the seam of `pg_pool::lab_pool_size`, test builds only).
//!
//! Opt-in (`SRAW11_LAB=1`), database tier, no assertion on a clock; the numbers go to the record (`rust-backend/TESTING.md`,
//! `## VEZHA-29 S-RAW-11` and `## VEZHA-29 S-RAW-11b`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use vezha_application::{Accounts, ClusterAccess};

use crate::connect_postgres;
use crate::http_harness::TestApp;
use crate::pg_pool::PoolConfig;
use crate::pg_test_harness::TestDb;

/// The statement of `load_user_by_email` as the backend sent it before the move.
const OLD_BY_EMAIL: &str = "SELECT id, email, password, name, is_admin, created_at, license_level, \
     license_expires_at, platform_paused, ip_mismatch_policy, blocked_at, deleted_at \
     FROM app_users WHERE email = $1";

const ACCOUNTS: usize = 150_000;

/// One arm of the lab.
enum Arm {
    /// The OLD production topology (VEZHA-29 S-RAW-11b, F-4 of the S-RAW-11 QA): the statement of the old code on a connection of an in-tree
    /// pool of `OLD_IN_TREE_POOL` (ten, the size of the business API's in-tree pool: `TestApp`'s own is four, `TEST_POOL_MAX_SIZE`, so the
    /// arm used to give the old lookup four connections and the standing read, on the PRODUCTION account class, the new size), and the
    /// standing read on an account class of `OLD_ACCOUNT_POOL` connections (two, what PG2c-4 had before this slice).
    Old {
        pool: crate::pg_pool::PgPool,
        access: Arc<dyn ClusterAccess>,
    },
    /// The production composition as built.
    Production,
    /// An account class of its own size, built here: the port and the access read over ONE pool of that many connections.
    Sized {
        accounts: Arc<dyn Accounts>,
        access: Arc<dyn ClusterAccess>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Model {
    Lookup,
    Request,
}

/// The size of the in-tree pool of a business-api process (`PoolConfig::default_max_size`).
const OLD_IN_TREE_POOL: usize = 10;
/// The account class before S-RAW-11 (it carried the standing read alone).
const OLD_ACCOUNT_POOL: usize = 2;

/// The standing read over an account class of `size` connections and a directory pool, as the production composition builds them.
fn access_over(url: &str, size: usize) -> (vezha_adapter_postgres::PgPool, Arc<dyn ClusterAccess>) {
    let mut account = crate::bootstrap::config::account_pool_config(url, 64)
        .expect("the account pool's configuration");
    account.max_size = size;
    let account = vezha_adapter_postgres::PgPool::build(&account).expect("the account pool");
    let directory = vezha_adapter_postgres::PgPool::build(
        &crate::bootstrap::config::repository_pool_config(url, 10)
            .expect("the directory pool's configuration"),
    )
    .expect("the directory pool");
    let access: Arc<dyn ClusterAccess> = Arc::new(
        vezha_adapter_postgres::PgClusterAccess::new(directory).with_account_pool(account.clone()),
    );
    (account, access)
}

async fn old_lookup(pool: &crate::pg_pool::PgPool, email: &str) -> bool {
    let conn = pool.get().await.expect("an in-tree connection");
    let client: &tokio_postgres::Client = &conn;
    client
        .query_opt(OLD_BY_EMAIL, &[&email])
        .await
        .expect("the old statement")
        .map(|row| crate::user_from_row(&row))
        .is_some()
}

async fn one(state: &crate::AppState, arm: &Arm, model: Model, email: &str, id: uuid::Uuid) {
    let (found, access): (bool, Arc<dyn ClusterAccess>) = match arm {
        Arm::Old { pool, access } => (old_lookup(pool, email).await, access.clone()),
        Arm::Production => (
            state
                .ports
                .accounts
                .by_email(email)
                .await
                .expect("the port's lookup")
                .is_some(),
            state.ports.cluster_access.clone(),
        ),
        Arm::Sized { accounts, access } => (
            accounts
                .by_email(email)
                .await
                .expect("the port's lookup")
                .is_some(),
            access.clone(),
        ),
    };
    assert!(found, "the account is there");
    if model == Model::Request {
        access
            .account_standing(id)
            .await
            .expect("the standing")
            .expect("a row");
    }
}

fn email_of(n: usize) -> String {
    format!("user{n}@lab.test")
}

/// (sorted latencies of every call in microseconds, wall seconds)
async fn cell(
    state: &Arc<crate::AppState>,
    arm: &Arc<Arm>,
    model: Model,
    callers: usize,
    total: usize,
    ids: &Arc<Vec<uuid::Uuid>>,
) -> (Vec<u64>, f64) {
    let per_caller = total / callers;
    let started = Instant::now();
    let mut tasks = Vec::new();
    for caller in 0..callers {
        let (state, ids, arm) = (state.clone(), ids.clone(), arm.clone());
        tasks.push(tokio::spawn(async move {
            let mut latencies = Vec::with_capacity(per_caller);
            let mut seed =
                0x9E37_79B9_7F4A_7C15_u64 ^ (caller as u64 + 1).wrapping_mul(0xD1B5_4A32_D192_ED03);
            for _ in 0..per_caller {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let n = (seed % ACCOUNTS as u64) as usize;
                let at = Instant::now();
                one(&state, &arm, model, &email_of(n), ids[n % ids.len()]).await;
                latencies.push(at.elapsed().as_micros() as u64);
            }
            latencies
        }));
    }
    let mut all = Vec::with_capacity(total);
    for task in tasks {
        all.extend(task.await.expect("a caller"));
    }
    let wall = started.elapsed().as_secs_f64();
    all.sort_unstable();
    (all, wall)
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    sorted[((sorted.len() as f64 * p) as usize).min(sorted.len() - 1)]
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with SRAW11_LAB=1"]
async fn sraw11_lab_the_user_lookup_of_every_request_old_path_against_the_new() {
    if std::env::var("SRAW11_LAB").is_err() {
        return;
    }
    let db = TestDb::create().await.expect("create the test database");
    let url = db.url().to_string();
    let probe = connect_postgres(&url, "sraw11-lab")
        .await
        .expect("connect to the test database");
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name) \
               SELECT md5('u' || n)::uuid, 'user' || n || '@lab.test', 'x', 'u' FROM generate_series(0, {}) n; ANALYZE app_users",
            ACCOUNTS - 1
        ))
        .await
        .expect("seed the accounts");
    let ids: Arc<Vec<uuid::Uuid>> = Arc::new(
        probe
            .query(
                "SELECT md5('u' || n)::uuid FROM generate_series(0, 4095) n",
                &[],
            )
            .await
            .expect("some ids")
            .iter()
            .map(|r| r.get::<_, uuid::Uuid>(0))
            .collect(),
    );
    let app = TestApp::with_database(db).await;
    let state = app.state.clone();
    // the arms: the old statement, the production composition, and one account class per size asked for
    let old_pool =
        crate::pg_pool::PgPool::with_config(&url, "sraw11-old", PoolConfig::new(OLD_IN_TREE_POOL))
            .await
            .expect("the old in-tree pool");
    let (_, old_access) = access_over(&url, OLD_ACCOUNT_POOL);
    let mut arms: Vec<(String, Arc<Arm>)> = vec![
        (
            "OLD ".to_string(),
            Arc::new(Arm::Old {
                pool: old_pool,
                access: old_access,
            }),
        ),
        (
            format!("NEW{:>2}", crate::bootstrap::config::ACCOUNT_POOL_MAX_SIZE),
            Arc::new(Arm::Production),
        ),
    ];
    for size in std::env::var("SRAW11_SIZES")
        .unwrap_or_default()
        .split(',')
        .filter_map(|s| s.trim().parse::<usize>().ok())
    {
        let (account, access) = access_over(&url, size);
        let favorites = vezha_adapter_postgres::PgPool::build(
            &crate::bootstrap::config::favorites_pool_config(&url, 10)
                .expect("the favourites pool's configuration"),
        )
        .expect("the favourites pool");
        arms.push((
            format!("NEW{size:>2}"),
            Arc::new(Arm::Sized {
                accounts: Arc::new(vezha_adapter_postgres::PgAccounts::new(account, favorites)),
                access,
            }),
        ));
    }
    // the ids the standing read asks about are `md5('u' || (n % 4096))`: they exist; the lookups ask for random accounts of all 150,000
    let rounds: usize = std::env::var("SRAW11_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(7);
    let callers_list: Vec<usize> = std::env::var("SRAW11_CALLERS")
        .ok()
        .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
        .unwrap_or_else(|| vec![1, 8, 32, 128]);
    for model in [Model::Lookup, Model::Request] {
        for &callers in &callers_list {
            let total = if callers == 1 { 6_000 } else { 12_000 };
            // warm every arm (the pools open their connections, the statements are prepared)
            for (_, arm) in &arms {
                let _ = cell(&state, arm, model, callers.min(8), 800, &ids).await;
            }
            let n = arms.len();
            let mut p50 = vec![vec![]; n];
            let mut p95 = vec![vec![]; n];
            let mut p99 = vec![vec![]; n];
            let mut tput = vec![vec![]; n];
            for round in 0..rounds {
                // the starting arm rotates, so that no arm is always first (or always right after the heaviest one)
                for k in 0..n {
                    let slot = (round + k) % n;
                    let (sorted, wall) =
                        cell(&state, &arms[slot].1, model, callers, total, &ids).await;
                    p50[slot].push(percentile(&sorted, 0.50) as f64);
                    p95[slot].push(percentile(&sorted, 0.95) as f64);
                    p99[slot].push(percentile(&sorted, 0.99) as f64);
                    tput[slot].push(sorted.len() as f64 / wall);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
            let old_p95 = median(p95[0].clone());
            for (slot, (label, _)) in arms.iter().enumerate() {
                eprintln!(
                    "sraw11 lab {model:?} callers {callers:>3}: {label} p50 {:>7.0} us  p95 {:>7.0} us  p99 {:>7.0} us  {:>7.0} /s  p95/old {:.3}",
                    median(p50[slot].clone()),
                    median(p95[slot].clone()),
                    median(p99[slot].clone()),
                    median(tput[slot].clone()),
                    median(p95[slot].clone()) / old_p95
                );
            }
        }
    }
}
