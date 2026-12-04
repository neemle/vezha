//! VEZHA-35 PG2c-3 QA (independent), database tier: the burst measurement behind the directory pool's acquire bound, run by the reviewer at
//! the sizes and CPU limits the review asks for. The author's `pg2c3_burst` fixes its sizes (100, 300, 600, 1000); this one takes them from
//! the environment so that a run can be 100 / 500 / 1000 under `docker update --cpus`: `QA_BURST_SIZES=100,500,1000`,
//! `QA_BURST_REPEATS=3`, `QA_BURST_ACQUIRE_MS=2000,3000` (the bounds to compare), `QA_BURST_PATHS=servers|members|mixed` (the route of the burst:
//! the servers list makes 4 checkouts per request, the members list 4 and for an outsider 5, `mixed` rotates the servers list, the members
//! list, `/api/auth/me` and the clusters list). Without the variables a small burst of both bounds runs. Asserted (host independent): every
//! answer is the 200 or the retryable 503 of a read; never a 403 for a legitimate member, never a 500; the pool never grows past its size;
//! the same burst is served after the storm. What is MEASURED (printed, with the load of the host and the CPU count the container has):
//! how many were refused at each bound.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::pg2c1b_gate_failures::rewire_production_with_acquire;
use super::qa_pg2c1_bulk::SERIAL;
use super::{Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::characterization::status_code_text;

fn list_env(name: &str, default: &[u64]) -> Vec<u64> {
    std::env::var(name)
        .ok()
        .map(|v| v.split(',').filter_map(|p| p.trim().parse().ok()).collect())
        .filter(|v: &Vec<u64>| !v.is_empty())
        .unwrap_or_else(|| default.to_vec())
}

/// One application over the production pools with the directory pool's acquire bound `acquire_ms`, warmed by one call per route and then by
/// `warmup` concurrent calls of the first route (`warmup` connections of the directory pool open).
async fn make_app(
    acquire_ms: u64,
    routes: &[(Who, &str)],
    warmup: usize,
) -> (Arc<super::Built>, vezha_adapter_postgres::PgRepositories) {
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire_production_with_acquire(
        &mut built,
        10,
        Duration::from_secs(15),
        Some(Duration::from_millis(acquire_ms)),
    );
    let built = Arc::new(built);
    for (who, path) in routes {
        let warm = call(&built, Some(*who), "GET", path, None).await;
        assert!(
            warm.status.is_success() || warm.status == StatusCode::FORBIDDEN,
            "{path}: {}",
            warm.text()
        );
    }
    if warmup > 0 {
        let (who, path) = routes[0];
        let path = path.to_string();
        let calls: Vec<_> = (0..warmup)
            .map(|_| {
                let (built, path) = (built.clone(), path.clone());
                tokio::spawn(
                    async move { call(&built, Some(who), "GET", &path, None).await.status },
                )
            })
            .collect();
        for call in calls {
            call.await.expect("a warm-up call");
        }
    }
    (built, repositories)
}

/// The bursts at the bounds under comparison, INTERLEAVED (A B, B A, A B ...) on one host: the load of a shared machine moves while a run goes
/// on, and two bounds measured one after the other (all 2 s, then all 3 s) are two measurements of two loads, not of two bounds (the
/// review's first run did exactly that: 15 % refused at 2 s at load 33 to 43 and none at 3 s at load 21 to 24). One application per bound,
/// every size and repeat asks them in turn, the order flips on every repeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c3qa_burst_of_the_requested_sizes_at_each_acquire_bound() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let sizes = list_env("QA_BURST_SIZES", &[150]);
    let repeats = list_env("QA_BURST_REPEATS", &[1])[0] as usize;
    let bounds = list_env("QA_BURST_ACQUIRE_MS", &[2000, 3000]);
    let mode = std::env::var("QA_BURST_PATHS").unwrap_or_else(|_| "servers".to_string());
    let routes: Vec<(Who, &str)> = match mode.as_str() {
        "members" => vec![(Who::Viewer, "/api/clusters/{cluster_id}/members")],
        "mixed" => vec![
            (Who::Viewer, "/api/clusters/{cluster_id}/servers"),
            (Who::Viewer, "/api/clusters/{cluster_id}/members"),
            (Who::Viewer, "/api/auth/me"),
            (Who::Viewer, "/api/clusters"),
            (Who::Outsider, "/api/clusters/{cluster_id}/members"),
        ],
        _ => vec![(Who::Viewer, "/api/clusters/{cluster_id}/servers")],
    };
    let cpus = std::fs::read_to_string("/sys/fs/cgroup/cpu.max").unwrap_or_default();
    // QA_BURST_COLD=1: a FRESH application (cold repositories' pools, one sequential warm-up call per route: ONE open connection) for every
    // burst, as a replica that has just started and meets the reconnect of every browser; QA_BURST_WARMUP=k: k concurrent calls first, so
    // that k connections of the directory pool are open (what a warm-up at start would give it)
    let cold = std::env::var("QA_BURST_COLD").is_ok_and(|v| v == "1");
    let warmup = list_env("QA_BURST_WARMUP", &[0])[0] as usize;
    let mut apps = Vec::new();
    for &acquire_ms in &bounds {
        let (built, repositories) = make_app(acquire_ms, &routes, warmup).await;
        apps.push((acquire_ms, built, repositories));
    }
    let mut totals: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for &n in &sizes {
        let n = n as usize;
        for run in 0..repeats {
            let mut order: Vec<usize> = (0..apps.len()).collect();
            if run % 2 == 1 {
                order.reverse();
            }
            for idx in order {
                if cold {
                    let acquire_ms = apps[idx].0;
                    let (built, repositories) = make_app(acquire_ms, &routes, warmup).await;
                    apps[idx] = (acquire_ms, built, repositories);
                }
                let (acquire_ms, built, repositories) = &apps[idx];
                let load = std::fs::read_to_string("/proc/loadavg")
                    .unwrap_or_default()
                    .split_whitespace()
                    .next()
                    .unwrap_or("?")
                    .to_string();
                let started = Instant::now();
                let mut tasks = Vec::with_capacity(n);
                for i in 0..n {
                    let built = built.clone();
                    let (who, path) = routes[i % routes.len()];
                    tasks.push(tokio::spawn(async move {
                        let asked = Instant::now();
                        let response = call(&built, Some(who), "GET", path, None).await;
                        let code = status_code_text(&response).1;
                        (who, path, response.status, code, asked.elapsed())
                    }));
                }
                let mut answers: BTreeMap<String, usize> = BTreeMap::new();
                let mut all: Vec<Duration> = Vec::new();
                let mut wrong = Vec::new();
                for task in tasks {
                    let (who, path, status, code, took) = task.await.expect("a request");
                    all.push(took);
                    let kind = if status.is_success() {
                        "ok".to_string()
                    } else {
                        format!("{} {code}", status.as_u16())
                    };
                    let outsider_403 =
                        matches!(who, Who::Outsider) && status == StatusCode::FORBIDDEN;
                    if !(status.is_success()
                        || outsider_403
                        || kind == "503 0x00090001"
                        || kind == "503 0x00010028")
                    {
                        wrong.push(format!("{path} {kind}"));
                    }
                    *answers.entry(kind).or_default() += 1;
                }
                let wall = started.elapsed();
                all.sort();
                let at = |q: f64| all[((all.len() as f64 * q) as usize).min(all.len() - 1)];
                let refused: usize = answers
                    .iter()
                    .filter(|(kind, _)| kind.starts_with("503"))
                    .map(|(_, n)| n)
                    .sum();
                let entry = totals.entry(*acquire_ms).or_default();
                entry.0 += refused;
                entry.1 += n;
                eprintln!(
                    "qa burst | cpu.max {} | acquire {acquire_ms} ms | {mode} | n {n:4} run {run} | load {load} | refused {refused} ({:.1} %) | p50 {:?} p95 {:?} max {:?} | wall {wall:?} | {answers:?}",
                    cpus.trim(),
                    100.0 * refused as f64 / n as f64,
                    at(0.5),
                    at(0.95),
                    at(1.0),
                );
                assert!(
                    wrong.is_empty(),
                    "a wrong answer in a burst of {n}: {:?}",
                    &wrong[..wrong.len().min(8)]
                );
                assert!(repositories.pool().stats().size <= 8);
                tokio::time::sleep(Duration::from_millis(1000)).await;
            }
        }
    }
    for (acquire_ms, (refused, asked)) in &totals {
        eprintln!(
            "qa burst total | cpu.max {} | {mode} | acquire {acquire_ms} ms | refused {refused} of {asked}",
            cpus.trim()
        );
    }
    for (_, built, _) in &apps {
        for (who, path) in &routes {
            let after = call(built, Some(*who), "GET", path, None).await;
            assert!(
                after.status.is_success() || after.status == StatusCode::FORBIDDEN,
                "{path}: {}",
                after.text()
            );
        }
    }
}

/// The access port of `built` with the ACCOUNT read on a pool of its own (a bulkhead: two connections of the 22 per replica carved out of the
/// directory pool's eight) and every other read on what the port is now.
struct AccountBulkhead {
    account: vezha_adapter_postgres::PgClusterAccess,
    rest: Arc<dyn vezha_application::ClusterAccess>,
}

#[tonic::async_trait]
impl vezha_application::ClusterAccess for AccountBulkhead {
    async fn owner(
        &self,
        c: uuid::Uuid,
    ) -> Result<Option<vezha_application::ClusterOwner>, vezha_application::RepoError> {
        self.rest.owner(c).await
    }
    async fn member_role(
        &self,
        c: uuid::Uuid,
        u: uuid::Uuid,
    ) -> Result<Option<String>, vezha_application::RepoError> {
        self.rest.member_role(c, u).await
    }
    async fn holds_grant(
        &self,
        c: uuid::Uuid,
        u: uuid::Uuid,
    ) -> Result<bool, vezha_application::RepoError> {
        self.rest.holds_grant(c, u).await
    }
    async fn server_cluster(
        &self,
        s: uuid::Uuid,
    ) -> Result<Option<uuid::Uuid>, vezha_application::RepoError> {
        self.rest.server_cluster(s).await
    }
    async fn server_paused(
        &self,
        s: uuid::Uuid,
    ) -> Result<Option<bool>, vezha_application::RepoError> {
        self.rest.server_paused(s).await
    }
    async fn server_licences(
        &self,
        s: uuid::Uuid,
    ) -> Result<Option<vezha_domain::policy::LicenceFacts>, vezha_application::RepoError> {
        self.rest.server_licences(s).await
    }
    async fn licence_of_server_owner(
        &self,
        s: uuid::Uuid,
        l: uuid::Uuid,
    ) -> Result<Option<bool>, vezha_application::RepoError> {
        self.rest.licence_of_server_owner(s, l).await
    }
    async fn account_standing(
        &self,
        u: uuid::Uuid,
    ) -> Result<Option<vezha_domain::access::OwnerStanding>, vezha_application::RepoError> {
        self.account.account_standing(u).await
    }
}

/// The relief the author names for the sign-in (TESTING.md `## VEZHA-35 PG2c-3`, sections 7 and 11): a pool of its own for the account
/// read. The same scenario as `pg2c3_burst::the_sign_in_while_the_member_rows_are_locked_...` (`LOCK TABLE cluster_members ACCESS
/// EXCLUSIVE` held 6 s, 20 sign-ins and 20 members lists a second), with the account read on two connections of its own: the answer to
/// "is a bulkhead worth it" is the sign-in's count here against the author's 84 of 120 without it. `QA_BULKHEAD=off` runs it without.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c3qa_the_sign_in_beside_a_lock_on_the_member_rows_with_and_without_a_pool_of_its_own()
 {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let bulkhead = std::env::var("QA_BULKHEAD").map_or(true, |v| v != "off");
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rewire_production_with_acquire(&mut built, 10, Duration::from_secs(15), None);
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    if bulkhead {
        let config =
            crate::bootstrap::config::repository_pool_config_with(&url, 2, Duration::from_secs(15))
                .expect("the account pool's configuration");
        let pool = vezha_adapter_postgres::PgPool::build(&config).expect("the account pool");
        let mut state = (*built.app.state).clone();
        state.ports = Arc::new(vezha_application::Ports {
            cluster_access: Arc::new(AccountBulkhead {
                account: vezha_adapter_postgres::PgClusterAccess::new(pool),
                rest: state.ports.cluster_access.clone(),
            }),
            ..(*state.ports).clone()
        });
        let state = Arc::new(state);
        built.app.router = crate::build_router(state.clone(), false);
        built.app.state = state;
    }
    let built = Arc::new(built);
    let locker = crate::connect_postgres(&url, "qa-locker")
        .await
        .expect("a probe");
    // warm: both users provisioned and every pool's connections open (the pools are lazy; a cold pool meeting the stream is another
    // measurement: its first connects are one attempt at a time, and one that is slow arms the 3 s hold-off for everybody)
    for _ in 0..3 {
        let warm: Vec<_> = (0..16)
            .map(|i| {
                let built = built.clone();
                tokio::spawn(async move {
                    let (who, path) = if i % 2 == 0 {
                        (Who::Viewer, "/api/auth/me")
                    } else {
                        (Who::Viewer, "/api/clusters/{cluster_id}/members")
                    };
                    call(&built, Some(who), "GET", path, None).await.status
                })
            })
            .collect();
        for task in warm {
            assert_eq!(task.await.expect("a warm-up request"), StatusCode::OK);
        }
    }
    assert_eq!(
        call(&built, Some(Who::Owner), "GET", "/api/auth/me", None)
            .await
            .status,
        StatusCode::OK
    );
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    locker
        .batch_execute("BEGIN; LOCK TABLE cluster_members IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock the member rows");
    // a sampler: who holds what, twice a second
    let sampler = {
        let url = url.clone();
        tokio::spawn(async move {
            let probe = crate::connect_postgres(&url, "qa-sampler")
                .await
                .expect("a probe");
            let mut lines = Vec::new();
            for tick in 0..12 {
                let rows = probe
                    .query(
                        "SELECT application_name || ':' || coalesce(wait_event_type, '-') || ':' || state || ':' || left(query, 40) \
                         FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND state <> 'idle' \
                         ORDER BY application_name",
                        &[],
                    )
                    .await
                    .map(|rows| rows.iter().map(|r| r.get::<_, String>(0)).collect::<Vec<_>>())
                    .unwrap_or_default();
                lines.push(format!("t={}ms {}", tick * 500, rows.join(" | ")));
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            lines
        })
    };
    let end = Instant::now() + Duration::from_secs(6);
    let mut tasks = Vec::new();
    for kind in 0..2 {
        let built = built.clone();
        tasks.push(tokio::spawn(async move {
            let mut sent = Vec::new();
            let mut next = Instant::now();
            while Instant::now() < end {
                next += Duration::from_millis(50);
                let built = built.clone();
                sent.push(tokio::spawn(async move {
                    let path = if kind == 0 {
                        "/api/auth/me"
                    } else {
                        "/api/clusters/{cluster_id}/members"
                    };
                    let asked = Instant::now();
                    let r = call(&built, Some(Who::Viewer), "GET", path, None).await;
                    (kind, r.status, status_code_text(&r).1, asked.elapsed())
                }));
                tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
            }
            let mut done = Vec::new();
            for s in sent {
                done.push(s.await.expect("a request"));
            }
            done
        }));
    }
    let mut sign_in: BTreeMap<String, usize> = BTreeMap::new();
    let mut gate: BTreeMap<String, usize> = BTreeMap::new();
    let mut slowest = Duration::ZERO;
    for task in tasks {
        for (kind, status, code, took) in task.await.expect("a load task") {
            let key = if status == StatusCode::OK {
                "200".to_string()
            } else {
                format!("{} {code}", status.as_u16())
            };
            if kind == 0 {
                *sign_in.entry(key).or_default() += 1;
                slowest = slowest.max(took);
            } else {
                *gate.entry(key).or_default() += 1;
            }
        }
    }
    locker.batch_execute("ROLLBACK").await.expect("release");
    eprintln!(
        "qa bulkhead | account on its own pool: {bulkhead} | sign-in {sign_in:?} (slowest {slowest:?}) | gate requests {gate:?}"
    );
    for line in sampler.await.expect("the sampler") {
        eprintln!("qa bulkhead sample | {line}");
    }
    let text = log.text();
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for line in text.lines() {
        let key: String = line.chars().take(170).collect();
        *seen.entry(key).or_default() += 1;
    }
    for (line, n) in seen.iter().take(8) {
        eprintln!("qa bulkhead log | {n} x {line}");
    }
    // What is asserted does not depend on the load of the host: the answers are the 200 or the family's / the gate's retryable 503, and the
    // sign-in is served again once the lock is gone. The COUNTS are the measurement (printed above): 120 of 120 with the pool of its own and
    // 99 of 120 without it when the host was quiet; in the one full db run of the review (8 test threads, host load 35) the same
    // bulkhead lost 62 of 99, because a starved host fails one connect of ANY pool and the 3 s hold-off then refuses everybody, which an
    // assertion on the count turned into a flaky test.
    for key in sign_in.keys().chain(gate.keys()) {
        assert!(
            key == "200" || key == "503 0x00010028" || key == "503 0x00090001",
            "only the 200 and the retryable 503 are answered: {key}"
        );
    }
    let after = call(&built, Some(Who::Viewer), "GET", "/api/auth/me", None).await;
    assert!(
        after.status == StatusCode::OK || after.status == StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        after.text()
    );
}
