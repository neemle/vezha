//! VEZHA-35 PG2c-1 QA: the bulkhead and the connection accounting, measured by the reviewer's own harness (the author's are
//! `pg2c1_bulkhead` and `qa_pg2b_pool`). Every test prints its numbers (`QA2C1 ...`); the assertions are loose bounds that only
//! fail on a real fault. The repositories' two pools are named on the server (`qa-dir`, `qa-fav`) and rebuilt over the same
//! `PgRepositories::lazy` the composition root uses, with the sizes the test asks for.

use std::sync::Arc;

/// The seven measurements take the database tier one at a time (PG2c-1 QA): each opens two pools, a lock holder, a sampler and, in the
/// lock tests, leaves the server-side sessions of dropped calls behind, so seven of them beside the tier's eight threads can fill a server
/// of `max_connections` 100 (a "too many clients" in the second full tier of the QA, in another test).
pub(super) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use futures_util::FutureExt;
use futures_util::future::join_all;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::bootstrap::config::{FAVORITES_POOL_MAX_SIZE, REPOSITORY_POOL_MAX_SIZE};
use crate::characterization::token_spec;
use crate::http::access::{has_cluster_membership, lookup_server_cluster};
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{SessionRecheck, session_tick};
use crate::socket_harness::{WsOutcome, ws_connect};

/// The state's repositories on the composition root's OWN pool configuration (VEZHA-35 PG2c-1b: `repository_pool_config` and
/// `favorites_pool_config`: the statement bound, the directory pool's `lock_timeout` and 2 s acquire bound), the sizes the test asks for,
/// the sessions named `qa-dir` and `qa-fav`. `QA2C1_ACQUIRE_MS` replaces the DIRECTORY pool's acquire bound (the size measurement asks
/// what the same crowd does at the in-tree 5 s).
fn rewire(
    built: &mut Built,
    dir_size: usize,
    fav_size: usize,
) -> vezha_adapter_postgres::PgRepositories {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let sep = if url.contains('?') { '&' } else { '?' };
    let mut directory = crate::bootstrap::config::repository_pool_config(
        &format!("{url}{sep}application_name=qa-dir"),
        10,
    )
    .expect("a config");
    directory.max_size = dir_size;
    if let Some(ms) = std::env::var("QA2C1_ACQUIRE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        directory.acquire_timeout = Duration::from_millis(ms);
        // (PG2c-4, F-8: a deadline is `min(acquire, connect)`, so the connect bound is raised with it)
        directory.connect_timeout = directory.connect_timeout.max(directory.acquire_timeout);
    }
    let mut favorites = crate::bootstrap::config::favorites_pool_config(
        &format!("{url}{sep}application_name=qa-fav"),
        10,
    )
    .expect("a config");
    favorites.max_size = fav_size;
    // (PG2c-4: the account standing's pool of its own, named `qa-acct`, as the composition root builds it)
    let account = crate::bootstrap::config::account_pool_config(
        &format!("{url}{sep}application_name=qa-acct"),
        10,
    )
    .expect("a config");
    let repositories =
        vezha_adapter_postgres::PgRepositories::lazy(&directory, &favorites, &account)
            .expect("the repositories");
    let mut state = (*built.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        favorites: Arc::new(repositories.favorites.clone()),
        clusters: Arc::new(repositories.clusters.clone()),
        cluster_access: Arc::new(repositories.access.clone()),
        ..(*state.ports).clone()
    });
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
    repositories
}

// (the third column: the session has been in its state for more than 2 s. A write of the favourites is a transaction of several
// statements, so a session is "idle in transaction" for a moment between two of them; a session that stays so is a connection
// that was given back to the pool inside a transaction, or a client that stopped: PG2a QA F-2.)
const CENSUS: &str = "SELECT application_name, coalesce(state, '-'), (now() - state_change > interval '2 seconds'), count(*)::bigint \
     FROM pg_stat_activity \
     WHERE datname = current_database() AND backend_type = 'client backend' AND application_name IN ('qa-dir', 'qa-fav') \
     GROUP BY 1, 2, 3";

#[derive(Default, Clone, Debug)]
struct Peaks {
    dir: i64,
    fav: i64,
    idle_in_tx: i64,
    samples: usize,
}

async fn census(probe: &tokio_postgres::Client) -> (i64, i64, i64) {
    // (a probe whose connection is gone, at the end of a test, counts nothing)
    let Ok(rows) = probe.query(CENSUS, &[]).await else {
        return (0, 0, 0);
    };
    let (mut dir, mut fav, mut itx) = (0, 0, 0);
    for row in rows {
        let app: String = row.get(0);
        let state: String = row.get(1);
        let old: bool = row.get::<_, Option<bool>>(2).unwrap_or(false);
        let n: i64 = row.get(3);
        if app == "qa-dir" {
            dir += n;
        } else {
            fav += n;
        }
        if state.starts_with("idle in transaction") && old {
            itx += n;
        }
    }
    (dir, fav, itx)
}

/// Samples the census every 100 ms until `stop` is set; the peaks.
async fn sampler(url: String, stop: Arc<AtomicBool>) -> Peaks {
    let probe = crate::connect_postgres(&url, "qa-census")
        .await
        .expect("a probe");
    let mut peaks = Peaks::default();
    while !stop.load(Ordering::Relaxed) {
        let (dir, fav, itx) = census(&probe).await;
        peaks.dir = peaks.dir.max(dir);
        peaks.fav = peaks.fav.max(fav);
        peaks.idle_in_tx = peaks.idle_in_tx.max(itx);
        peaks.samples += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    peaks
}

fn pct(samples: &mut [Duration], p: f64) -> Duration {
    if samples.is_empty() {
        return Duration::ZERO;
    }
    samples.sort();
    samples[((samples.len() - 1) as f64 * p) as usize]
}

fn summary(label: &str, samples: &mut [(StatusCode, Duration)]) {
    let mut times: Vec<Duration> = samples.iter().map(|(_, t)| *t).collect();
    let mut by_status: std::collections::BTreeMap<u16, usize> = Default::default();
    for (s, _) in samples.iter() {
        *by_status.entry(s.as_u16()).or_default() += 1;
    }
    eprintln!(
        "QA2C1 {label}: n={} p50={:?} p95={:?} max={:?} statuses={by_status:?}",
        times.len(),
        pct(&mut times, 0.5),
        pct(&mut times, 0.95),
        pct(&mut times, 1.0)
    );
}

pub(super) async fn holder(built: &Built, lock: &str) -> tokio_postgres::Client {
    let holder = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-lock-holder",
    )
    .await
    .expect("a holder");
    holder
        .batch_execute(&format!("BEGIN; LOCK TABLE {lock}"))
        .await
        .expect("the table lock");
    holder
}

pub(super) async fn timed(
    built: &Built,
    who: Who,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (StatusCode, Duration) {
    let asked = Instant::now();
    let response = call(built, Some(who), method, path, body).await;
    (response.status, asked.elapsed())
}

pub(super) async fn ws_terminal(built: &Built, who: Who) -> (StatusCode, Duration) {
    let fixture = built.fixture.as_ref().expect("fixture");
    let path = fixture.resolve("/api/clusters/{cluster_id}/servers/{server_id}/terminal");
    let token = built
        .app
        .stub
        .mint(&token_spec(who, built.fixture.as_ref()));
    let headers = vec![
        ("authorization".to_string(), format!("Bearer {token}")),
        (
            "x-forwarded-for".to_string(),
            crate::http_harness::next_client_ip(),
        ),
    ];
    let asked = Instant::now();
    // (the harness's client panics when the handshake is not answered within 10 s: a gate that waits for places that long is a
    // GATEWAY_TIMEOUT here, not a failed test)
    let handshake =
        std::panic::AssertUnwindSafe(ws_connect(built.socket().await.addr(), &path, &headers))
            .catch_unwind()
            .await;
    let status = match handshake {
        Ok(WsOutcome::Refused(response)) => response.status,
        Ok(WsOutcome::Open(..)) => StatusCode::SWITCHING_PROTOCOLS,
        Err(_) => StatusCode::GATEWAY_TIMEOUT,
    };
    (status, asked.elapsed())
}

pub(super) async fn tick(built: &Built) -> (StatusCode, Duration) {
    let fixture = built.fixture.as_ref().expect("fixture");
    let auth = AuthContext {
        user_id: fixture.id("admin_user_id"),
        is_admin: false,
    };
    let recheck = SessionRecheck::RemoteControl {
        server_id: fixture.id("server_id"),
        auth: auth.clone(),
    };
    let asked = Instant::now();
    let verdict = session_tick(&built.app.state, auth.user_id, &recheck).await;
    let code = if format!("{verdict:?}") == "Keep" {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    (code, asked.elapsed())
}

/// ISOLATION 1: the favourites' table is locked (ACCESS EXCLUSIVE: even a read waits) and eight writers and four readers of the
/// favourites retry for 8 s; the gate reads of the server routes, the tunnel upgrade and the watchdog's tick stay fast.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa2c1_a_lock_on_the_favourites_leaves_the_gate_reads_fast() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rewire(
        &mut built,
        REPOSITORY_POOL_MAX_SIZE,
        FAVORITES_POOL_MAX_SIZE,
    );
    let url = built.app.db.as_ref().expect("db").url().to_string();
    // the census at the start: nothing opened by the wiring
    let probe = crate::connect_postgres(&url, "qa-probe")
        .await
        .expect("probe");
    eprintln!(
        "QA2C1 census at the start (dir, fav, idle-in-tx) = {:?}",
        census(&probe).await
    );
    for who in [Who::Viewer, Who::Owner] {
        let r = call(
            &built,
            Some(who),
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}",
            None,
        )
        .await;
        assert!(r.status.is_success(), "{} {}", r.status, r.text());
    }
    eprintln!(
        "QA2C1 census after one call of each kind = {:?}",
        census(&probe).await
    );
    let stop = Arc::new(AtomicBool::new(false));
    let sample = tokio::spawn(sampler(url.clone(), stop.clone()));
    let lock = holder(&built, "process_favorites IN ACCESS EXCLUSIVE MODE").await;
    let end = Instant::now() + Duration::from_secs(8);
    let writers = (0..8).map(|w| {
        let built = &built;
        async move {
            let mut seen = Vec::new();
            let mut n = 0;
            while Instant::now() < end {
                n += 1;
                let body = format!(
                    r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"qa lock {w} {n}","displayName":"x"}}"#
                );
                seen.push(timed(built, Who::Owner, "POST", "/api/clusters/{cluster_id}/process-favorites", Some(&body)).await);
            }
            seen
        }
    });
    let readers = (0..4).map(|_| {
        let built = &built;
        async move {
            let mut seen = Vec::new();
            while Instant::now() < end {
                seen.push(
                    timed(
                        built,
                        Who::Viewer,
                        "GET",
                        "/api/clusters/{cluster_id}/process-favorites",
                        None,
                    )
                    .await,
                );
            }
            seen
        }
    });
    let probes = async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let mut kinds: Vec<(&str, Vec<(StatusCode, Duration)>)> = vec![
            ("GET server (Viewer)", vec![]),
            ("GET my-role (Viewer)", vec![]),
            ("GET members (Viewer)", vec![]),
            ("GET cluster list (in-tree only)", vec![]),
            ("ws terminal (cluster Admin)", vec![]),
            ("watchdog tick (cluster Admin)", vec![]),
            (
                "GET licence-list (Admin: require_server_cluster_admin_db)",
                vec![],
            ),
        ];
        while Instant::now() < end - Duration::from_millis(500) {
            kinds[0].1.push(
                timed(
                    &built,
                    Who::Viewer,
                    "GET",
                    "/api/clusters/{cluster_id}/servers/{server_id}",
                    None,
                )
                .await,
            );
            kinds[1].1.push(
                timed(
                    &built,
                    Who::Viewer,
                    "GET",
                    "/api/clusters/{cluster_id}/my-role",
                    None,
                )
                .await,
            );
            kinds[2].1.push(
                timed(
                    &built,
                    Who::Viewer,
                    "GET",
                    "/api/clusters/{cluster_id}/members",
                    None,
                )
                .await,
            );
            kinds[3]
                .1
                .push(timed(&built, Who::Viewer, "GET", "/api/clusters", None).await);
            kinds[4]
                .1
                .push(ws_terminal(&built, Who::ClusterAdmin).await);
            kinds[5].1.push(tick(&built).await);
            kinds[6].1.push(
                timed(
                    &built,
                    Who::ClusterAdmin,
                    "GET",
                    "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
                    None,
                )
                .await,
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        kinds
    };
    let (writes, reads, kinds) = tokio::join!(join_all(writers), join_all(readers), probes);
    lock.batch_execute("ROLLBACK").await.expect("release");
    stop.store(true, Ordering::Relaxed);
    let peaks = sample.await.expect("sampler");
    let mut w: Vec<_> = writes.into_iter().flatten().collect();
    let mut r: Vec<_> = reads.into_iter().flatten().collect();
    summary("favourites writers (locked)", &mut w);
    summary("favourites readers (locked)", &mut r);
    for (label, mut seen) in kinds {
        summary(label, &mut seen);
        let worst = seen.iter().map(|(_, t)| *t).max().unwrap_or_default();
        assert!(
            worst < Duration::from_millis(4500),
            "{label}: {worst:?} behind a lock on ANOTHER table's writers"
        );
        assert!(
            seen.iter().all(|(s, _)| *s == StatusCode::OK
                || *s == StatusCode::SWITCHING_PROTOCOLS
                || *s == StatusCode::FORBIDDEN),
            "{label}: {seen:?}"
        );
    }
    eprintln!("QA2C1 server peaks under the favourites lock: {peaks:?}");
    assert!(
        peaks.dir <= REPOSITORY_POOL_MAX_SIZE as i64 && peaks.fav <= FAVORITES_POOL_MAX_SIZE as i64,
        "{peaks:?}"
    );
    assert_eq!(
        peaks.idle_in_tx, 0,
        "a repository connection sat in a transaction: {peaks:?}"
    );
}

/// ISOLATION 2, the other way: `cluster_members` is locked; eight members lists hold / wait for the DIRECTORY pool. The favourites
/// repository (a call on the port) stays fast; the favourites ROUTES do not (their access check is on the directory pool: that
/// is what is measured); the pool's refusal is a 503 within its bound, and the in-tree-only route is untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa2c1_a_lock_on_the_member_rows_leaves_the_favourites_repository_fast_and_refuses_with_a_503()
 {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rewire(
        &mut built,
        REPOSITORY_POOL_MAX_SIZE,
        FAVORITES_POOL_MAX_SIZE,
    );
    let url = built.app.db.as_ref().expect("db").url().to_string();
    let cluster = built.fixture.as_ref().expect("f").id("cluster_id");
    // warm both pools
    for path in [
        "/api/clusters/{cluster_id}/members",
        "/api/clusters/{cluster_id}/process-favorites",
    ] {
        let r = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert!(r.status.is_success(), "{path} {}", r.text());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let sample = tokio::spawn(sampler(url.clone(), stop.clone()));
    let lock = holder(&built, "cluster_members IN ACCESS EXCLUSIVE MODE").await;
    let started = Instant::now();
    let stuck = (0..8).map(|_| {
        let built = &built;
        async move {
            timed(
                built,
                Who::Viewer,
                "GET",
                "/api/clusters/{cluster_id}/members",
                None,
            )
            .await
        }
    });
    let probes = async {
        tokio::time::sleep(Duration::from_millis(800)).await;
        let state = built.app.state.clone();
        let mut port = Vec::new();
        let mut routes = Vec::new();
        let mut intree = Vec::new();
        let mut gates = Vec::new();
        for _ in 0..6 {
            let asked = Instant::now();
            let listed = state.ports.favorites.list(cluster).await;
            port.push((
                if listed.is_ok() {
                    StatusCode::OK
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                },
                asked.elapsed(),
            ));
            // (the cluster list reads `cluster_members` through the IN-TREE pool, which has no statement bound: behind this lock it
            // waits until the lock goes. A probe that cannot be answered is recorded as a hang, not waited for.)
            let asked = Instant::now();
            let listed = tokio::time::timeout(
                Duration::from_secs(3),
                call(&built, Some(Who::Viewer), "GET", "/api/clusters", None),
            )
            .await;
            intree.push(match listed {
                Ok(response) => (response.status, asked.elapsed()),
                Err(_) => (StatusCode::GATEWAY_TIMEOUT, asked.elapsed()),
            });
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        // the favourites ROUTE (its access check is on the directory pool) and a gate: asked once each, they wait for a place
        // (each BOUNDED, VEZHA-35 PG2c-1b: the probes of the cluster list above leave the four connections of the IN-TREE pool of a test
        // waiting for this lock (a pool with no statement bound: the PG2a QA F-1 note), and the lock is released only when these probes
        // are done, so a request that needs the in-tree pool for its sign-in waits as long as the lock does. Before the directory pool had
        // a lock bound the members lists above took 15 s and these probes met a pool that the release had already freed; now the lists end
        // in 2 s and the probes would wait for ever. A request that gets no answer within 12 s is recorded as a 504, as the cluster list is.)
        let bounded = |request| async move {
            tokio::time::timeout(Duration::from_secs(12), request)
                .await
                .unwrap_or((StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(12)))
        };
        routes.push(
            bounded(timed(
                &built,
                Who::Owner,
                "GET",
                "/api/clusters/{cluster_id}/process-favorites",
                None,
            ))
            .await,
        );
        gates.push(
            bounded(timed(
                &built,
                Who::Viewer,
                "GET",
                "/api/clusters/{cluster_id}/servers/{server_id}",
                None,
            ))
            .await,
        );
        // (the upgrade of a tunnel reads three facts, each of which may wait for a place: the harness's client gives up after 10 s)
        gates.push(
            std::panic::AssertUnwindSafe(ws_terminal(&built, Who::ClusterAdmin))
                .catch_unwind()
                .await
                .unwrap_or((StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(10))),
        );
        (port, routes, intree, gates)
    };
    let (stuck, (mut port, mut routes, mut intree, mut gates)) =
        tokio::join!(join_all(stuck), probes);
    let freed = started.elapsed();
    lock.batch_execute("ROLLBACK").await.expect("release");
    // after the release everything is served again
    let after = timed(
        &built,
        Who::Viewer,
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
    )
    .await;
    stop.store(true, Ordering::Relaxed);
    let peaks = sample.await.expect("sampler");
    let mut stuck: Vec<_> = stuck;
    summary("members lists behind the lock (8 at once)", &mut stuck);
    summary(
        "favourites repository, port call (directory pool saturated)",
        &mut port,
    );
    summary("in-tree-only route GET /api/clusters", &mut intree);
    summary("favourites ROUTE (Owner)", &mut routes);
    summary(
        "server gate / tunnel gate while the directory pool is held",
        &mut gates,
    );
    eprintln!("QA2C1 after the release: {after:?}; test lasted {freed:?}; peaks {peaks:?}");
    let worst_port = port.iter().map(|(_, t)| *t).max().unwrap();
    assert!(
        worst_port < Duration::from_secs(4),
        "the favourites repository waited {worst_port:?}"
    );
    assert!(port.iter().all(|(s, _)| *s == StatusCode::OK));
    assert!(
        peaks.dir <= REPOSITORY_POOL_MAX_SIZE as i64 && peaks.fav <= FAVORITES_POOL_MAX_SIZE as i64,
        "{peaks:?}"
    );
    assert_eq!(peaks.idle_in_tx, 0, "{peaks:?}");
    assert_eq!(after.0, StatusCode::OK);
}

/// The pool size and the starvation. A crowd of N gate calls at once (the F2 mix) on the directory pool of each size: how many are
/// refused with the pool's 503 (an `Err`), how many members are DENIED (`Ok(false)`: the fail-closed fold of the former `Deny`, which
/// PG2c-1b removed: it must be none), how long it takes, at the production acquire bound (2 s) or `QA2C1_ACQUIRE_MS`.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa2c1_the_size_of_the_directory_pool_and_a_crowd_of_gate_calls() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let crowd: usize = std::env::var("QA2C1_CROWD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    let sizes: Vec<usize> = std::env::var("QA2C1_SIZES")
        .unwrap_or_else(|_| "4,8,12".into())
        .split(',')
        .map(|s| s.parse().unwrap())
        .collect();
    let fixture = built.fixture.as_ref().expect("f");
    let (cluster, server) = (fixture.id("cluster_id"), fixture.id("server_id"));
    let (viewer, outsider, manager) = (
        fixture.id("user_id"),
        fixture.id("outsider_user_id"),
        fixture.id("manager_user_id"),
    );
    for size in sizes {
        rewire(&mut built, size, 2);
        let state = built.app.state.clone();
        let started = Instant::now();
        let outcomes = join_all((0..crowd).map(|n| {
            let state = state.clone();
            async move {
                let asked = Instant::now();
                let who = |id| AuthContext {
                    user_id: id,
                    is_admin: false,
                };
                let label = match n % 4 {
                    0 => match lookup_server_cluster(&state, server, None).await {
                        Ok(c) if c == cluster => "lookup ok".to_string(),
                        Ok(_) => "lookup WRONG".to_string(),
                        Err(e) => format!("lookup err {}", e.status.as_u16()),
                    },
                    1 => match has_cluster_membership(&state, cluster, &who(viewer)).await {
                        Ok(true) => "viewer member ok".to_string(),
                        Ok(false) => "viewer DENIED".to_string(),
                        Err(e) => format!("viewer err {}", e.status.as_u16()),
                    },
                    2 => match has_cluster_membership(&state, cluster, &who(outsider)).await {
                        Ok(false) => "outsider denied ok".to_string(),
                        Ok(true) => "outsider ADMITTED".to_string(),
                        Err(e) => format!("outsider err {}", e.status.as_u16()),
                    },
                    _ => match has_cluster_membership(&state, cluster, &who(manager)).await {
                        Ok(true) => "manager member ok".to_string(),
                        Ok(false) => "manager DENIED".to_string(),
                        Err(e) => format!("manager err {}", e.status.as_u16()),
                    },
                };
                (label, asked.elapsed())
            }
        }))
        .await;
        let total = started.elapsed();
        let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
        let mut times: Vec<Duration> = outcomes.iter().map(|(_, t)| *t).collect();
        for (label, _) in &outcomes {
            *counts.entry(label.clone()).or_default() += 1;
        }
        let refused: usize = counts
            .iter()
            .filter(|(label, _)| label.contains("err 503"))
            .map(|(_, n)| *n)
            .sum();
        let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        eprintln!(
            "QA2C1 crowd {crowd} directory-pool size {size} acquire {:?} (host load {}): total {total:?} p50 {:?} p95 {:?} max {:?}; refused with the 503: {refused}; {counts:?}",
            std::env::var("QA2C1_ACQUIRE_MS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .map_or(
                    crate::bootstrap::config::DIRECTORY_ACQUIRE_TIMEOUT,
                    Duration::from_millis
                ),
            load.split_whitespace()
                .take(3)
                .collect::<Vec<_>>()
                .join("/"),
            pct(&mut times, 0.5),
            pct(&mut times, 0.95),
            pct(&mut times, 1.0)
        );
        assert_eq!(
            counts.get("outsider ADMITTED"),
            None,
            "an outsider was admitted"
        );
        assert_eq!(counts.get("lookup WRONG"), None);
        // PG2c-1b (F-1): a refusal of the pool is a 503 for every caller and NEVER a verdict: no member is denied (Ok(false))
        for denied in ["viewer DENIED", "manager DENIED"] {
            assert_eq!(
                counts.get(denied),
                None,
                "a member was told he has no access"
            );
        }
        for (label, _) in counts.iter().filter(|(l, _)| l.contains(" err ")) {
            assert!(
                label.ends_with("err 503"),
                "a refusal that is not the pool's 503: {label}"
            );
        }
    }
}

/// ACCOUNTING under load: 600 mixed requests over the real router at once (gates, favourites, the in-tree routes), the census
/// sampled every 100 ms: the repositories' connections never exceed 4 + 2 and none is in a transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa2c1_the_connections_under_a_mixed_crowd_stay_within_the_two_pools() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rewire(
        &mut built,
        REPOSITORY_POOL_MAX_SIZE,
        FAVORITES_POOL_MAX_SIZE,
    );
    let url = built.app.db.as_ref().expect("db").url().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let sample = tokio::spawn(sampler(url.clone(), stop.clone()));
    let outcomes = join_all((0..600usize).map(|n| {
        let built = &built;
        async move {
            match n % 6 {
                0 => timed(built, Who::Viewer, "GET", "/api/clusters/{cluster_id}/servers/{server_id}", None).await,
                1 => timed(built, Who::Viewer, "GET", "/api/clusters/{cluster_id}/members", None).await,
                2 => timed(built, Who::Owner, "GET", "/api/clusters/{cluster_id}/process-favorites", None).await,
                3 => timed(built, Who::Manager, "POST", "/api/clusters/{cluster_id}/process-favorites", Some(&format!(r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"qa crowd {n}","displayName":"x"}}"#))).await,
                4 => ws_terminal(built, Who::ClusterAdmin).await,
                _ => timed(built, Who::Outsider, "GET", "/api/clusters/{cluster_id}/members", None).await,
            }
        }
    }))
    .await;
    stop.store(true, Ordering::Relaxed);
    let peaks = sample.await.expect("sampler");
    let mut counts: std::collections::BTreeMap<u16, usize> = Default::default();
    for (s, _) in &outcomes {
        *counts.entry(s.as_u16()).or_default() += 1;
    }
    eprintln!("QA2C1 mixed crowd 600: statuses {counts:?}; peaks {peaks:?}");
    assert!(
        peaks.dir <= REPOSITORY_POOL_MAX_SIZE as i64 && peaks.fav <= FAVORITES_POOL_MAX_SIZE as i64,
        "{peaks:?}"
    );
    assert_eq!(peaks.idle_in_tx, 0, "{peaks:?}");
    // after the crowd the pools hold what they opened and nothing else
    let probe = crate::connect_postgres(&url, "qa-probe")
        .await
        .expect("probe");
    let (dir, fav, itx) = census(&probe).await;
    eprintln!("QA2C1 after the crowd (dir, fav, idle-in-tx) = ({dir}, {fav}, {itx})");
    assert!(
        dir <= REPOSITORY_POOL_MAX_SIZE as i64 && fav <= FAVORITES_POOL_MAX_SIZE as i64 && itx == 0
    );
}

/// F-2 CLASS: calls on the access port DROPPED while their statement waits for a lock (a client that went away, a bound that fired):
/// no connection goes back to the pool in a transaction, the pool serves the next call, and the SERVER's count of this pool's sessions
/// is what is measured (a dropped call whose backend is still waiting for the lock counts against `max_connections`).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa2c1_dropped_access_calls_leave_no_connection_in_a_transaction() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rewire(
        &mut built,
        REPOSITORY_POOL_MAX_SIZE,
        FAVORITES_POOL_MAX_SIZE,
    );
    let url = built.app.db.as_ref().expect("db").url().to_string();
    let probe = crate::connect_postgres(&url, "qa-probe")
        .await
        .expect("probe");
    let fixture = built.fixture.as_ref().expect("f");
    let (cluster, viewer) = (fixture.id("cluster_id"), fixture.id("user_id"));
    let state = built.app.state.clone();
    assert!(
        state
            .ports
            .cluster_access
            .member_role(cluster, viewer)
            .await
            .is_ok()
    );
    let lock = holder(&built, "cluster_members IN ACCESS EXCLUSIVE MODE").await;
    let mut peak_dir = 0;
    for round in 0..12 {
        // every call is dropped after 300 ms: its statement waits for the lock
        let dropped = tokio::time::timeout(
            Duration::from_millis(300),
            state.ports.cluster_access.member_role(cluster, viewer),
        )
        .await;
        assert!(
            dropped.is_err(),
            "round {round}: the call should still be waiting for the lock"
        );
        let (dir, _, itx) = census(&probe).await;
        peak_dir = peak_dir.max(dir);
        assert_eq!(
            itx, 0,
            "round {round}: a connection of the pool sat in a transaction"
        );
    }
    let (dir_during, _, _) = census(&probe).await;
    lock.batch_execute("ROLLBACK").await.expect("release");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (dir_after, _, itx_after) = census(&probe).await;
    eprintln!(
        "QA2C1 dropped calls: 12 dropped; server sessions of the directory pool: peak {peak_dir}, at the end of the drops {dir_during}, after the release {dir_after}; idle in transaction {itx_after}"
    );
    let next = state
        .ports
        .cluster_access
        .member_role(cluster, viewer)
        .await;
    assert_eq!(
        next.expect("the next call is served").as_deref(),
        Some("Viewer")
    );
    assert_eq!(itx_after, 0);
}

/// THE QA'S RECOMMENDATION (F-2), now the composition root's own configuration (VEZHA-35 PG2c-1b): the directory pool only READS, so a
/// `lock_timeout` of 2 s on its connections (beside the `statement_timeout` of 15 s) turns a read that waits behind a table lock into the
/// pool's 503 after the bound instead of the fixed 500 after 15 s, frees the pool's connections in seconds, and ends the server-side
/// statement of a call that was dropped (a dropped call closes its connection, and the backend keeps waiting for the lock until a bound
/// ends it). Before the change these were 15 s, 500, and sessions that outlived the pool (`qa2c1_dropped_access_calls_...`, the QA's
/// measurement: 12 sessions of a pool of four until the lock went; the prototype: 4.2 s, 6 sessions at once and 0 three seconds later).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa2c1_the_lock_timeout_of_the_directory_pool_ends_the_wait_in_seconds_with_a_503_and_leaves_no_orphan()
 {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire(
        &mut built,
        REPOSITORY_POOL_MAX_SIZE,
        FAVORITES_POOL_MAX_SIZE,
    );
    let url = built.app.db.as_ref().expect("db").url().to_string();
    let probe = crate::connect_postgres(&url, "qa-probe")
        .await
        .expect("probe");
    let fixture = built.fixture.as_ref().expect("f");
    let (cluster, viewer) = (fixture.id("cluster_id"), fixture.id("user_id"));
    let state = built.app.state.clone();
    let warm = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
    )
    .await;
    assert!(warm.status.is_success(), "{}", warm.text());
    let lock = holder(&built, "cluster_members IN ACCESS EXCLUSIVE MODE").await;
    // eight members lists at once (the in-tree pool of a test is four: they go in two waves)
    let started = Instant::now();
    let mut lists = join_all((0..8).map(|_| {
        let built = &built;
        async move {
            timed(
                built,
                Who::Viewer,
                "GET",
                "/api/clusters/{cluster_id}/members",
                None,
            )
            .await
        }
    }))
    .await;
    let all_done = started.elapsed();
    summary(
        "members lists behind the lock, lock_timeout 2 s",
        &mut lists,
    );
    eprintln!("QA2C1 lock_timeout prototype: the eight lists ended after {all_done:?}");
    // twelve dropped calls, as in the dropped-call test: the sessions of the directory pool after the drops, and 3 s later
    for _ in 0..12 {
        let dropped = tokio::time::timeout(
            Duration::from_millis(300),
            state.ports.cluster_access.member_role(cluster, viewer),
        )
        .await;
        let _ = dropped;
    }
    let (right_after, _, _) = census(&probe).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (three_s_later, _, itx) = census(&probe).await;
    eprintln!(
        "QA2C1 lock_timeout prototype: sessions of the directory pool after 12 dropped calls {right_after}, 3 s later {three_s_later}; idle in transaction {itx}"
    );
    lock.batch_execute("ROLLBACK").await.expect("release");
    let after = timed(
        &built,
        Who::Viewer,
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
    )
    .await;
    assert_eq!(after.0, StatusCode::OK);
    assert!(
        lists
            .iter()
            .all(|(s, _)| *s == StatusCode::SERVICE_UNAVAILABLE),
        "{lists:?}"
    );
    assert!(all_done < Duration::from_secs(15), "{all_done:?}");
    assert!(
        three_s_later <= REPOSITORY_POOL_MAX_SIZE as i64,
        "{three_s_later} sessions of a pool of {REPOSITORY_POOL_MAX_SIZE} 3 s after the drops"
    );
    assert_eq!(itx, 0);
}

/// THE POOL'S REFUSAL, gate by gate. Every connection of the directory pool is taken (held by the test, idle: no lock, no statement), so
/// every read of an access fact waits for a place and is refused at the pool's acquire bound (2 s, PG2c-1b; 5 s before). What each gate
/// turns that refusal into, and how long it takes: a route's access check, a server lookup, the membership helper and the upgrade of a
/// tunnel are the pool's 503 with `Retry-After` (PG2c-1b: the membership helper under the request gates' `Deny` was "no access", a member
/// got the 403 of an outsider: PG2c-1 QA F-1), the watchdog's tick keeps the session. After the connections are given back everything is
/// served.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa2c1_the_pools_refusal_is_a_503_for_a_route_and_for_a_membership_gate_within_the_bound() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire(
        &mut built,
        REPOSITORY_POOL_MAX_SIZE,
        FAVORITES_POOL_MAX_SIZE,
    );
    for path in [
        "/api/clusters/{cluster_id}/members",
        "/api/clusters/{cluster_id}/servers/{server_id}",
    ] {
        let warm = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert!(warm.status.is_success(), "{path} {}", warm.text());
    }
    let fixture = built.fixture.as_ref().expect("f");
    let (cluster, server, viewer) = (
        fixture.id("cluster_id"),
        fixture.id("server_id"),
        fixture.id("user_id"),
    );
    let state = built.app.state.clone();
    let mut held = Vec::new();
    for _ in 0..REPOSITORY_POOL_MAX_SIZE {
        held.push(
            repositories
                .pool()
                .get()
                .await
                .expect("a connection of the directory pool"),
        );
    }
    let viewer_auth = AuthContext {
        user_id: viewer,
        is_admin: false,
    };
    let mut rows: Vec<(String, String, Duration)> = Vec::new();
    // REST
    for (label, path) in [
        ("GET members (Viewer)", "/api/clusters/{cluster_id}/members"),
        (
            "GET server (Viewer)",
            "/api/clusters/{cluster_id}/servers/{server_id}",
        ),
    ] {
        let asked = Instant::now();
        let response = call(&built, Some(Who::Viewer), "GET", path, None).await;
        rows.push((
            label.to_string(),
            format!(
                "{} {} retry-after={:?}",
                response.status.as_u16(),
                crate::characterization::code_of(&response).unwrap_or_default(),
                response.header("retry-after")
            ),
            asked.elapsed(),
        ));
    }
    // the tunnel upgrade: the server lookup is the first read
    let (status, took) = std::panic::AssertUnwindSafe(ws_terminal(&built, Who::ClusterAdmin))
        .catch_unwind()
        .await
        .unwrap_or((StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(10)));
    rows.push((
        "ws terminal (cluster Admin)".into(),
        status.as_u16().to_string(),
        took,
    ));
    // the membership helper itself
    {
        let asked = Instant::now();
        let answer = has_cluster_membership(&state, cluster, &viewer_auth).await;
        let shown = match answer {
            Ok(allowed) => format!("Ok({allowed})"),
            Err(e) => format!("Err({} {:?})", e.status.as_u16(), e.message),
        };
        rows.push(("membership (Viewer)".to_string(), shown, asked.elapsed()));
    }
    let asked = Instant::now();
    let lookup = lookup_server_cluster(&state, server, None).await;
    rows.push((
        "lookup_server_cluster".into(),
        match lookup {
            Ok(_) => "Ok".into(),
            Err(e) => format!("Err({})", e.status.as_u16()),
        },
        asked.elapsed(),
    ));
    let tick_verdict = tick(&built).await;
    rows.push((
        "watchdog tick (cluster Admin)".into(),
        tick_verdict.0.as_u16().to_string(),
        tick_verdict.1,
    ));
    for (label, shown, took) in &rows {
        eprintln!("QA2C1 pool held: {label}: {shown} after {took:?}");
    }
    drop(held);
    let after = timed(
        &built,
        Who::Viewer,
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
    )
    .await;
    eprintln!("QA2C1 pool given back: {after:?}");
    assert_eq!(
        after.0,
        StatusCode::OK,
        "the pool serves again once its connections are back"
    );
    for (label, shown, took) in &rows {
        // never a hang: one wait for a place is 5 s; a gate that reads several facts may wait once per read, never for ever
        assert!(*took < Duration::from_secs(30), "{label}: {took:?}");
        // (a REST route answering 200 or a membership read answering Ok(true) would be an admission without a read of the facts: the
        // watchdog's 200 is its `Keep`, which is what a failed read must be)
        assert!(
            !shown.contains("Ok(true)") && !(label.starts_with("GET") && shown.starts_with("200")),
            "{label}: an answer that admits without a read: {shown}"
        );
        // (PG2c-1b, F-1: nor a verdict that refuses without one: the membership of a member whose read the pool refused is the 503)
        assert!(
            !shown.contains("Ok(false)") && !(label.starts_with("ws terminal") && shown == "403"),
            "{label}: an answer that refuses without a read: {shown}"
        );
    }
}
