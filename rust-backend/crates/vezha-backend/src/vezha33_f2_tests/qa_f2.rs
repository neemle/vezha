//! VEZHA-33 F2 QA (independent): what the slice's own tests did not pin.
//!
//! * plain: `PgPool::unconnected()` is test-only and cannot be reached from production code;
//!   `/api/health` answers 503 when the pool connects but the statement fails (the dev pinned
//!   only the "no connection" arm); the production `health` function is database-only (pin).
//! * database: the `cluster_access_grants` arm of the membership and rank gates (the arm that the
//!   dev's own planted failure did not reach) seen out of band, and the three gate helpers at the
//!   PRODUCTION pool size (10, 5 s acquire bound) under 2000 gate calls + 200 cluster-scoped
//!   requests while a request is parked on external I/O (the identity provider). No assertion is
//!   made on a time; the numbers are printed (`QA_F2_STARVATION`), the assertions are "no error"
//!   and "nothing held".

use super::{World, caller};
use crate::db_fault_harness::FaultyPostgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::*;
use crate::pg_pool::PoolConfig;
use crate::*;
use std::sync::Arc;
use std::time::Duration as StdDur;

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

fn src_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// The modules `main.rs` declares as test-only (`#[cfg(test)]` on the line before `mod name;`).
fn production_modules(main: &str) -> Vec<String> {
    let lines: Vec<&str> = main.lines().collect();
    let mut found = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("mod ")
            .or_else(|| trimmed.strip_prefix("pub(crate) mod "))
        else {
            continue;
        };
        let Some(name) = rest.strip_suffix(';') else {
            continue;
        };
        let test_only = n > 0 && lines[n - 1].trim() == "#[cfg(test)]";
        if !test_only {
            found.push(name.to_string());
        }
    }
    found
}

/// `PgPool::unconnected()` is a test double of a database that is down. If it were compiled into
/// the production binary, or called from a production module, a start without a database could
/// "succeed" over it. It is `#[cfg(test)]`, and no production module of the crate names it.
#[test]
fn qa_the_unconnected_pool_is_test_only_and_no_production_module_names_it() {
    let pool = std::fs::read_to_string(src_dir().join("pg_pool.rs"))
        .unwrap()
        .replace("\r\n", "\n");
    let at = pool
        .find("pub(crate) fn unconnected()")
        .expect("the test-only constructor");
    let before: Vec<&str> = pool[..at]
        .lines()
        .rev()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .take(2)
        .collect();
    assert!(
        before.contains(&"#[cfg(test)]"),
        "`PgPool::unconnected` lost its #[cfg(test)]: {before:?}"
    );
    let main = std::fs::read_to_string(src_dir().join("main.rs"))
        .unwrap()
        .replace("\r\n", "\n");
    let production_main = &main[..main
        .rfind("\n#[cfg(test)]\nmod tests {")
        .expect("tests module")];
    for name in ["unconnected", "PgPool::unconnected"] {
        assert!(
            !production_main.contains(name),
            "production code of main.rs names `{name}`"
        );
    }
    // every other production module (top-level file of it; a `#[cfg(test)]` tail is cut off)
    let mut scanned = 0;
    for module in production_modules(&main) {
        let path = src_dir().join(format!("{module}.rs"));
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let text = text.replace("\r\n", "\n");
        scanned += 1;
        let production = text.split("\n#[cfg(test)]").next().unwrap();
        if module == "pg_pool" {
            // the one definition, behind the attribute checked above
            assert_eq!(
                production.matches("unconnected").count(),
                0,
                "pg_pool.rs names `unconnected` outside its #[cfg(test)] part"
            );
            continue;
        }
        assert!(
            !production.contains("unconnected()"),
            "{module}.rs (a production module) calls `unconnected()`"
        );
    }
    assert!(
        scanned > 20,
        "the scan covered the production modules: {scanned}"
    );
    // VEZHA-37 QA finding 1: the modules of the main.rs split live in DIRECTORIES (`bootstrap/`, `http/`,
    // `http/dto/`, `integration/`, `mcp/`) and in `app_state.rs` / `compat.rs`: there is no `<module>.rs` for the
    // loop above to read. Walk the files the source corpus holds (the list `build.rs` generates, the single source
    // of truth: a directory it learns is scanned here without an edit). Only a `#[cfg(test)] mod ...` tail is cut
    // off (a `#[cfg(test)]` item in the middle of a file is production-adjacent and stays scanned).
    let mut walked = 0;
    let mut in_directories = 0;
    for relative in crate::source_corpus::FILES.lines() {
        if relative == "main.rs" {
            continue; // scanned above
        }
        let text = std::fs::read_to_string(src_dir().join(relative)).unwrap_or_else(|error| {
            panic!("the corpus names {relative}, which cannot be read: {error}")
        });
        let text = text.replace("\r\n", "\n");
        walked += 1;
        if relative.contains('/') {
            in_directories += 1;
        }
        let production = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
        for (number, line) in production.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            assert!(
                !line.contains("unconnected"),
                "{relative}:{}: a production file of the main family names the test-only `unconnected` pool: {line}",
                number + 1
            );
        }
    }
    assert!(
        walked >= 30 && in_directories >= 28,
        "the walk of the corpus files covered {walked} files, {in_directories} of them in directories"
    );
}

/// The `health` handler is the database and nothing else: a connection from the pool, a
/// `SELECT 1`, 200 `ok` only when both worked, 503 `db_unavailable` otherwise.
#[test]
fn qa_the_health_handler_is_database_only() {
    // VEZHA-37: the handler left main.rs for `http/health_docs.rs`: read the source corpus
    let main = crate::source_corpus::MAIN;
    let at = main
        .find("async fn health(State(state): State<Arc<AppState>>)")
        .expect("the health handler");
    let body = &main[at..at + main[at..].find("\n}\n").unwrap()];
    // VEZHA-29 S-RAW-9 (701.1): the check is the platform-admin read port's `ping` (a connection of the repositories' pool and the pool's own
    // probe statement), no longer a `state.business_db.get()` and a `SELECT 1` of this handler
    assert!(
        body.contains("state.ports.platform_admin_read.ping().await"),
        "{body}"
    );
    assert!(!body.contains("SELECT"), "{body}");
    // (the two 503 arms of before, the pool refusing and the statement failing, are ONE arm of the port's `ping`: it fails as one call)
    assert_eq!(
        body.matches("StatusCode::SERVICE_UNAVAILABLE").count(),
        1,
        "{body}"
    );
    assert_eq!(body.matches("StatusCode::OK").count(), 1, "{body}");
    assert!(!body.contains("in_memory"), "{body}");
}

/// The pool connects but the statement fails: the probe is 503 `db_unavailable`, never 200. (The
/// dev pinned the arm where the pool cannot give a connection; a probe that ignored the result of
/// `SELECT 1` would still have passed.)
#[tokio::test]
async fn qa_health_over_a_pool_whose_statement_fails_is_unavailable() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "qa-health").await.unwrap();
    {
        let guard = pool.get().await.unwrap();
        assert!(guard.query_opt("SELECT 1", &[]).await.is_err(), "premise");
    }
    let app = TestApp::over_pool(pool).await;
    let health = app
        .fetch(TestRequest::new("GET", "/api/health").client_ip(&next_client_ip()))
        .await;
    assert_eq!(
        (health.status, health.text().as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "db_unavailable")
    );
}

/// The deleted `role_gates_follow_the_ladder_without_a_business_database` also pinned that the audit
/// helper of the integrity / forensic writes "neither panics nor fails" when it cannot write (VEZHA-104
/// QA: a planted `panic!` there survived the suite). The helper always writes now; over a pool that
/// cannot connect it must still return, with the write counted as failed and nothing raised.
#[tokio::test]
async fn qa_the_audit_helper_of_the_write_routes_neither_panics_nor_fails_over_a_dead_pool() {
    let app = TestApp::unconnected().await;
    tokio::time::timeout(
        StdDur::from_secs(30),
        audit_server_write(
            &app.state,
            &HeaderMap::new(),
            Uuid::new_v4(),
            &caller(Uuid::new_v4()),
            Uuid::new_v4(),
            "IntegrityWatchCreate",
            serde_json::json!({ "path": "/srv" }),
        ),
    )
    .await
    .expect("the helper returns");
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

/// The `cluster_access_grants` arm (a table of older deployments; no ordinary test database has it)
/// of the membership gate and of the role rank, changed out of band: a grant added in SQL is an
/// Owner-equivalent member on the very next call, a grant removed is none, and a database that has
/// no such table at all answers the membership-only fallback (a member still in, an outsider out).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_qa_the_grants_arm_is_seen_by_the_very_next_gate_call() {
    let world = World::new().await;
    let state = world.state();
    let (cluster, server) = (world.fixture.cluster_id, world.server);
    let outsider = caller(world.fixture.outsider.id);
    let viewer = caller(world.fixture.viewer.id);
    let member = |who: AuthContext| async move {
        has_cluster_membership(state, cluster, &who).await.unwrap()
    };
    let rank = |who: AuthContext| async move { server_role_rank(state, server, &who).await };

    // no grants table: the fallback arm
    assert!(!member(outsider.clone()).await);
    assert!(member(viewer.clone()).await);
    assert_eq!(rank(outsider.clone()).await.unwrap_err().code, 0x00030022);

    // the table appears (a migration ran meanwhile) and holds a grant for the outsider
    world
        .run(&format!(
            "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{}')",
            outsider.user_id
        ))
        .await;
    assert!(member(outsider.clone()).await, "a grant is a membership");
    assert_eq!(
        rank(outsider.clone()).await.unwrap(),
        (cluster, cluster_role_rank("Owner")),
        "a grant holder ranks as Owner"
    );
    // a Viewer member who also holds a grant: the member row wins (Viewer), as before
    world
        .run(&format!(
            "INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{}')",
            viewer.user_id
        ))
        .await;
    assert_eq!(
        rank(viewer.clone()).await.unwrap(),
        (cluster, cluster_role_rank("Viewer"))
    );
    // the grant is withdrawn: refused on the next call
    world
        .run(&format!(
            "DELETE FROM cluster_access_grants WHERE user_id = '{}'",
            outsider.user_id
        ))
        .await;
    assert!(!member(outsider.clone()).await);
    assert_eq!(rank(outsider.clone()).await.unwrap_err().code, 0x00030022);
    // a grant on ANOTHER cluster is no access here
    let other = Uuid::new_v4();
    world
        .run(&format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{other}', '{}', 'other', 300); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{other}', '{}')",
            world.fixture.owner.id, outsider.user_id
        ))
        .await;
    assert!(!member(outsider.clone()).await, "a grant is per cluster");
    // a platform admin ranks as Owner without any row
    let admin = AuthContext {
        user_id: world.fixture.platform_admin.id,
        is_admin: true,
    };
    assert_eq!(
        rank(admin).await.unwrap(),
        (cluster, cluster_role_rank("Owner"))
    );
}

/// The nth percentile of a sorted vector of durations.
fn pct(sorted: &[StdDur], n: usize) -> StdDur {
    sorted[((sorted.len() * n) / 100).min(sorted.len() - 1)]
}

/// The gate helpers at the PRODUCTION pool size: a pool of 10 with the production 5 s acquire
/// bound, 2000 gate calls and 200 cluster-scoped requests, while one request is parked in a call to
/// the identity provider (the role change of a platform admin, held at the provider's token call;
/// it holds no connection). Phase 1 is a realistic crowd (40 in flight): all answered, rightly,
/// none refused. Phase 2 is the burst (all at once): on a loaded host the queue may outlast the
/// bound, so refusals are allowed, but only the pool's own 503 (VEZHA-35 PG2c-1b: the gate's former fail-closed 403 for a member whose
/// lookup the pool refused is a WRONG answer now, not an allowed refusal: F-1), never
/// a wrong positive or another error; every connection is back at the end and the pool serves
/// again. No time is asserted; the numbers are printed (`QA_F2_STARVATION`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_qa_gates_at_the_production_pool_size_are_not_starved_by_a_crowd_and_a_parked_call() {
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    let fixture = AuthFixture::seed(&db).await;
    let sql = connect_postgres(db.url(), "qa-starve").await.unwrap();
    let server = Uuid::new_v4();
    sql.execute(
        "INSERT INTO servers (id, cluster_id, name) VALUES ($1, $2, 'web-01')",
        &[&server, &fixture.cluster_id],
    )
    .await
    .unwrap();
    let pool = PgPool::with_config(db.url(), "business", PoolConfig::new(10))
        .await
        .unwrap()
        .with_acquire_limit(StdDur::from_secs(5));
    let app = Arc::new(
        TestApp::builder()
            .database(db)
            .business_pool(pool)
            .config_value("KEYCLOAK_ADMIN_PASSWORD", "placeholder-admin-pw-0123")
            .build()
            .await,
    );
    assert_eq!(app.state.business_db.stats().max_size, 10);
    let (cluster, server_id) = (fixture.cluster_id, server);
    let manager_token = app.stub.mint(&fixture.manager.token_spec());
    let admin_token = app.stub.mint(&fixture.platform_admin.token_spec().admin());
    // warm: the first request of each token provisions its user (a one-off cost, not the subject)
    for token in [&manager_token, &admin_token] {
        let warm = app
            .fetch(TestRequest::new("GET", "/api/auth/me").bearer(token))
            .await;
        assert_eq!(warm.status, StatusCode::OK, "{}", warm.text());
    }

    // one request parked on external I/O, deterministically (it has reached the provider)
    let hold = app.stub.hold_admin_call(AdminHoldPoint::Token);
    let parked = {
        let app = app.clone();
        let target = fixture.outsider.id;
        let token = admin_token.clone();
        tokio::spawn(async move {
            let response = app
                .fetch(
                    TestRequest::new("PUT", &format!("/api/platform-admin/users/{target}/role"))
                        .bearer(&token)
                        .client_ip(&next_client_ip())
                        .json_body(r#"{"isPlatformAdmin":true}"#),
                )
                .await;
            (response.status, response.text())
        })
    };
    // wait (bounded, on the condition and not on a sleep of fixed length) until the request has
    // reached the identity provider; if it ended instead, say how
    let waited = std::time::Instant::now();
    while app.stub.admin_calls().is_empty() {
        if parked.is_finished() {
            panic!(
                "the role change ended before reaching the provider: {:?}",
                parked.await
            );
        }
        assert!(
            waited.elapsed() < StdDur::from_secs(120),
            "the role change never reached the provider"
        );
        tokio::time::sleep(StdDur::from_millis(25)).await;
    }
    hold.reached().await;
    assert_eq!(
        app.state.business_db.stats().in_use,
        0,
        "the request parked on the identity provider holds no connection"
    );

    let ids = Ids {
        cluster,
        server: server_id,
        manager: fixture.manager.id,
        viewer: fixture.viewer.id,
        owner: fixture.owner.id,
        outsider: fixture.outsider.id,
        manager_token: manager_token.clone(),
    };
    // phase 1: a realistic crowd (at most 40 calls in flight: four times the pool), 2000 gate calls
    // and 200 requests, at the production bound: every call is answered, rightly, none refused
    let steady = run_phase(&app, &ids, Some(40)).await;
    // phase 2: the burst (2000 + 200 at once, nothing limits the queue) while the call to the
    // identity provider is still parked: on a loaded host the queue can outlast the 5 s bound, and
    // then the refusal must be the pool's own (a 503; a 403 for a member is a wrong answer since PG2c-1b): never a wrong
    // positive, never another error
    let burst = run_phase(&app, &ids, None).await;
    let after = app.state.business_db.stats();
    hold.release();
    let (parked_status, parked_text) = parked.await.unwrap();
    eprintln!(
        "QA_F2_STARVATION pool=10 acquire=5s steady[{}] burst[{}] parked_status={parked_status} in_use_after={} open={}",
        steady.summary(),
        burst.summary(),
        after.in_use,
        app.state.business_db.open_connections(),
    );
    assert_eq!(
        (steady.wrong, steady.refused_503, steady.req_not_ok),
        (0, 0, 0),
        "the steady crowd: {}",
        steady.summary()
    );
    assert_eq!(burst.wrong, 0, "the burst: {}", burst.summary());
    assert_eq!(
        burst.req_other,
        0,
        "a request failed otherwise than by the pool: {}",
        burst.summary()
    );
    assert_eq!(
        after.in_use, 0,
        "every connection was back after the crowd: {after:?}"
    );
    assert!(app.state.business_db.open_connections() <= 10);
    assert_eq!(
        parked_status,
        StatusCode::OK,
        "the parked request completed once released: {parked_text}"
    );
    // the pool recovered: one more call is answered at once
    assert_eq!(
        lookup_server_cluster(&app.state, server_id, None)
            .await
            .unwrap(),
        cluster
    );
}

#[derive(Clone)]
struct Ids {
    cluster: Uuid,
    server: Uuid,
    manager: Uuid,
    viewer: Uuid,
    owner: Uuid,
    outsider: Uuid,
    manager_token: String,
}

#[derive(Default)]
struct Phase {
    gate_times: Vec<StdDur>,
    req_times: Vec<StdDur>,
    /// a wrong answer or an error that is not the pool's
    wrong: usize,
    /// the pool's own refusal (503 `0x00090001`) of a gate call
    refused_503: usize,
    req_not_ok: usize,
    /// a request that failed otherwise than with a pool's own 503: the directory pool's `0x00090001` or the IN-TREE pool's refusal of the
    /// account-status read, `0x00010028` (the burst of 2200 holds the in-tree pool of ten for seconds, and a request that waited longer than
    /// its 5 s bound for the status read is refused by THAT pool: the hosted run of 2026-12-02 on 4 vCPUs met 4 of them; both are the retry-able
    /// 503 of a busy pool, and neither is a verdict on the caller)
    req_other: usize,
    /// the first three requests counted in `req_other`, status and text, so that a failure says what it was
    req_other_samples: Vec<String>,
    wall: StdDur,
}

impl Phase {
    fn summary(&self) -> String {
        let (mut g, mut r) = (self.gate_times.clone(), self.req_times.clone());
        g.sort();
        r.sort();
        format!(
            "gate p50={:?} p99={:?} max={:?} wrong={} refused_503={}; req p50={:?} p99={:?} max={:?} not_ok={} other={} {:?}; wall={:?}",
            pct(&g, 50),
            pct(&g, 99),
            g.last().unwrap(),
            self.wrong,
            self.refused_503,
            pct(&r, 50),
            pct(&r, 99),
            r.last().unwrap(),
            self.req_not_ok,
            self.req_other,
            self.req_other_samples,
            self.wall,
        )
    }
}

/// 2000 gate calls and 200 cluster-scoped requests on the pool of `app`, with at most `cap` of them
/// in flight (`None`: all at once).
async fn run_phase(app: &Arc<TestApp>, ids: &Ids, cap: Option<usize>) -> Phase {
    let started = std::time::Instant::now();
    let limit = Arc::new(tokio::sync::Semaphore::new(cap.unwrap_or(usize::MAX >> 4)));
    let mut gate_tasks = Vec::new();
    for n in 0..2000usize {
        let (state, ids, limit) = (app.state.clone(), ids.clone(), limit.clone());
        gate_tasks.push(tokio::spawn(async move {
            let _slot = limit.acquire().await.unwrap();
            let t = std::time::Instant::now();
            let (cluster, server) = (ids.cluster, ids.server);
            let pool_503 = |e: &ApiError| e.code == 0x0009_0001;
            // (right, refused by the pool): anything else is wrong. A member told "no access" (`Ok(false)`, or the 403 of the gate) is
            // WRONG since PG2c-1b (PG2c-1 QA F-1: it was the allowed "fail-closed" refusal of a lookup the pool refused)
            let verdict: (bool, bool) = match n % 5 {
                0 => match lookup_server_cluster(&state, server, None).await {
                    Ok(c) => (c == cluster, false),
                    Err(e) => (false, pool_503(&e)),
                },
                1 | 4 => {
                    let (who, rank) = if n % 5 == 1 {
                        (ids.manager, cluster_role_rank("Manager"))
                    } else {
                        (ids.owner, cluster_role_rank("Owner"))
                    };
                    match server_role_rank(&state, server, &caller(who)).await {
                        Ok((c, r)) => (c == cluster && r == rank, false),
                        Err(e) => (false, pool_503(&e)),
                    }
                }
                2 => match has_cluster_membership(&state, cluster, &caller(ids.outsider)).await {
                    // an outsider is never a member: `true` is the wrong positive
                    Ok(member) => (!member, false),
                    Err(e) => (false, pool_503(&e)),
                },
                _ => match has_cluster_membership(&state, cluster, &caller(ids.viewer)).await {
                    Ok(member) => (member, false),
                    Err(e) => (false, pool_503(&e)),
                },
            };
            (verdict, t.elapsed())
        }));
    }
    let mut request_tasks = Vec::new();
    for n in 0..200usize {
        let (app, ids, limit) = (app.clone(), ids.clone(), limit.clone());
        request_tasks.push(tokio::spawn(async move {
            let _slot = limit.acquire().await.unwrap();
            let t = std::time::Instant::now();
            let route = if n % 2 == 0 {
                format!(
                    "/api/clusters/{}/servers/{}/services",
                    ids.cluster, ids.server
                )
            } else {
                format!("/api/clusters/{}/members", ids.cluster)
            };
            let response = app
                .fetch(
                    TestRequest::new("GET", &route)
                        .bearer(&ids.manager_token)
                        .client_ip(&next_client_ip()),
                )
                .await;
            (response.status, response.text(), t.elapsed())
        }));
    }
    let mut phase = Phase::default();
    for task in gate_tasks {
        let ((right, pool), took) = task.await.unwrap();
        phase.gate_times.push(took);
        match (right, pool) {
            (true, _) => {}
            (false, true) => phase.refused_503 += 1,
            (false, false) => phase.wrong += 1,
        }
    }
    for task in request_tasks {
        let (status, text, took) = task.await.unwrap();
        phase.req_times.push(took);
        if status != StatusCode::OK {
            phase.req_not_ok += 1;
            if !(text.contains("0x00090001") || text.contains("0x00010028")) {
                phase.req_other += 1;
                if phase.req_other_samples.len() < 3 {
                    phase.req_other_samples.push(format!(
                        "{status} {}",
                        text.chars().take(160).collect::<String>()
                    ));
                }
            }
        }
    }
    phase.wall = started.elapsed();
    phase
}

/// The membership query itself fails (here: a `cluster_access_grants` that exists without the column
/// the query reads, an error that is NOT "table does not exist", so the fallback arm is not taken):
/// the 500 `ERR_MEMBERSHIP_LOOKUP_FAILED` for the caller who reaches it (an outsider): NOT "no access" (VEZHA-35 PG2c-1b, PG2c-1 QA F-1:
/// the request gates used to read a failed lookup as "no access", `LookupFailure::Deny`, and told a member so when the pool was busy; the
/// failure is the failure of the request for every gate now, and the answer says nothing about who the caller is). A planted
/// `Err(..) => true` on this arm survived the dev's tests (QA mutation M9); a planted `Err(..) => false` is red here too.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_qa_a_failing_membership_query_is_a_500_for_an_outsider_and_never_reaches_a_member() {
    let world = World::new().await;
    let state = world.state();
    let cluster = world.fixture.cluster_id;
    world
        .run("CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL)")
        .await;
    // VEZHA-35 PG2c-1: the member row and the grant are two reads of the access port now (`member_role`, then `holds_grant`), not one
    // `UNION ALL` statement. An outsider reaches the failing read and gets the 500 (PG2c-1b: for every gate; it was "no access" under
    // the request gates' `Deny`). A MEMBER is found by the first read and never reaches the grant, so a malformed legacy table no
    // longer takes a legitimate member's access away (the whole statement used to fail for him): the one behaviour difference of the
    // move on this path, pinned here (TESTING.md, PG2c-1 section 6, D2).
    let surfaced = has_cluster_membership(state, cluster, &caller(world.fixture.outsider.id))
        .await
        .unwrap_err();
    assert_eq!(
        (surfaced.status, surfaced.code),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::ERR_MEMBERSHIP_LOOKUP_FAILED
        ),
        "an outsider reaches the failing read: the 500, never a verdict"
    );
    assert!(
        has_cluster_membership(state, cluster, &caller(world.fixture.viewer.id))
            .await
            .unwrap(),
        "a member is found by the member row and never reaches the grant that fails"
    );
    // the owner never reaches that query: still a member
    assert!(
        has_cluster_membership(state, cluster, &caller(world.fixture.owner.id))
            .await
            .unwrap()
    );
}

/// A pool of ONE connection: no route of the gate matrix may need a second connection while it
/// holds the first (a nested `get()` would deadlock a small pool and, in production, a busy one: the
/// pool answers its 503 `0x00090001` after the acquire bound). The gate helpers are pool-only now,
/// so every handler that holds a checkout across a gate call would show here as a 503.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_qa_no_gated_route_needs_a_second_connection_while_it_holds_one() {
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    let fixture = AuthFixture::seed(&db).await;
    let sql = connect_postgres(db.url(), "qa-nested").await.unwrap();
    let server = Uuid::new_v4();
    sql.execute(
        "INSERT INTO servers (id, cluster_id, name) VALUES ($1, $2, 'web-01')",
        &[&server, &fixture.cluster_id],
    )
    .await
    .unwrap();
    let pool = PgPool::with_config(db.url(), "business", PoolConfig::new(1))
        .await
        .unwrap()
        .with_acquire_limit(StdDur::from_millis(1500));
    let app = TestApp::builder()
        .database(db)
        .business_pool(pool)
        .build()
        .await;
    let cluster = fixture.cluster_id;
    let base = format!("/api/clusters/{cluster}/servers/{server}");
    let routes: Vec<(&str, String)> = vec![
        ("GET", "/api/auth/me".to_string()),
        ("GET", format!("/api/clusters/{cluster}")),
        ("GET", format!("/api/clusters/{cluster}/members")),
        ("GET", format!("/api/clusters/{cluster}/my-role")),
        ("GET", format!("/api/clusters/{cluster}/servers")),
        ("GET", format!("/api/clusters/{cluster}/stats")),
        ("GET", format!("/api/clusters/{cluster}/audit")),
        ("GET", base.clone()),
        ("GET", format!("{base}/services")),
        ("GET", format!("{base}/docker/containers")),
        ("GET", format!("{base}/docker/containers/abc/logs")),
        ("POST", format!("{base}/docker/containers/abc/exec")),
        ("POST", format!("{base}/docker/containers/abc/restart")),
        ("GET", format!("{base}/integrity/watches")),
        ("GET", format!("{base}/metrics-range")),
        ("GET", format!("{base}/historical-metrics")),
        ("PUT", format!("{base}/pause")),
    ];
    let mut nested = Vec::new();
    // (caller, may legitimately be refused with 0x00030022): an outsider is refused with that code
    // by design; for a member it was the fail-closed answer of the membership gate (the former
    // `LookupFailure::Deny`) to a pool that could not give a connection, i.e. the signature of a
    // nested checkout inside a Deny gate, which `0x00090001` alone did not show (TL finding 4). Since
    // PG2c-1b a refused read is the pool's 503 from every gate, so the 503 alone shows it; the 403
    // check stays: a member told "no access" is wrong for any reason.
    for (who, refused_by_design) in [
        (&fixture.owner, false),
        (&fixture.cluster_admin, false),
        (&fixture.manager, false),
        (&fixture.viewer, false),
        (&fixture.outsider, true),
    ] {
        let token = app.stub.mint(&who.token_spec());
        for (method, route) in &routes {
            let mut request = TestRequest::new(method, route)
                .bearer(&token)
                .client_ip(&next_client_ip());
            if *method != "GET" {
                request = request.json_body("{}");
            }
            let Ok(response) =
                tokio::time::timeout(StdDur::from_secs(20), app.fetch(request)).await
            else {
                nested.push(format!("{method} {route}: no answer in 20 s"));
                continue;
            };
            let text = response.text();
            if text.contains("0x00090001") || (!refused_by_design && text.contains("0x00030022")) {
                nested.push(format!("{method} {route}: {text}"));
            }
        }
    }
    assert!(
        nested.is_empty(),
        "routes that needed a second connection while holding the only one:\n{}",
        nested.join("\n")
    );
}
