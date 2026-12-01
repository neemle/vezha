//! VEZHA-35 PG2b QA: the COST of one pool, measured as a rate and not as a single request (the dev's section 6 measures one read behind six
//! blocked writers: 4.44 s). Every access read of every cluster route now asks the repositories' pool of four connections, which the
//! favourites WRITES share. Three questions:
//!
//! 1. a lock on `process_favorites` that does not go away (a migration, a `CREATE INDEX`, a `VACUUM FULL`): writers that retry hold the
//!    four connections for the `lock_timeout` over and over. What do the access reads of a route that touches no favourite (a Viewer's
//!    members list, `my-role`) and a route that does not use the access port at all (the cluster list) see, over 20 s?
//! 2. no lock at all, only a crowd of low-privilege writers: can a Manager's flood of favourite creates (each 4 to 5 pool calls: the owner
//!    lookup, the access check, the write) make the reads of another user slow?
//! 3. the cascade: a handler that holds a connection of the in-tree pool while it waits for the repositories' pool.
//!
//! The tests PRINT their measurements (`eprintln!`, run with `--nocapture`) and assert only what must hold under any pool layout: never a
//! 500, never a hang past the bounds, the service recovered after the lock.

use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};

/// The repositories of the state through the composition root's own constructor, on a string that names its sessions.
fn rebuild_the_repositories(built: &mut Built) {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let separator = if url.contains('?') { '&' } else { '?' };
    let ports = crate::bootstrap::config::open_pg_adapters(
        &format!("{url}{separator}application_name=qa-pg2b-repositories"),
        crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE,
    )
    .expect("the adapters");
    let mut state = (*built.app.state).clone();
    state.ports = std::sync::Arc::new(vezha_application::Ports {
        favorites: ports.favorites,
        clusters: ports.clusters,
        cluster_access: ports.cluster_access,
        ..(*state.ports).clone()
    });
    let state = std::sync::Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
}

/// The two measurements that hold the server for long (22 s of table lock with eight retrying writers; 64 concurrent writers for 8 s)
/// run only when `QA_PG2B_MEASURE` is set: in the parallel database tier (8 threads, `max_connections` 100) they take connections other
/// tests need (the first full run of the tier failed one of them with "too many clients already", and each of them holds the pool of
/// the test and of the repositories for the whole run). The numbers of TESTING.md are from runs with the variable set, one at a time.
fn measuring() -> bool {
    if std::env::var("QA_PG2B_MEASURE").is_ok() {
        return true;
    }
    eprintln!(
        "QA: a measurement; set QA_PG2B_MEASURE=1 and run it alone (it would starve the parallel database tier)"
    );
    false
}

/// What one kind of probe saw: the status of each request and how long it took, with the moment it started.
#[derive(Default)]
struct Seen {
    at: Vec<Duration>,
    took: Vec<Duration>,
    status: Vec<StatusCode>,
}

impl Seen {
    fn push(&mut self, at: Duration, took: Duration, status: StatusCode) {
        self.at.push(at);
        self.took.push(took);
        self.status.push(status);
    }

    fn percentile(&self, p: f64) -> Duration {
        let mut sorted = self.took.clone();
        sorted.sort();
        if sorted.is_empty() {
            return Duration::ZERO;
        }
        sorted[(((sorted.len() - 1) as f64) * p).round() as usize]
    }

    fn count(&self, status: StatusCode) -> usize {
        self.status.iter().filter(|s| **s == status).count()
    }

    fn summary(&self, name: &str) -> String {
        format!(
            "{name}: {} requests, {} x 200, {} x 503, {} other; took p50 {:.0?}, p95 {:.0?}, max {:.0?}",
            self.status.len(),
            self.count(StatusCode::OK),
            self.count(StatusCode::SERVICE_UNAVAILABLE),
            self.status.len()
                - self.count(StatusCode::OK)
                - self.count(StatusCode::SERVICE_UNAVAILABLE),
            self.percentile(0.5),
            self.percentile(0.95),
            self.took.iter().max().copied().unwrap_or_default(),
        )
    }

    /// The same, for the requests that STARTED in `[from, to)` seconds of the run.
    fn window(&self, from: u64, to: u64) -> Seen {
        let mut out = Seen::default();
        for (n, at) in self.at.iter().enumerate() {
            if *at >= Duration::from_secs(from) && *at < Duration::from_secs(to) {
                out.push(*at, self.took[n], self.status[n]);
            }
        }
        out
    }
}

/// Runs `probe` every `every` until `until` (measured from `origin`).
async fn probe_loop(
    built: &Built,
    who: Who,
    path: &str,
    origin: Instant,
    until: Duration,
    every: Duration,
) -> Seen {
    let mut seen = Seen::default();
    while origin.elapsed() < until {
        let started = origin.elapsed();
        let asked = Instant::now();
        let response = call(built, Some(who), "GET", path, None).await;
        seen.push(started, asked.elapsed(), response.status);
        tokio::time::sleep(every).await;
    }
    seen
}

/// QUESTION 1. A table lock that stays for 22 s; 8 owners retry their create all the time (each ends in a 503 after the lock bound, then
/// asks again), and four probes ask every 250 ms: a Viewer's members list and `my-role` (access port only), the cluster list (the in-tree
/// pool only) and the owner's own favourites list (the repositories, a read).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sustained_slow_writers_and_the_access_reads_of_unrelated_routes() {
    if !measuring() {
        return;
    }
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rebuild_the_repositories(&mut built);
    let holder = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-pg2b-lock-holder",
    )
    .await
    .expect("a holder");
    // warm the sign-in and the pools before the lock
    for path in [
        "/api/clusters/{cluster_id}/members",
        "/api/clusters/{cluster_id}/my-role",
        "/api/clusters",
    ] {
        let warm = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert_eq!(warm.status, StatusCode::OK, "{path}: {}", warm.text());
    }
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .expect("the table lock");
    let origin = Instant::now();
    let run = Duration::from_secs(20);
    let writers = (0..8).map(|w| {
        let built = &built;
        async move {
            let mut ends = Vec::new();
            let mut n = 0;
            while origin.elapsed() < run {
                n += 1;
                let body = format!(
                    r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"qa sustained {w} {n}","displayName":"qa"}}"#
                );
                let asked = Instant::now();
                let response = call(
                    built,
                    Some(Who::Owner),
                    "POST",
                    "/api/clusters/{cluster_id}/process-favorites",
                    Some(&body),
                )
                .await;
                ends.push((response.status, asked.elapsed()));
            }
            ends
        }
    });
    let every = Duration::from_millis(250);
    let (writes, members, my_role, clusters, list) = tokio::join!(
        futures_util::future::join_all(writers),
        probe_loop(
            &built,
            Who::Viewer,
            "/api/clusters/{cluster_id}/members",
            origin,
            run,
            every
        ),
        probe_loop(
            &built,
            Who::Viewer,
            "/api/clusters/{cluster_id}/my-role",
            origin,
            run,
            every
        ),
        probe_loop(&built, Who::Owner, "/api/clusters", origin, run, every),
        probe_loop(
            &built,
            Who::Owner,
            "/api/clusters/{cluster_id}/process-favorites",
            origin,
            run,
            every
        ),
    );
    holder.batch_execute("ROLLBACK").await.expect("release");
    let writes: Vec<_> = writes.into_iter().flatten().collect();
    eprintln!(
        "QA sustained lock (22 s), 8 retrying writers: {} creates ended, {} x 503, {} other; slowest {:.1?}",
        writes.len(),
        writes
            .iter()
            .filter(|(s, _)| *s == StatusCode::SERVICE_UNAVAILABLE)
            .count(),
        writes
            .iter()
            .filter(|(s, _)| *s != StatusCode::SERVICE_UNAVAILABLE)
            .count(),
        writes.iter().map(|(_, t)| *t).max().unwrap_or_default()
    );
    for (name, seen) in [
        ("members list of a Viewer (access port)", &members),
        ("my-role of a Viewer (access port)", &my_role),
        ("cluster list of the owner (in-tree pool only)", &clusters),
        ("favourites list of the owner (repositories' pool)", &list),
    ] {
        eprintln!("QA   {}", seen.summary(name));
        for (from, to) in [(0, 5), (5, 10), (10, 15), (15, 20)] {
            eprintln!(
                "QA     [{from:>2}-{to:>2} s) {}",
                seen.window(from, to).summary("window")
            );
        }
    }
    for seen in [&members, &my_role, &clusters, &list] {
        assert!(
            seen.status
                .iter()
                .all(|s| *s == StatusCode::OK || *s == StatusCode::SERVICE_UNAVAILABLE),
            "served or the pool's 503, never a 500: {:?}",
            seen.status
        );
        assert!(
            seen.took.iter().all(|t| *t < Duration::from_secs(12)),
            "no read waits past the acquire bound and a lock bound"
        );
    }
    // PG2c-1 ACCEPTANCE (the orchestrator's decision "ISO3": the favourites on a pool of their own): the access reads of a route that
    // touches no favourite are served for the WHOLE lock, in the tens of milliseconds, none of them refused (at PG2b: 4 requests in
    // 20 s, p50 5 s, one of them a 503)
    for (name, seen) in [("members list", &members), ("my-role", &my_role)] {
        assert!(
            seen.status.len() >= 40,
            "{name}: {} requests in 20 s: the probe asks four times a second and none waits",
            seen.status.len()
        );
        assert_eq!(
            seen.count(StatusCode::SERVICE_UNAVAILABLE),
            0,
            "{name}: no 503 under the favourites' lock"
        );
        assert!(
            seen.percentile(0.5) < Duration::from_millis(100),
            "{name}: p50 {:?} under the lock on process_favorites",
            seen.percentile(0.5)
        );
    }
    // after the lock the same read is served at once
    tokio::time::sleep(Duration::from_secs(11)).await;
    let again = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
}

/// QUESTION 2. No lock: 64 loops of favourite creates by the Manager (distinct patterns, each a 201), 8 seconds; the same probes as
/// above, and a quiet baseline of 3 seconds before the flood.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_crowd_of_fast_favourite_creates_and_the_reads_of_another_user() {
    if !measuring() {
        return;
    }
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rebuild_the_repositories(&mut built);
    for path in [
        "/api/clusters/{cluster_id}/members",
        "/api/clusters/{cluster_id}/my-role",
        "/api/clusters",
    ] {
        let warm = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert_eq!(warm.status, StatusCode::OK, "{path}: {}", warm.text());
    }
    let origin = Instant::now();
    let quiet = Duration::from_secs(3);
    let end = Duration::from_secs(11);
    let writers = (0..64).map(|w| {
        let built = &built;
        async move {
            tokio::time::sleep(quiet).await;
            let mut ends = Vec::new();
            let mut n = 0;
            while origin.elapsed() < end {
                n += 1;
                let body = format!(
                    r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"qa flood {w} {n}","displayName":"qa"}}"#
                );
                let asked = Instant::now();
                let response = call(
                    built,
                    Some(Who::Manager),
                    "POST",
                    "/api/clusters/{cluster_id}/process-favorites",
                    Some(&body),
                )
                .await;
                ends.push((response.status, asked.elapsed()));
            }
            ends
        }
    });
    let every = Duration::from_millis(100);
    let (writes, members, my_role, clusters) = tokio::join!(
        futures_util::future::join_all(writers),
        probe_loop(
            &built,
            Who::Viewer,
            "/api/clusters/{cluster_id}/members",
            origin,
            end,
            every
        ),
        probe_loop(
            &built,
            Who::Viewer,
            "/api/clusters/{cluster_id}/my-role",
            origin,
            end,
            every
        ),
        probe_loop(&built, Who::Owner, "/api/clusters", origin, end, every),
    );
    let writes: Vec<_> = writes.into_iter().flatten().collect();
    let created = writes
        .iter()
        .filter(|(s, _)| *s == StatusCode::CREATED)
        .count();
    eprintln!(
        "QA flood (64 loops, 8 s): {} creates ended, {created} x 201, {} other statuses; slowest {:.1?}; {:.0} creates/s",
        writes.len(),
        writes.len() - created,
        writes.iter().map(|(_, t)| *t).max().unwrap_or_default(),
        created as f64 / 8.0
    );
    for (name, seen) in [
        ("members list of a Viewer (access port)", &members),
        ("my-role of a Viewer (access port)", &my_role),
        ("cluster list of the owner (in-tree pool only)", &clusters),
    ] {
        eprintln!(
            "QA   {}",
            seen.window(0, 3).summary(&format!("{name}, quiet"))
        );
        eprintln!(
            "QA   {}",
            seen.window(3, 11).summary(&format!("{name}, flood"))
        );
    }
    for seen in [&members, &my_role, &clusters] {
        assert!(
            seen.status
                .iter()
                .all(|s| *s == StatusCode::OK || *s == StatusCode::SERVICE_UNAVAILABLE),
            "served or the pool's 503, never a 500"
        );
    }
    // PG2c-1 ACCEPTANCE: another user's reads during the flood of creates (the creates are on the favourites' pool of two, the reads on the
    // directory pool): p50 under 200 ms, none refused (at PG2b: p50 2 s, 4 requests in 8 s)
    for (name, seen) in [("members list", &members), ("my-role", &my_role)] {
        let flood = seen.window(3, 11);
        assert_eq!(
            flood.count(StatusCode::SERVICE_UNAVAILABLE),
            0,
            "{name}: no 503 during the flood"
        );
        assert!(
            flood.percentile(0.5) < Duration::from_millis(200),
            "{name}: p50 {:?} during a flood of favourite creates",
            flood.percentile(0.5)
        );
    }
}

/// QUESTION 3, the cascade: the lock stays, four writers hold the repositories' pool, and a CROWD of 24 Viewers asks for the members
/// list (every one of those handlers takes a connection of the in-tree pool FIRST and then waits for the repositories' pool: the in-tree
/// pool of a test process is 4, production 10). A request that needs the in-tree pool only (the cluster list) arrives behind them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_wait_for_the_repositories_pool_holds_a_connection_of_the_in_tree_pool() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rebuild_the_repositories(&mut built);
    let holder = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-pg2b-lock-holder",
    )
    .await
    .expect("a holder");
    for path in ["/api/clusters/{cluster_id}/members", "/api/clusters"] {
        let warm = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert_eq!(warm.status, StatusCode::OK, "{path}: {}", warm.text());
    }
    // PG2c-1: THE CONTROL, the same crowd and the same cluster list with NO lock and no writers. 24 members lists at once on the
    // in-tree pool (4 in a test process) queue for it by themselves; how long the cluster list waits behind them is a property of the
    // host's load, not of the lock, and the acceptance below compares the locked run with this one.
    let control_crowd = (0..24).map(|_| {
        let built = &built;
        async move {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let asked = Instant::now();
            let response = call(
                built,
                Some(Who::Viewer),
                "GET",
                "/api/clusters/{cluster_id}/members",
                None,
            )
            .await;
            (response.status, asked.elapsed())
        }
    });
    let control_unrelated = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let asked = Instant::now();
        let response = call(&built, Some(Who::Owner), "GET", "/api/clusters", None).await;
        (response.status, asked.elapsed())
    };
    let (control_crowd, control_unrelated) = tokio::join!(
        futures_util::future::join_all(control_crowd),
        control_unrelated
    );
    let mut control_seen = Seen::default();
    for (status, took) in &control_crowd {
        control_seen.push(Duration::ZERO, *took, *status);
    }
    eprintln!(
        "QA cascade CONTROL (no lock): {}; the cluster list behind them: {} after {:.1?}",
        control_seen.summary("24 Viewers' members lists"),
        control_unrelated.0,
        control_unrelated.1
    );
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .expect("the table lock");
    let origin = Instant::now();
    let creates = (0..4).map(|w| {
        let built = &built;
        async move {
            let body = format!(
                r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"qa cascade {w}","displayName":"qa"}}"#
            );
            call(
                built,
                Some(Who::Owner),
                "POST",
                "/api/clusters/{cluster_id}/process-favorites",
                Some(&body),
            )
            .await
            .status
        }
    });
    let crowd = (0..24).map(|_| {
        let built = &built;
        async move {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let asked = Instant::now();
            let response = call(
                built,
                Some(Who::Viewer),
                "GET",
                "/api/clusters/{cluster_id}/members",
                None,
            )
            .await;
            (response.status, asked.elapsed())
        }
    });
    let unrelated = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let asked = Instant::now();
        let response = call(&built, Some(Who::Owner), "GET", "/api/clusters", None).await;
        (response.status, asked.elapsed())
    };
    let release = async {
        tokio::time::sleep(Duration::from_secs(9)).await;
        holder.batch_execute("ROLLBACK").await.expect("release");
    };
    let (writes, crowd, unrelated, ()) = tokio::join!(
        futures_util::future::join_all(creates),
        futures_util::future::join_all(crowd),
        unrelated,
        release
    );
    let mut seen = Seen::default();
    for (status, took) in &crowd {
        seen.push(Duration::ZERO, *took, *status);
    }
    eprintln!(
        "QA cascade: 4 blocked creates {:?}; {}; the cluster list (in-tree pool only) behind them: {} after {:.1?}; run {:.1?}",
        writes.iter().map(|s| s.as_u16()).collect::<Vec<_>>(),
        seen.summary("24 Viewers' members lists"),
        unrelated.0,
        unrelated.1,
        origin.elapsed()
    );
    assert!(
        unrelated.0 == StatusCode::OK || unrelated.0 == StatusCode::SERVICE_UNAVAILABLE,
        "served or the pool's 503: {}",
        unrelated.0
    );
    assert!(
        crowd
            .iter()
            .all(|(s, _)| *s == StatusCode::OK || *s == StatusCode::SERVICE_UNAVAILABLE),
        "never a 500"
    );
    // PG2c-1 ACCEPTANCE: the cascade is over. The cluster list needs the in-tree pool only and must not wait behind the members lists
    // BECAUSE OF THE LOCK (at PG2b: 3.6 s against 24 ms): the locked run is compared with the control run above (the same crowd with no
    // lock), which absorbs the load of the host; under 2.5 s in any tier (the PG2b measurement of the one-pool tree was 3.6 s: a slow runner must not be the rate); under 100 ms on a quiet host (`QA_PG2B_MEASURE`, QA's own
    // threshold: the control is then itself a few milliseconds)
    assert_eq!(unrelated.0, StatusCode::OK, "the cluster list is served");
    assert!(
        unrelated.1 < Duration::from_millis(2500),
        "the cluster list waited {:?} behind the members lists",
        unrelated.1
    );
    assert!(
        unrelated.1 <= control_unrelated.1 + Duration::from_millis(750),
        "the cluster list waited {:?} with the lock and {:?} without it: the lock delays an in-tree route",
        unrelated.1,
        control_unrelated.1
    );
    assert!(
        seen.percentile(0.5) <= control_seen.percentile(0.5) + Duration::from_millis(750),
        "the members lists took p50 {:?} with the lock and {:?} without it",
        seen.percentile(0.5),
        control_seen.percentile(0.5)
    );
    if std::env::var("QA_PG2B_MEASURE").is_ok() && control_unrelated.1 < Duration::from_millis(100)
    {
        assert!(
            unrelated.1 < Duration::from_millis(100),
            "measured on a quiet host: the cluster list waited {:?}",
            unrelated.1
        );
    }
}

/// SECURITY: the access reads of a request on a repositories' pool that cannot reach its database. The connection string carries a
/// planted password and a planted role name; the request is a Viewer's members list (the owner lookup, the access check). Everything
/// the process logs at TRACE, every target, and the answer are searched for them: the answer is the pool's fixed 503, the logs name
/// neither the password, the role, nor a SQL text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_access_reads_of_a_database_nobody_listens_on_log_no_secret_and_answer_the_fixed_503()
 {
    use crate::auth_db_outage_tests::LogBuffer;
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let secret = "qa-planted-password-7f3a91c2";
    let role = "qa_planted_role_c41d";
    let ports = crate::bootstrap::config::open_pg_adapters(
        &format!("postgres://{role}:{secret}@127.0.0.1:1/qa_planted_db"),
        4,
    )
    .expect("the adapters");
    let mut state = (*built.app.state).clone();
    state.ports = std::sync::Arc::new(vezha_application::Ports {
        favorites: ports.favorites,
        clusters: ports.clusters,
        cluster_access: ports.cluster_access,
        ..(*state.ports).clone()
    });
    let state = std::sync::Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
    // the sign-in of the viewer first (the identity stub's key set), so that the request reaches the access reads
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let mut answers = Vec::new();
    {
        let _guard = tracing::subscriber::set_default(subscriber);
        for path in [
            "/api/clusters/{cluster_id}/members",
            "/api/clusters/{cluster_id}/my-role",
            "/api/clusters/{cluster_id}/process-favorites",
            "/api/clusters/{cluster_id}/alert-rule-groups",
        ] {
            let response = call(&built, Some(Who::Viewer), "GET", path, None).await;
            answers.push((path, response.status, response.text()));
        }
    }
    let logs = buffer.text();
    for (path, status, body) in &answers {
        eprintln!("QA secret: {path}: {status} {body}");
        assert_eq!(*status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        for needle in [
            secret,
            role,
            "qa_planted_db",
            "SELECT",
            "\"clusters\"",
            "cluster_members",
        ] {
            assert!(
                !body.contains(needle),
                "{path}: the answer holds `{needle}`: {body}"
            );
        }
    }
    for needle in [secret, role, "qa_planted_db", "SELECT ", "cluster_members"] {
        assert!(!logs.contains(needle), "the log holds `{needle}`");
    }
    assert!(
        logs.len() > 100,
        "the TRACE capture saw the request ({} bytes)",
        logs.len()
    );
}
