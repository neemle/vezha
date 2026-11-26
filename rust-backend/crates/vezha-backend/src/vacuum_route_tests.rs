//! `POST /api/platform-admin/vacuum-metrics` through the real router (VEZHA-83): the first call
//! answers 202 and runs, a call while a run is in flight answers 409 and spawns nothing, a call
//! right after a run answers 429, the authorisation is the one it was, and a run that is held up,
//! fails or overruns ends in a counted, logged outcome and gives the gate back.
//!
//! The tests of the refusals that need no database run in the plain tier; the ones that run the
//! statement need a Postgres (`#[ignore]`, see `rust-backend/TESTING.md`): the metrics database is
//! a plain-Postgres stand-in with a `metric_samples` table (no TimescaleDB, VEZHA-31), and the
//! run is held in flight by a lock another connection takes on that table (`VACUUM FULL` waits
//! for its ACCESS EXCLUSIVE lock behind it), not by a sleep.

use std::time::Duration;

use axum::http::StatusCode;

use super::db_fault_harness::FaultyPostgres;
use super::enrolment_otp_tests::capture_warnings;
use super::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use super::oidc_stub::TokenSpec;
use super::pg_test_harness::TestDb;
use super::vacuum_gate::{VacuumCounts, VacuumGate, VacuumLimits};
use super::vacuum_gate_tests::{ManualClock, test_limits};
use super::*;

const PATH: &str = "/api/platform-admin/vacuum-metrics";
const ERR_NOT_ADMIN: &str = "0x00080038";
const ERR_NO_METRICS_DB: &str = "0x00080029";
const ERR_RUNNING: &str = "0x0008003C";
const ERR_TOO_SOON: &str = "0x0008003D";

fn admin_token(app: &TestApp) -> String {
    app.stub.mint(&TokenSpec::user("root@vezha.test").admin())
}

async fn post(app: &TestApp, token: Option<&str>) -> HttpResponse {
    let mut request = TestRequest::new("POST", PATH).client_ip(&next_client_ip());
    if let Some(token) = token {
        request = request.bearer(token);
    }
    app.fetch(request).await
}

/// The app with the gate of the test in place of the production one (the router is rebuilt from
/// a copy of the state; the pools are shared).
fn with_gate(app: &mut TestApp, gate: &Arc<VacuumGate>) {
    let mut state = (*app.state).clone();
    state.metrics_vacuum = gate.clone();
    app.router = build_router(Arc::new(state), false);
}

// ---------------------------------------------------------------------------
// No database needed: nothing is spawned on a refusal of the old kinds
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn authorisation_is_unchanged_and_nothing_is_spawned_without_it() {
    let mut app = TestApp::on_database().await;
    let clock = ManualClock::new();
    let gate = VacuumGate::new(test_limits(), clock.clock());
    with_gate(&mut app, &gate);

    let anonymous = post(&app, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.json()["code"], "0x00010023");
    assert_eq!(anonymous.json()["error"], "missing bearer token");

    let user = app.stub.mint(&TokenSpec::user("plain@vezha.test"));
    let plain = post(&app, Some(&user)).await;
    assert_eq!(plain.status, StatusCode::FORBIDDEN);
    assert_eq!(plain.json()["code"], ERR_NOT_ADMIN);
    assert_eq!(plain.json()["error"], "platform admin role is required");

    assert_eq!(
        gate.counts(),
        VacuumCounts::default(),
        "the gate was never reached"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_metrics_database_the_answer_is_still_500_and_the_gate_is_untouched() {
    let mut app = TestApp::on_database().await;
    let gate = VacuumGate::new(test_limits(), ManualClock::new().clock());
    with_gate(&mut app, &gate);
    let token = admin_token(&app);

    for _ in 0..2 {
        let response = post(&app, Some(&token)).await;
        assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(response.json()["code"], ERR_NO_METRICS_DB);
        assert_eq!(response.json()["error"], "metrics DB not available");
    }
    assert_eq!(gate.counts(), VacuumCounts::default());
}

// ---------------------------------------------------------------------------
// Against a real Postgres
// ---------------------------------------------------------------------------

struct Rig {
    app: TestApp,
    url: String,
    token: String,
    gate: Arc<VacuumGate>,
    clock: ManualClock,
}

async fn rig(limits: VacuumLimits) -> Rig {
    let db = TestDb::create_empty().await.expect("a disposable database");
    let url = db.url().to_string();
    let setup = connect_postgres(&url, "vacuum-setup")
        .await
        .expect("connect");
    setup
        .batch_execute(
            "CREATE TABLE metric_samples (
                 server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
                 metric_value DOUBLE PRECISION NOT NULL,
                 recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                 labels_json TEXT NOT NULL DEFAULT '');
             INSERT INTO metric_samples (server_id, metric_key, metric_value)
                 VALUES ('web-01', 'cpu.total', 10), ('web-01', 'cpu.total', 30);",
        )
        .await
        .expect("seed the stand-in");
    let mut app = TestApp::builder()
        .database(
            crate::pg_test_harness::TestDb::create()
                .await
                .expect("create the business database"),
        )
        .metrics_database(db)
        .build()
        .await;
    let clock = ManualClock::new();
    let gate = VacuumGate::new(limits, clock.clock());
    with_gate(&mut app, &gate);
    let token = admin_token(&app);
    Rig {
        app,
        url,
        token,
        gate,
        clock,
    }
}

impl Rig {
    async fn call(&self) -> HttpResponse {
        post(&self.app, Some(&self.token)).await
    }

    /// A second connection that holds ACCESS SHARE on the table until `release`, so a
    /// `VACUUM FULL` has to wait for it.
    async fn hold_the_table(&self) -> tokio_postgres::Client {
        let holder = connect_postgres(&self.url, "vacuum-holder")
            .await
            .expect("connect");
        holder
            .batch_execute("BEGIN; LOCK TABLE metric_samples IN ACCESS SHARE MODE;")
            .await
            .expect("take the lock");
        holder
    }

    async fn until(&self, what: &str, done: impl Fn(VacuumCounts) -> bool) {
        for _ in 0..4000 {
            if done(self.gate.counts()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "gave up waiting for: {what}; counts {:?}",
            self.gate.counts()
        );
    }
}

/// The first call is 202 with no body and the statement really runs: on the stand-in it ends
/// as a completed run (the outcome is counted, which the old code never made visible).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_first_call_is_202_and_the_vacuum_completes() {
    let rig = rig(test_limits()).await;
    let response = rig.call().await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
    assert!(response.body.is_empty(), "the 202 has no body, as before");
    rig.until("the run to complete", |c| c.completed == 1).await;
    let seen = rig.gate.counts();
    assert_eq!(
        (seen.started, seen.failed, seen.timed_out, seen.aborted),
        (1, 0, 0, 0)
    );
}

/// A call while a run is in flight is 409 `0x0008003C` and spawns nothing; the run is held by a
/// real lock. While it waits, the SHARED metrics connection still answers (the vacuum is on a
/// connection of its own, not queued in front of every other metrics statement). When the lock
/// is let go the run completes, the next call is 429 `0x0008003D` until the clock passes the
/// interval, and then it is 202 and runs again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_call_during_a_run_is_409_and_spawns_nothing_and_the_pool_still_answers() {
    let rig = rig(test_limits()).await;
    let holder = rig.hold_the_table().await;

    assert_eq!(rig.call().await.status, StatusCode::ACCEPTED);
    for _ in 0..3 {
        let refused = rig.call().await;
        assert_eq!(refused.status, StatusCode::CONFLICT);
        assert_eq!(refused.json()["code"], ERR_RUNNING);
        assert_eq!(
            refused.json()["error"],
            "a metrics vacuum is already running"
        );
    }
    let seen = rig.gate.counts();
    assert_eq!(
        (seen.started, seen.refused_running),
        (1, 3),
        "one run, three refusals"
    );
    assert_eq!(seen.completed, 0, "still waiting for the table");

    // the shared metrics connection is not behind the vacuum
    let pool = rig.app.state.metrics_db.as_ref().expect("metrics pool");
    let answered = tokio::time::timeout(Duration::from_secs(5), async {
        let conn = pool.get().await.expect("a connection");
        conn.query_one("SELECT 1::int", &[])
            .await
            .expect("SELECT 1")
    })
    .await
    .expect("the shared metrics connection must answer while the vacuum waits");
    assert_eq!(answered.get::<_, i32>(0), 1);

    holder
        .batch_execute("COMMIT")
        .await
        .expect("let the table go");
    rig.until("the run to complete", |c| c.completed == 1).await;

    let too_soon = rig.call().await;
    assert_eq!(too_soon.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(too_soon.json()["code"], ERR_TOO_SOON);
    assert_eq!(too_soon.json()["error"], "a metrics vacuum ran recently");

    rig.clock.advance(test_limits().min_interval);
    assert_eq!(rig.call().await.status, StatusCode::ACCEPTED);
    rig.until("the second run to complete", |c| c.completed == 2)
        .await;
    let seen = rig.gate.counts();
    assert_eq!((seen.started, seen.refused_too_soon), (2, 1));
}

/// A statement that fails is a counted, logged failure with its cause, and the gate opens again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_failing_vacuum_is_counted_and_logged_and_releases_the_gate() {
    capture_warnings();
    let rig = rig(test_limits()).await;
    let admin = connect_postgres(&rig.url, "vacuum-admin")
        .await
        .expect("connect");
    admin
        .batch_execute("ALTER TABLE metric_samples RENAME TO metric_samples_gone")
        .await
        .expect("make the statement fail");

    assert_eq!(
        rig.call().await.status,
        StatusCode::ACCEPTED,
        "the answer does not wait for it"
    );
    rig.until("the failure", |c| c.failed == 1).await;
    // the counter is bumped just before the line is written: wait for the line
    let mut line = None;
    for _ in 0..1000 {
        let text = capture_warnings().text();
        line = text
            .lines()
            .find(|l| l.contains("metrics VACUUM FULL failed") && l.contains("does not exist"))
            .map(str::to_string);
        if line.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let line = line.expect("a failure line with the database's cause");
    assert!(line.contains("elapsed_ms="), "{line}");

    assert_eq!(
        rig.call().await.status,
        StatusCode::TOO_MANY_REQUESTS,
        "released, then the interval"
    );
    rig.clock.advance(test_limits().min_interval);
    admin
        .batch_execute("ALTER TABLE metric_samples_gone RENAME TO metric_samples")
        .await
        .expect("put it back");
    assert_eq!(rig.call().await.status, StatusCode::ACCEPTED);
    rig.until("the retry to complete", |c| c.completed == 1)
        .await;
}

/// A run that overruns its bound is cancelled by the database (`statement_timeout`), counted as a
/// timeout, and the gate opens again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_run_over_its_bound_is_cancelled_and_counted_as_a_timeout() {
    let limits = VacuumLimits {
        run_limit: Duration::from_secs(1),
        ..test_limits()
    };
    let rig = rig(limits).await;
    let holder = rig.hold_the_table().await;

    assert_eq!(rig.call().await.status, StatusCode::ACCEPTED);
    rig.until("the timeout", |c| c.timed_out == 1).await;
    let seen = rig.gate.counts();
    assert_eq!((seen.completed, seen.failed, seen.aborted), (0, 0, 0));

    holder
        .batch_execute("COMMIT")
        .await
        .expect("let the table go");
    assert_eq!(
        rig.call().await.status,
        StatusCode::TOO_MANY_REQUESTS,
        "released, then the interval"
    );
    rig.clock.advance(limits.min_interval);
    assert_eq!(rig.call().await.status, StatusCode::ACCEPTED);
    // The second run carries the same 1 s bound as the first, so on a loaded machine the real
    // `VACUUM FULL` may itself outlast it (seen when the tier ran beside a compile): what is proven
    // here is that the gate admitted it and that it ended in an outcome, not which of the two (a
    // completed run is proven by `db_the_first_call_is_202_and_the_vacuum_completes`).
    rig.until("the next run to end", |c| {
        c.started == 2 && c.completed + c.timed_out == 2
    })
    .await;
    assert_eq!(rig.gate.counts().failed, 0);
}

/// The lock wait is bounded too: a table that stays held longer than the lock wait limit ends
/// the run as a failure by the database (`lock_timeout`), before the run limit, so a queued
/// ACCESS EXCLUSIVE request cannot stall readers and ingest for the whole run limit.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_wait_for_the_lock_is_bounded_separately() {
    capture_warnings();
    let limits = VacuumLimits {
        lock_wait_limit: Duration::from_secs(1),
        ..test_limits()
    };
    let rig = rig(limits).await;
    let holder = rig.hold_the_table().await;

    let began = std::time::Instant::now();
    assert_eq!(rig.call().await.status, StatusCode::ACCEPTED);
    rig.until("the lock timeout", |c| c.failed == 1).await;
    // the database's own lock timeout (SQLSTATE 55P03), well inside the 60 s run limit
    assert!(
        began.elapsed() < Duration::from_secs(30),
        "{:?}",
        began.elapsed()
    );
    let mut seen_cause = false;
    for _ in 0..1000 {
        seen_cause = capture_warnings().text().lines().any(|l| {
            l.contains("metrics VACUUM FULL failed")
                && l.contains("lock timeout")
                && l.contains("SQLSTATE 55P03")
        });
        if seen_cause {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(seen_cause, "the failure line names the lock timeout");
    holder
        .batch_execute("COMMIT")
        .await
        .expect("let the table go");
    assert_eq!(
        rig.gate.counts().timed_out,
        0,
        "a lock timeout is not the statement timeout"
    );
}

// ---------------------------------------------------------------------------
// QA (VEZHA-83)
// ---------------------------------------------------------------------------

/// The answer a caller who is not an admin gets does not depend on what the gate is doing: with a
/// run in flight and right after one, anonymous is the same 401 and a plain user the same 403 as
/// with an idle gate (same bytes, no `Retry-After`), and the gate never counted them. An admin
/// who reaches a deployment without a metrics database gets the 500 of before, not the gate's
/// state.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_caller_who_is_not_an_admin_never_learns_what_the_gate_is_doing() {
    let mut app = TestApp::on_database().await;
    let clock = ManualClock::new();
    let gate = VacuumGate::new(test_limits(), clock.clock());
    with_gate(&mut app, &gate);
    let user = app.stub.mint(&TokenSpec::user("plain@vezha.test"));
    let admin = admin_token(&app);

    async fn answers(
        app: &TestApp,
        user: &str,
    ) -> Vec<(StatusCode, axum::body::Bytes, Option<String>)> {
        let mut out = Vec::new();
        for token in [None, Some(user)] {
            let response = post(app, token).await;
            assert!(
                response.headers.get("retry-after").is_none(),
                "no hint about the gate"
            );
            let content_type = response
                .headers
                .get("content-type")
                .map(|v| v.to_str().unwrap().to_string());
            out.push((response.status, response.body.clone(), content_type));
        }
        out
    }

    let idle = answers(&app, &user).await;
    assert_eq!(idle[0].0, StatusCode::UNAUTHORIZED);
    assert_eq!(idle[1].0, StatusCode::FORBIDDEN);

    let permit = gate.try_begin().expect("a run in flight");
    assert_eq!(answers(&app, &user).await, idle, "while a run is in flight");
    let refused = post(&app, Some(&admin)).await;
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(refused.json()["code"], ERR_NO_METRICS_DB);

    drop(permit);
    assert_eq!(answers(&app, &user).await, idle, "right after a run");
    let refused = post(&app, Some(&admin)).await;
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(refused.json()["code"], ERR_NO_METRICS_DB);

    let seen = gate.counts();
    assert_eq!(
        (seen.started, seen.refused_running, seen.refused_too_soon),
        (1, 0, 0),
        "nobody but the probe reached the gate"
    );
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

/// A connect that fails (refused, unresolvable, in both spellings of the connection string)
/// ends the run as a logged failure whose text names the cause and carries neither the password
/// nor the connection string.
#[tokio::test]
async fn a_failed_connect_is_logged_without_the_password_or_the_connection_string() {
    capture_warnings();
    let tag = Uuid::new_v4().simple().to_string();
    let secret = format!("Pw{tag}");
    let user = format!("vacuser{tag}");
    let port = closed_port();
    let urls = [
        format!("postgres://{user}:{secret}@127.0.0.1:{port}/metrics"),
        format!("Host=127.0.0.1;Port={port};Database=metrics;Username={user};Password={secret}"),
        format!("postgres://{user}:{secret}@unresolvable-{tag}.invalid:5432/metrics"),
    ];
    for url in urls {
        let gate = VacuumGate::new(test_limits(), ManualClock::new().clock());
        let work_url = url.clone();
        gate.spawn(move |limits| vacuum_full_metric_samples(work_url, limits))
            .expect("admitted");
        for _ in 0..4000 {
            if gate.counts().failed == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(gate.counts().failed, 1, "the connect failed: {url}");

        let cause = match vacuum_full_metric_samples(url.clone(), test_limits()).await {
            Err(vacuum_gate::RunError::Failed(cause)) => cause,
            other => panic!("expected a failure, got {other:?}"),
        };
        assert!(cause.contains("metrics-vacuum"), "the label: {cause}");
        for secret_part in [secret.as_str(), url.as_str()] {
            assert!(
                !cause.contains(secret_part),
                "leaked {secret_part}: {cause}"
            );
        }
    }
    // the process-wide capture holds every warning of every test: the password is in none
    let log = capture_warnings().text();
    assert!(log.contains("metrics VACUUM FULL failed"), "{log}");
    assert!(!log.contains(&secret), "the password reached the log");
}

/// The metrics pool is cooling down after a failed reconnect (VEZHA-214): the call is answered as
/// it always was (202, the route never asked the pool), and the gate does take the run, which
/// makes ONE connect attempt of its own, fails, logs it without the credentials and starts the
/// interval; the pool is not asked and makes no attempt. A second call is the gate's 429 and
/// spawns no further attempt.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cooling_metrics_pool_is_answered_as_before_and_the_failed_run_is_one_attempt() {
    capture_warnings();
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let tag = Uuid::new_v4().simple().to_string();
    let secret = format!("Pw{tag}");
    let url = format!("postgres://vacuser:{secret}@{}/fake", fake.addr());
    let pool_clock = ManualClock::new();
    let pool = PgPool::new(&url, "vacuum-cooling")
        .await
        .expect("the fake accepts the pool")
        .with_reconnect_settings(
            Duration::from_millis(500),
            Duration::from_secs(3600),
            pool_clock.clock(),
        );
    fake.cut();
    for _ in 0..500 {
        if pool.all_connections_closed() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(pool.get().await.is_err(), "the reconnect is refused");
    assert!(pool.get().await.is_err(), "and now the pool holds off");
    let attempts = fake.accepted();

    let mut app = TestApp::on_database().await;
    let gate = VacuumGate::new(test_limits(), ManualClock::new().clock());
    let mut state = (*app.state).clone();
    state.metrics_vacuum = gate.clone();
    state.metrics_db = Some(pool);
    app.router = build_router(Arc::new(state), false);
    let token = admin_token(&app);

    assert_eq!(post(&app, Some(&token)).await.status, StatusCode::ACCEPTED);
    for _ in 0..4000 {
        if gate.counts().failed == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(gate.counts().failed, 1, "the run's own connect failed");
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "one attempt of the run's own"
    );

    let second = post(&app, Some(&token)).await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.json()["code"], ERR_TOO_SOON);
    assert_eq!(fake.accepted(), attempts + 1, "the refusal made no attempt");
    assert!(
        !capture_warnings().text().contains(&secret),
        "the password reached the log"
    );
}

/// The run has a connection of its own, with its own session settings, and the shared metrics
/// connection keeps its own: while the run waits on the table it is another backend than the
/// pool's, the pool's `statement_timeout` / `lock_timeout` are what they were before, they are
/// still those after the run, and the run's connection is gone when it ends.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_run_has_a_connection_of_its_own_and_its_settings_do_not_reach_the_shared_pool() {
    let rig = rig(test_limits()).await;
    let pool = rig.app.state.metrics_db.as_ref().expect("metrics pool");
    async fn session(pool: &PgPool) -> (i32, String, String) {
        let conn = pool.get().await.expect("a connection");
        let row = conn
            .query_one(
                "SELECT pg_backend_pid(), current_setting('statement_timeout'), \
                        current_setting('lock_timeout')",
                &[],
            )
            .await
            .expect("session");
        (row.get(0), row.get(1), row.get(2))
    }
    let (pool_pid, statement_before, lock_before) = session(pool).await;
    assert_eq!(
        (statement_before.as_str(), lock_before.as_str()),
        ("0", "0"),
        "the stand-in's defaults differ from what the run sets (60 s / 30 s)"
    );

    let admin = connect_postgres(&rig.url, "vacuum-admin")
        .await
        .expect("connect");
    let holder = rig.hold_the_table().await;
    assert_eq!(rig.call().await.status, StatusCode::ACCEPTED);

    let mut run_pid = None;
    for _ in 0..2000 {
        let rows = admin
            .query(
                "SELECT pid, wait_event_type FROM pg_stat_activity \
                 WHERE query LIKE 'VACUUM FULL metric_samples%' AND pid <> pg_backend_pid()",
                &[],
            )
            .await
            .expect("pg_stat_activity");
        if let Some(row) = rows.first()
            && row.get::<_, Option<String>>(1).as_deref() == Some("Lock")
        {
            run_pid = Some(row.get::<_, i32>(0));
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let run_pid = run_pid.expect("the run waiting for the table");
    assert_ne!(run_pid, pool_pid, "the run is not on the shared connection");
    assert_eq!(
        session(pool).await,
        (pool_pid, statement_before.clone(), lock_before.clone()),
        "the shared connection while the run waits"
    );

    holder.batch_execute("COMMIT").await.expect("let go");
    rig.until("the run to complete", |c| c.completed == 1).await;
    let mut gone = false;
    for _ in 0..2000 {
        let still = admin
            .query_one(
                "SELECT count(*)::int FROM pg_stat_activity WHERE pid = $1",
                &[&run_pid],
            )
            .await
            .expect("pg_stat_activity")
            .get::<_, i32>(0);
        if still == 0 {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(gone, "the run's connection is closed when the run ends");
    assert_eq!(
        session(pool).await,
        (pool_pid, statement_before, lock_before),
        "the shared connection after the run"
    );
}
