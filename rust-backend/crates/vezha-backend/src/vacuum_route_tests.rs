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
async fn authorisation_is_unchanged_and_nothing_is_spawned_without_it() {
    let mut app = TestApp::in_memory().await;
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
async fn without_a_metrics_database_the_answer_is_still_500_and_the_gate_is_untouched() {
    let mut app = TestApp::in_memory().await;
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
    let mut app = TestApp::builder().metrics_database(db).build().await;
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
    rig.until("the next run to complete", |c| c.completed == 1)
        .await;
}

/// The lock wait is bounded too: a table that stays held longer than the lock wait limit ends
/// the run as a failure by the database (`lock_timeout`), before the run limit, so a queued
/// ACCESS EXCLUSIVE request cannot stall readers and ingest for the whole run limit.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_wait_for_the_lock_is_bounded_separately() {
    let limits = VacuumLimits {
        lock_wait_limit: Duration::from_secs(1),
        ..test_limits()
    };
    let rig = rig(limits).await;
    let holder = rig.hold_the_table().await;

    assert_eq!(rig.call().await.status, StatusCode::ACCEPTED);
    rig.until("the lock timeout", |c| c.failed == 1).await;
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
