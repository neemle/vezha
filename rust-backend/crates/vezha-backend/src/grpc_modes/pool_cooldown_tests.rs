//! The unauthenticated gRPC paths against a database that is hung or refusing (VEZHA-251).
//!
//! VEZHA-214 made a caller that asks just after a failed reconnect fail at once (a hold-off
//! window) and VEZHA-218 made the callers that QUEUED on a failing attempt share its failure. What
//! was left, and is tested here:
//!
//! * the callers that find their connection closed (a database that goes away takes the
//!   statements in flight with it) took the enrolment retry (`force_reconnect`), which neither
//!   shared a failure nor honoured the window: five concurrent `JoinWithOtp` against a database
//!   that accepts TCP and never answers were served one connect bound apart, the last of them
//!   50 s late, and each made an attempt of its own;
//! * an unauthenticated caller waited for the whole connect bound (10 s), its own attempt's or
//!   another caller's, and the wait for another caller's attempt was not bounded at all;
//! * every call that was turned away logged its own `ERROR` line.
//!
//! The pool now has a shorter bound for `CallerClass::Unauthenticated` (the four unauthenticated
//! entry points go through `GrpcRuntimeState::db`), the wait for another caller's attempt is
//! bounded by the waiter's own class, a forced reconnect shares the failure of the attempt it
//! waited for, and the calls that are turned away log once per window with a count.
//!
//! The database is the fake of `db_fault_harness` (a connect that is accepted and swallowed is a
//! database that accepts TCP and never answers), so there is no server and the tests are in every
//! `cargo test`. The bounds are short (hundreds of milliseconds) and the window is a clock the
//! test moves by hand; assertions on wall-clock time leave generous slack and are also pinned
//! from the other side by counting the attempts at the endpoint.

use super::*;
use crate::PgPool;
use crate::StatusCode;
use crate::db_fault_harness::FaultyPostgres;
use crate::fake_agent::{Enrollment, Ingress, default_hello, hello_message};
use crate::http_harness::TestApp;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tracing::Instrument;

/// The only text the caller may see when the pool cannot hand out a connection (VEZHA-182); the
/// gRPC code stays `Internal` (the owner has yet to decide whether it becomes `Unavailable`).
const FIXED: &str = "[0x000C0001] database unavailable";

/// The bound of a reconnect for a caller that is not authenticated, in these tests (production: 2 s).
const UNAUTH: StdDuration = StdDuration::from_millis(400);
/// The bound for everybody else, deliberately far longer than `UNAUTH + SLACK`: a result that
/// came after the standard bound would show.
const STANDARD: StdDuration = StdDuration::from_secs(8);
/// What an assertion on elapsed time allows on top of a bound (a loaded CI host).
const SLACK: StdDuration = StdDuration::from_millis(1200);
/// The hold-off window of these tests, moved past by `ManualClock::advance`, never waited for.
const WINDOW: StdDuration = StdDuration::from_secs(3);

/// A clock that only moves when the test says so.
#[derive(Clone)]
struct ManualClock {
    base: Instant,
    elapsed_ms: Arc<AtomicU64>,
}

impl ManualClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            elapsed_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn as_clock(&self) -> crate::BackoffClock {
        let this = self.clone();
        Arc::new(move || {
            this.base + StdDuration::from_millis(this.elapsed_ms.load(Ordering::SeqCst))
        })
    }

    fn advance(&self, by: StdDuration) {
        self.elapsed_ms
            .fetch_add(by.as_millis() as u64, Ordering::SeqCst);
    }
}

fn assert_fixed(status: &Status, what: &str) {
    assert_eq!(status.code(), Code::Internal, "{what}: the gRPC code");
    assert_eq!(status.message(), FIXED, "{what}: the text, exactly");
}

fn join_request() -> grpc::JoinWithOtpRequest {
    grpc::JoinWithOtpRequest {
        otp: "123456".to_string(),
        cluster_id: Uuid::new_v4().to_string(),
        hostname: "joiner-01".to_string(),
        os: "linux".to_string(),
        os_version: "6.1".to_string(),
        arch: "x86_64".to_string(),
    }
}

/// A pool on `fake` with the bounds and the window of these tests and a connection that is
/// healthy for now.
async fn pool_on(fake: &FaultyPostgres, clock: &ManualClock) -> PgPool {
    PgPool::new(fake.url(), "vezha251")
        .await
        .unwrap()
        .with_reconnect_limits(STANDARD, UNAUTH, WINDOW, clock.as_clock())
}

/// Waits until the pool has noticed that its connection is closed.
async fn until_closed(pool: &PgPool) {
    for _ in 0..500 {
        if pool.client.read().await.is_closed() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("the pool's connection never closed");
}

/// A database that accepts TCP and never answers, for a pool whose connection is condemned: the
/// next `get()` must reconnect and the reconnect hangs.
async fn hung(fake: &FaultyPostgres, pool: &PgPool) {
    fake.blackhole();
    assert!(pool.mark_stalled(pool.generation()));
}

fn service_over(app: &TestApp, pool: PgPool) -> EnrollmentGrpcService {
    EnrollmentGrpcService {
        state: Arc::new(GrpcRuntimeState::new(
            pool,
            app.state.agent_hub.clone(),
            None,
            None,
            None,
        )),
    }
}

/// The `Internal` answers of `calls`, each with the time it took, all started together.
async fn concurrently<F, Fut>(calls: usize, make: F) -> Vec<(StdDuration, Result<(), Status>)>
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = Result<(), Status>> + Send + 'static,
{
    let started = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    for i in 0..calls {
        let call = make(i);
        set.spawn(async move {
            let answer = call.await;
            (started.elapsed(), answer)
        });
    }
    let mut out = Vec::new();
    while let Some(answer) = set.join_next().await {
        out.push(answer.unwrap());
    }
    out
}

/// THE REPORTED CASE, through the real Enrollment server: five concurrent unauthenticated calls
/// (all three methods) against a database that accepts TCP and never answers. All five fail with
/// the fixed text within the unauthenticated bound plus slack (they were served one standard
/// bound apart before), and the database sees ONE attempt.
#[tokio::test]
async fn five_concurrent_enrollment_calls_against_a_hung_database_fail_within_the_unauthenticated_bound()
 {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::in_memory().await;
    let enrollment = Enrollment::start_with_pool(&app.state, pool.clone()).await;
    let mut tokens = Vec::new();
    for _ in 0..2 {
        tokens.push(
            enrollment
                .runtime()
                .issue_bootstrap_token(Uuid::new_v4())
                .await,
        );
    }
    hung(&fake, &pool).await;
    let attempts = fake.accepted();

    let client = enrollment.client().await;
    let answers = concurrently(5, |i| {
        let client = client.clone();
        let token = tokens.get(i.wrapping_sub(3)).cloned().unwrap_or_default();
        async move {
            match i {
                0 | 1 => client.join_with_otp(join_request()).await.map(|_| ()),
                2 => client
                    .reconnect_with_otp(grpc::ReconnectWithOtpRequest {
                        server_id: Uuid::new_v4().to_string(),
                        reconnect_otp: "123456".to_string(),
                    })
                    .await
                    .map(|_| ()),
                _ => client
                    .mint_cert(grpc::MintCertRequest {
                        bootstrap_token: token,
                    })
                    .await
                    .map(|_| ()),
            }
        }
    })
    .await;

    assert_eq!(answers.len(), 5);
    for (took, answer) in &answers {
        let status = answer.as_ref().expect_err("the database does not answer");
        assert_fixed(status, "an unauthenticated call");
        assert!(
            *took < UNAUTH + SLACK,
            "an unauthenticated call fails within its bound ({UNAUTH:?}), not the standard {STANDARD:?}: {took:?}"
        );
    }
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "five callers, one attempt at the database"
    );
}

/// The case behind the 10, 20, 30, 40, 50 s of the report: the statements are in flight on the
/// live connection when the database goes away, so every caller meets a closed connection and
/// takes the enrolment retry, and every new connect hangs. The retries used to run one after the
/// other, a whole bound each (five attempts); now they share the failure of the first.
#[tokio::test]
async fn callers_whose_connection_closed_under_them_share_one_hung_reconnect() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::in_memory().await;
    let service = service_over(&app, pool.clone());

    let joins = tokio::spawn(async move {
        concurrently(5, |_| {
            let service = service.clone();
            async move {
                service
                    .do_join_with_otp(&join_request(), None)
                    .await
                    .map(|_| ())
            }
        })
        .await
    });
    for _ in 0..500 {
        if fake.swallowed() >= 5 {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    assert!(
        fake.swallowed() >= 5,
        "premise: the five statements are in flight on the connection ({})",
        fake.swallowed()
    );
    let attempts = fake.accepted();
    // the database goes away: the live connection closes, the next ones hang
    fake.cut();
    fake.blackhole();

    let answers = joins.await.unwrap();
    for (took, answer) in &answers {
        assert_fixed(answer.as_ref().expect_err("no database"), "a join");
        assert!(
            *took < UNAUTH + SLACK,
            "all five fail within the unauthenticated bound, not one bound after another: {took:?}"
        );
    }
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "one forced reconnect for the five of them, not five"
    );
}

/// The hello admission of the agent stream, over the real ingress server, is an unauthenticated
/// path too.
#[tokio::test]
async fn the_agent_handshake_fails_within_the_unauthenticated_bound_when_the_database_hangs() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::in_memory().await;
    let mut state = (*app.state).clone();
    state.business_db = Some(pool.clone());
    let ingress = Ingress::start(&state).await;
    hung(&fake, &pool).await;
    let attempts = fake.accepted();

    let started = Instant::now();
    let opens = (0..3).map(|_| {
        let hello = hello_message(default_hello(Uuid::new_v4()));
        ingress.open_stream(Some(hello), &[])
    });
    let answers = futures_util::future::join_all(opens).await;
    let took = started.elapsed();
    for answer in answers {
        match answer {
            Ok(_) => panic!("the handshake needs the database"),
            Err(status) => assert_fixed(&status, "AgentStream"),
        }
    }
    assert!(
        took < UNAUTH + SLACK,
        "the handshake fails within the unauthenticated bound: {took:?}"
    );
    assert_eq!(fake.accepted(), attempts + 1, "one attempt for the three");
}

/// An unauthenticated caller does not wait for an attempt that was started for a caller with the
/// long bound: it gives up at ITS bound, makes no attempt of its own, and the long attempt is
/// left to finish. (Waiting for the attempt without a bound of its own was the second half of
/// the queue.)
#[tokio::test]
async fn an_unauthenticated_caller_does_not_wait_for_the_longer_attempt_of_another() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = PgPool::new(fake.url(), "vezha251")
        .await
        .unwrap()
        .with_reconnect_limits(
            StdDuration::from_millis(2500),
            UNAUTH,
            WINDOW,
            clock.as_clock(),
        );
    let app = TestApp::in_memory().await;
    let runtime = Arc::new(GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        None,
        None,
    ));
    hung(&fake, &pool).await;
    let attempts = fake.accepted();

    // a standard caller starts the attempt (2.5 s bound)
    let standard = tokio::spawn({
        let pool = pool.clone();
        async move {
            let started = Instant::now();
            (pool.get().await.is_err(), started.elapsed())
        }
    });
    for _ in 0..500 {
        if fake.accepted() > attempts {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    assert_eq!(fake.accepted(), attempts + 1, "premise: the attempt runs");

    let started = Instant::now();
    let Err(status) = runtime.db().await else {
        panic!("the database does not answer");
    };
    let took = started.elapsed();
    assert_fixed(&status, "db()");
    assert!(
        took < UNAUTH + SLACK,
        "the unauthenticated caller gives up at its own bound, not at the end of the attempt it waited for: {took:?}"
    );
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "and made no attempt of its own"
    );

    let (failed, standard_took) = standard.await.unwrap();
    assert!(failed, "the standard caller's attempt runs out");
    assert!(
        standard_took >= StdDuration::from_millis(2300),
        "the standard caller keeps its own, longer, bound: {standard_took:?}"
    );
}

/// What the unauthenticated bound does NOT do: a caller of the standard class (an authenticated
/// request) still waits its whole connect bound for a database that does not answer.
#[tokio::test]
async fn the_standard_class_keeps_the_long_connect_bound() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = PgPool::new(fake.url(), "vezha251")
        .await
        .unwrap()
        .with_reconnect_limits(
            StdDuration::from_millis(900),
            UNAUTH,
            WINDOW,
            clock.as_clock(),
        );
    hung(&fake, &pool).await;
    let started = Instant::now();
    let Err(err) = pool.get().await else {
        panic!("the database does not answer");
    };
    let took = started.elapsed();
    assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err.code, 0x0009_0001);
    assert!(
        took >= StdDuration::from_millis(850),
        "a standard caller waits its own bound, not the short one: {took:?}"
    );
}

/// A refused connection costs ONE attempt per window, however many calls arrive in it; the first
/// call after the window tries again.
#[tokio::test]
async fn a_refusing_database_costs_one_attempt_per_window() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::in_memory().await;
    let service = service_over(&app, pool.clone());
    fake.cut();
    until_closed(&pool).await;
    let attempts = fake.accepted();

    for round in 0..3_usize {
        let answers = concurrently(10, |_| {
            let service = service.clone();
            async move {
                service
                    .do_join_with_otp(&join_request(), None)
                    .await
                    .map(|_| ())
            }
        })
        .await;
        for (_, answer) in &answers {
            assert_fixed(answer.as_ref().expect_err("refused"), "a join");
        }
        assert_eq!(
            fake.accepted(),
            attempts + round + 1,
            "window {round}: ten calls, one attempt"
        );
        // late in the window: still nobody tries
        clock.advance(WINDOW - StdDuration::from_millis(100));
        let service_late = service.clone();
        assert!(
            service_late
                .do_join_with_otp(&join_request(), None)
                .await
                .is_err()
        );
        assert_eq!(
            fake.accepted(),
            attempts + round + 1,
            "late in window {round}"
        );
        clock.advance(StdDuration::from_millis(100));
    }
}

/// One `ERROR` line per window and per source, with the count of what it stands for, and never a
/// connection string. 25 turned-away calls in one window are one line of the pool (its cause) and
/// one line of the caller (that the database was unavailable); the next window's line carries the
/// count of the 24 that were held back.
#[tokio::test]
async fn an_outage_is_one_error_line_per_window_with_the_count_of_those_held_back() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::in_memory().await;
    let runtime = Arc::new(GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        None,
        None,
    ));
    fake.cut();
    until_closed(&pool).await;
    let marker = Uuid::new_v4();
    let url = fake.url().to_string();

    let lines_of = |from: usize| -> Vec<String> {
        log.text()
            .lines()
            .skip(from)
            .filter(|line| line.contains(&marker.to_string()) && line.contains("ERROR"))
            .map(str::to_string)
            .collect()
    };
    async {
        // window 1: 25 calls
        for _ in 0..25 {
            let Err(status) = runtime.db().await else {
                panic!("refused");
            };
            assert_fixed(&status, "db()");
        }
        let first = lines_of(0);
        let pool_lines: Vec<&String> = first
            .iter()
            .filter(|l| l.contains("database reconnect failed"))
            .collect();
        let caller_lines: Vec<&String> = first
            .iter()
            .filter(|l| l.contains("business database unavailable"))
            .collect();
        assert_eq!(
            pool_lines.len(),
            1,
            "one pool line in the window: {first:?}"
        );
        assert_eq!(
            caller_lines.len(),
            1,
            "one caller line in the window: {first:?}"
        );
        assert_eq!(first.len(), 2, "and nothing else at ERROR: {first:?}");
        assert!(
            !caller_lines[0].contains("held_back"),
            "the first line stands for itself alone: {}",
            caller_lines[0]
        );

        // window 2: one more call, after the window: the new attempt and the new line say how
        // many were held back
        clock.advance(WINDOW);
        let seen = log.text().lines().count();
        let Err(status) = runtime.db().await else {
            panic!("refused");
        };
        assert_fixed(&status, "db()");
        let second = lines_of(seen);
        let caller_lines: Vec<&String> = second
            .iter()
            .filter(|l| l.contains("business database unavailable"))
            .collect();
        assert_eq!(caller_lines.len(), 1, "one caller line: {second:?}");
        assert!(
            caller_lines[0].contains("held_back=24"),
            "the line counts the 24 calls it stands for: {}",
            caller_lines[0]
        );
        assert_eq!(
            second
                .iter()
                .filter(|l| l.contains("database reconnect failed"))
                .count(),
            1,
            "one pool line: {second:?}"
        );
        for line in first.iter().chain(&second) {
            assert!(
                !line.contains(&url) && !line.contains("postgres://"),
                "a connection string in the log: {line}"
            );
        }
    }
    .instrument(tracing::error_span!("vezha251_probe", %marker))
    .await;
}

/// The database comes back: calls are turned away until the window is over, the first call after
/// it reconnects (one attempt), and the calls after that run on the new connection with no
/// attempt at all.
#[tokio::test]
async fn the_first_call_after_the_window_reconnects_and_later_calls_succeed() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::in_memory().await;
    let runtime = Arc::new(GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        None,
        None,
    ));
    let generation = pool.generation();
    hung(&fake, &pool).await;
    assert!(runtime.db().await.is_err(), "the hung attempt fails");
    fake.restore();
    let attempts = fake.accepted();

    clock.advance(WINDOW - StdDuration::from_millis(100));
    assert!(
        runtime.db().await.is_err(),
        "the database is back but the window is not over"
    );
    assert_eq!(fake.accepted(), attempts, "and nobody even tried");

    clock.advance(StdDuration::from_millis(100));
    assert!(
        runtime.db().await.is_ok(),
        "the first call after the window reconnects"
    );
    assert_eq!(fake.accepted(), attempts + 1);
    assert_eq!(pool.generation(), generation + 1);
    for _ in 0..10 {
        assert!(runtime.db().await.is_ok(), "later calls succeed");
    }
    assert_eq!(fake.accepted(), attempts + 1, "on the same connection");
}

/// A healthy database: no attempt, no wait, no change of what a call gets (the class changes
/// nothing while the connection lives).
#[tokio::test]
async fn a_healthy_database_is_served_as_before() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::in_memory().await;
    let runtime = Arc::new(GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        None,
        None,
    ));
    let attempts = fake.accepted();
    let generation = pool.generation();
    let answers = concurrently(20, |i| {
        let runtime = runtime.clone();
        let pool = pool.clone();
        async move {
            if i % 2 == 0 {
                runtime.db().await.map(|_| ())
            } else {
                pool.get()
                    .await
                    .map(|_| ())
                    .map_err(|_| Status::internal("pool"))
            }
        }
    })
    .await;
    for (took, answer) in &answers {
        assert!(answer.is_ok(), "a healthy database hands out a connection");
        assert!(*took < SLACK, "and at once: {took:?}");
    }
    assert_eq!(fake.accepted(), attempts, "no reconnect");
    assert_eq!(pool.generation(), generation, "the same connection");
}

/// The values and the call sites are where the ticket put them (a source check: nothing in a
/// test run would notice a change to a production constant, and a handler that bypasses `db()`
/// would reach the database with the long bound).
#[test]
fn the_production_bound_is_two_seconds_and_only_the_unauthenticated_entry_points_use_it() {
    let main = include_str!("../main.rs").replace("\r\n", "\n");
    assert_eq!(
        main.matches("const UNAUTHENTICATED_CONNECT_TIMEOUT")
            .count(),
        2
    );
    assert_eq!(
        main.matches(
            "#[cfg(not(test))]\nconst UNAUTHENTICATED_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(2);\n"
        )
        .count(),
        1,
        "a production build gives an unauthenticated caller 2 s"
    );
    // nothing but the gRPC unauthenticated helpers asks for that class
    assert!(
        !main.contains("CallerClass::Unauthenticated)"),
        "the HTTP side must not ask for the unauthenticated class"
    );
    let grpc = include_str!("../grpc_modes.rs").replace("\r\n", "\n");
    assert_eq!(
        grpc.matches("CallerClass::Unauthenticated").count(),
        2,
        "the two helpers: `db()` (every unauthenticated entry point) and the enrolment retry"
    );
    assert_eq!(
        grpc.matches("business_db.get()").count(),
        0,
        "no unauthenticated path may reach the pool with the long bound"
    );
}
