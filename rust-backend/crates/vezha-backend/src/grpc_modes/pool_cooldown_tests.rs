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
        if pool.all_connections_closed() {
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
    let runtime = crate::bootstrap::config::open_agent_runtime(&pool.conn_str, 4)
        .expect("the agent runtime over the pool's database");
    EnrollmentGrpcService {
        state: Arc::new(
            GrpcRuntimeState::new(
                pool,
                app.state.agent_hub.clone(),
                None,
                crate::redis_stub::disabled_cache(),
                None,
            )
            // (VEZHA-29 S-RAW-7: the bootstrap tokens and the CA are the agent runtime's, over the SAME database as the pool of the test)
            .with_agent_runtime(runtime),
        ),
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
    let app = TestApp::unconnected().await;
    let enrollment = Enrollment::start_with_pool(&app.state, pool.clone()).await;
    let mut tokens = Vec::new();
    for _ in 0..2 {
        tokens.push(unissued_bootstrap_token());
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
                        ..Default::default()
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
    // a connection per caller (VEZHA-33: exclusive checkout): room for the five
    let pool = pool_on(&fake, &clock).await.with_max_size(5);
    let app = TestApp::unconnected().await;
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
    let app = TestApp::unconnected().await;
    let mut state = (*app.state).clone();
    state.business_db = pool.clone();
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
    let app = TestApp::unconnected().await;
    let runtime = Arc::new(GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        crate::redis_stub::disabled_cache(),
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
    let app = TestApp::unconnected().await;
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
    let app = TestApp::unconnected().await;
    let runtime = Arc::new(GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        crate::redis_stub::disabled_cache(),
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
    let app = TestApp::unconnected().await;
    let runtime = Arc::new(GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        crate::redis_stub::disabled_cache(),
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
    let app = TestApp::unconnected().await;
    let runtime = Arc::new(GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        crate::redis_stub::disabled_cache(),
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
                    .map_err(|_| fixed(Code::Internal, "pool"))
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
    let main = crate::source_corpus::MAIN.replace("\r\n", "\n");
    let pool_source = include_str!("../pg_pool.rs").replace("\r\n", "\n");
    assert_eq!(
        pool_source
            .matches("const UNAUTHENTICATED_CONNECT_TIMEOUT")
            .count(),
        2
    );
    assert_eq!(
        pool_source.matches(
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
    let grpc = crate::source_corpus::GRPC_MODES.replace("\r\n", "\n");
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

// ---------------------------------------------------------------------------
// VEZHA-251 QA: the hold-off of an unauthenticated attempt is the unauthenticated class's own
// ---------------------------------------------------------------------------
//
// An unauthenticated attempt that gives up at its SHORT bound (2 s) proves nothing about a
// database that merely needs 3 s to answer, which the standard class (10 s) would have served.
// If that failure started the hold-off every caller shares, anybody on the network could keep
// the window open with a call every few seconds and turn every authenticated request away from a
// slow-but-alive database (and the callers that queued on the failed attempt would share its
// failure too). The failure of an attempt that stopped at the unauthenticated bound is therefore
// held against the unauthenticated class only; a failure that does not depend on the bound (a
// refusal, a closed connection, the standard class's own timeout) is every caller's.

/// A pool like `pool_on`, with the standard bound of the caller's choice.
async fn pool_with_standard_bound(
    fake: &FaultyPostgres,
    clock: &ManualClock,
    standard: StdDuration,
) -> PgPool {
    PgPool::new(fake.url(), "vezha251")
        .await
        .unwrap()
        .with_reconnect_limits(standard, UNAUTH, WINDOW, clock.as_clock())
}

fn assert_pool_unavailable(err: &crate::ApiError, what: &str) {
    assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
    assert_eq!(err.code, 0x0009_0001, "{what}");
}

/// THE AMPLIFIER. A database that answers, only slower than the unauthenticated bound: the
/// unauthenticated attempt gives up, the standard caller right after it is NOT turned away and
/// gets its connection; the unauthenticated class itself is still held off for the window, and
/// the connection the standard caller made ends it. Three rounds, so a flood that comes back
/// every window never starves the standard class.
#[tokio::test]
async fn an_unauthenticated_attempt_that_gives_up_does_not_hold_off_standard_callers() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;

    for round in 0..3_u32 {
        assert!(pool.mark_stalled(pool.generation()), "round {round}");
        fake.blackhole();
        let Err(err) = pool.get_as(crate::CallerClass::Unauthenticated).await else {
            panic!("round {round}: the attempt outlasts the unauthenticated bound");
        };
        assert_pool_unavailable(&err, "the unauthenticated attempt");
        // the database turns out to be alive (it was only slow): no time passes on the clock
        fake.restore();
        let attempts = fake.accepted();

        let started = Instant::now();
        let Err(err) = pool.get_as(crate::CallerClass::Unauthenticated).await else {
            panic!("round {round}: the unauthenticated class is held off for the window");
        };
        assert_pool_unavailable(&err, "an unauthenticated call inside its window");
        assert!(started.elapsed() < SLACK);
        assert_eq!(
            fake.accepted(),
            attempts,
            "round {round}: and it makes no attempt"
        );

        assert!(
            pool.get().await.is_ok(),
            "round {round}: a standard caller is not held off by an unauthenticated failure"
        );
        assert_eq!(
            fake.accepted(),
            attempts + 1,
            "round {round}: its own attempt"
        );
        assert!(
            pool.get_as(crate::CallerClass::Unauthenticated)
                .await
                .is_ok(),
            "round {round}: the connection the standard caller made ends the window of the other class too"
        );
        assert_eq!(fake.accepted(), attempts + 1);
        // and the connection counts as proof that the database answers: when it goes bad again
        // at once, no window of the earlier failure is left over for the unauthenticated class
        assert!(pool.mark_stalled(pool.generation()), "round {round}");
        assert!(
            pool.get_as(crate::CallerClass::Unauthenticated)
                .await
                .is_ok(),
            "round {round}: a success forgets the failure of the unauthenticated class as well"
        );
        assert_eq!(fake.accepted(), attempts + 2);
    }
}

/// A standard caller that queued on the unauthenticated attempt while it ran does not share its
/// failure either: it makes the attempt the unauthenticated bound cut short, with its own bound.
#[tokio::test]
async fn a_standard_caller_queued_behind_an_unauthenticated_attempt_tries_for_itself() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    hung(&fake, &pool).await;
    let attempts = fake.accepted();

    let unauthenticated = tokio::spawn({
        let pool = pool.clone();
        async move {
            pool.get_as(crate::CallerClass::Unauthenticated)
                .await
                .is_err()
        }
    });
    for _ in 0..500 {
        if fake.accepted() > attempts {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    assert_eq!(fake.accepted(), attempts + 1, "premise: the attempt runs");
    let standard = tokio::spawn({
        let pool = pool.clone();
        async move { pool.get().await.map(|_| ()) }
    });
    tokio::time::sleep(StdDuration::from_millis(100)).await;
    fake.restore(); // the database was only slow

    assert!(
        unauthenticated.await.unwrap(),
        "the unauthenticated attempt gave up at its bound"
    );
    assert!(
        standard.await.unwrap().is_ok(),
        "the standard caller made its own attempt and got the connection"
    );
    assert_eq!(fake.accepted(), attempts + 2, "one attempt each");
}

/// A failure that does not depend on the short bound is every caller's: a connection that is
/// refused (here: accepted and closed) ends the unauthenticated attempt at once, the standard
/// class is turned away for the window as well, and tries again after it.
#[tokio::test]
async fn a_refusal_seen_by_an_unauthenticated_caller_holds_off_every_class() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    fake.cut();
    until_closed(&pool).await;
    let attempts = fake.accepted();

    assert!(
        pool.get_as(crate::CallerClass::Unauthenticated)
            .await
            .is_err()
    );
    assert_eq!(fake.accepted(), attempts + 1, "the refused attempt");
    let Err(err) = pool.get().await else {
        panic!("the database refuses");
    };
    assert_pool_unavailable(&err, "a standard caller inside the window");
    assert_eq!(fake.accepted(), attempts + 1, "and it did not try");

    fake.restore();
    clock.advance(WINDOW);
    assert!(
        pool.get().await.is_ok(),
        "after the window it tries and succeeds"
    );
    assert_eq!(fake.accepted(), attempts + 2);
}

/// The other direction: the standard class gave up at ITS bound (a database that does not answer
/// even in 10 s), so every class is held off, and an unauthenticated call (a plain one and the
/// enrolment retry's forced reconnect) is turned away at once without an attempt.
#[tokio::test]
async fn a_failure_at_the_standard_bound_holds_off_the_unauthenticated_class_too() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_with_standard_bound(&fake, &clock, StdDuration::from_millis(900)).await;
    hung(&fake, &pool).await;
    assert!(pool.get().await.is_err(), "the standard attempt runs out");
    let attempts = fake.accepted();

    let started = Instant::now();
    let Err(err) = pool.get_as(crate::CallerClass::Unauthenticated).await else {
        panic!("held off");
    };
    assert_pool_unavailable(&err, "an unauthenticated call");
    pool.force_reconnect_as(crate::CallerClass::Unauthenticated)
        .await;
    assert!(started.elapsed() < SLACK, "both at once");
    assert_eq!(fake.accepted(), attempts, "no attempt of either");
}

/// The forced reconnect of the enrolment retry keeps the two classes apart as well: after an
/// unauthenticated one gave up at its bound, another unauthenticated one makes no attempt, and a
/// standard one (`force_reconnect`, forcing is its point) still does.
#[tokio::test]
async fn a_forced_reconnect_that_gave_up_at_the_short_bound_holds_off_only_its_own_class() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    fake.blackhole();
    let attempts = fake.accepted();
    pool.force_reconnect_as(crate::CallerClass::Unauthenticated)
        .await;
    assert_eq!(fake.accepted(), attempts + 1, "the attempt of the first");

    pool.force_reconnect_as(crate::CallerClass::Unauthenticated)
        .await;
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "the second unauthenticated one is held off"
    );
    // a standard caller is not held off by it, and the database is slow, not gone
    fake.restore();
    let generation = pool.generation();
    pool.force_reconnect().await;
    assert_eq!(fake.accepted(), attempts + 2, "the standard one tries");
    assert_eq!(
        pool.generation(),
        generation + 1,
        "and replaces the connection"
    );
}

/// Cancellation: a caller dropped while it holds the reconnect lock (the client reset the call,
/// or a timeout dropped the request) frees the lock and records no failure, so the next caller
/// is not held off and not blocked.
#[tokio::test]
async fn a_caller_dropped_during_its_attempt_leaves_the_pool_usable() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    hung(&fake, &pool).await;
    let attempts = fake.accepted();

    // dropped as soon as its attempt has reached the endpoint (a fixed delay made the premise
    // flaky on a loaded host: the attempt had not started yet when the caller was dropped)
    // (boxed, not `tokio::pin!`: dropping a stack-pinned reference would not drop the future)
    let mut call = Box::pin(pool.get_as(crate::CallerClass::Unauthenticated));
    let reached = async {
        for _ in 0..300 {
            if fake.accepted() > attempts {
                return true;
            }
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
        false
    };
    tokio::select! {
        _ = &mut call => panic!("premise: the caller ended before its attempt reached the endpoint"),
        reached = reached => assert!(reached, "premise: the attempt started"),
    }
    drop(call);
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "premise: the attempt had started, once"
    );
    fake.restore();

    let started = Instant::now();
    assert!(
        pool.get_as(crate::CallerClass::Unauthenticated)
            .await
            .is_ok(),
        "no lock left behind and no window recorded: the next caller reconnects"
    );
    assert!(started.elapsed() < SLACK);
    assert_eq!(fake.accepted(), attempts + 2);
}

/// Many callers queued on one reconnect that SUCCEEDS: one attempt for all of them (no thundering
/// herd of connects), and each of them gets the connection.
#[tokio::test]
async fn many_waiters_on_one_successful_reconnect_make_one_attempt() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    assert!(pool.mark_stalled(pool.generation()));
    let attempts = fake.accepted();
    let answers = concurrently(40, |i| {
        let pool = pool.clone();
        async move {
            let class = if i % 2 == 0 {
                crate::CallerClass::Standard
            } else {
                crate::CallerClass::Unauthenticated
            };
            pool.get_as(class)
                .await
                .map(|_| ())
                .map_err(|_| fixed(Code::Internal, "pool"))
        }
    })
    .await;
    for (took, answer) in &answers {
        assert!(answer.is_ok(), "every waiter gets the connection");
        assert!(*took < SLACK, "{took:?}");
    }
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "one attempt for forty callers"
    );
}

/// The enrolment retry after a closed connection, many callers at once, the database UP again:
/// one forced reconnect for all of them. Each of them used to force one of its own, one after
/// the other, each replacing the connection the one before it had just made.
#[tokio::test]
async fn callers_forcing_a_reconnect_together_make_one_attempt_when_the_database_is_up() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let attempts = fake.accepted();
    let generation = pool.generation();
    let answers = concurrently(8, |_| {
        let pool = pool.clone();
        async move {
            pool.force_reconnect_as(crate::CallerClass::Unauthenticated)
                .await;
            Ok(())
        }
    })
    .await;
    assert_eq!(answers.len(), 8);
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "one forced reconnect for the eight of them"
    );
    assert_eq!(pool.generation(), generation + 1, "one new connection");
    assert!(
        pool.get().await.is_ok(),
        "and the pool hands it out as before"
    );
}

// ---------------------------------------------------------------------------
// VEZHA-251 TL: a connection that is up and whose every statement stalls
// ---------------------------------------------------------------------------
//
// The pool's connect bounds do nothing once a connection exists: a database or a network that
// drops packets leaves the socket open, `is_closed()` stays false, and an enrolment call that
// asks it a question waited for as long as its caller did (10-40 s were seen). The database part
// of the three unauthenticated enrolment calls is bounded (`GrpcRuntimeState::within_db_bound`,
// `ENROLMENT_DB_CALL_TIMEOUT`), and the connection that did not answer is not handed out again.
// A server-side `statement_timeout` was not used for it: see the constant.

/// The bound of the database part of an enrolment call, in these tests (production: 15 s).
const CALL_BOUND: StdDuration = StdDuration::from_millis(400);

/// An enrolment service over `pool` whose database part is bounded by `CALL_BOUND`.
fn service_with_call_bound(app: &TestApp, pool: PgPool) -> EnrollmentGrpcService {
    let runtime = crate::bootstrap::config::open_agent_runtime(&pool.conn_str, 4)
        .expect("the agent runtime over the pool database");
    EnrollmentGrpcService {
        state: Arc::new(
            GrpcRuntimeState::new(
                pool,
                app.state.agent_hub.clone(),
                None,
                crate::redis_stub::disabled_cache(),
                None,
            )
            .with_agent_runtime(runtime)
            .with_db_call_limit(CALL_BOUND),
        ),
    }
}

/// THE QA FINDING: the connection is up, startup was answered, every statement is swallowed.
/// `JoinWithOtp`, `ReconnectWithOtp` and `MintCert` (the owner gate and the server lookup, which
/// is where the stall meets the third one) all end with the fixed text within the bound plus
/// slack instead of waiting for ever; the connection they waited on is condemned, so the next
/// caller gets a new one (one attempt at the database) instead of queueing behind the stalled
/// one. Each call is also bounded from the outside, so that a regression fails instead of hanging.
#[tokio::test]
async fn enrolment_calls_whose_statements_stall_end_within_the_call_bound_and_replace_the_connection()
 {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::unconnected().await;
    let service = service_with_call_bound(&app, pool.clone());
    let token = unissued_bootstrap_token();
    let attempts = fake.accepted();
    let generation = pool.generation();

    let outside = STANDARD;
    let answers = concurrently(3, |i| {
        let service = service.clone();
        let token = token.clone();
        async move {
            let call = async {
                use grpc::enrollment_server::Enrollment as _;
                match i {
                    0 => service
                        .join_with_otp(Request::new(join_request()))
                        .await
                        .map(|_| ()),
                    1 => service
                        .reconnect_with_otp(Request::new(grpc::ReconnectWithOtpRequest {
                            server_id: Uuid::new_v4().to_string(),
                            reconnect_otp: "123456".to_string(),
                        }))
                        .await
                        .map(|_| ()),
                    _ => service
                        .mint_cert(Request::new(grpc::MintCertRequest {
                            bootstrap_token: token,
                            ..Default::default()
                        }))
                        .await
                        .map(|_| ()),
                }
            };
            tokio::time::timeout(outside, call)
                .await
                .unwrap_or_else(|_| Err(fixed(Code::DeadlineExceeded, "still waiting: no bound")))
        }
    })
    .await;

    assert_eq!(answers.len(), 3);
    for (took, answer) in &answers {
        let status = answer.as_ref().expect_err("the statements never answer");
        assert_fixed(status, "an enrolment call on a stalled connection");
        assert!(
            *took >= CALL_BOUND && *took < CALL_BOUND + SLACK,
            "it ends at the call bound ({CALL_BOUND:?}), not before and not later: {took:?}"
        );
    }
    assert!(
        fake.swallowed() >= 3,
        "premise: the statements really reached the dead end ({})",
        fake.swallowed()
    );
    // each call took a connection of its own (VEZHA-33: exclusive checkout; the first one is the
    // connection the pool held, the other two were opened for the calls): three at most
    let used = fake.accepted();
    assert!(
        (attempts..=attempts + 2).contains(&used),
        "one connection per call at most, none for a retry ({attempts} before, {used} after)"
    );
    assert_eq!(
        pool.stats().idle,
        0,
        "every connection a call ran out of time on was closed, not put back"
    );
    // the connections that did not answer are not handed out again: the next caller opens a new one
    let generation_now = pool.generation();
    assert!(generation_now >= generation);
    let fresh = pool.get().await.expect("a new connection is made");
    assert_eq!(fake.accepted(), used + 1, "one new connection");
    assert_eq!(pool.generation(), generation_now + 1);
    drop(fresh);
}

/// A call that has not asked the database for anything yet when its time runs out condemns
/// nothing (a connection it never used is not its to blame), and a connection that was replaced
/// during the call is not condemned for the call that began on the old one.
#[tokio::test]
async fn a_call_out_of_time_condemns_only_the_connection_it_used() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::unconnected().await;
    let service = service_with_call_bound(&app, pool.clone());
    let generation = pool.generation();

    // a step that never touches the pool
    let idle = service
        .state
        .within_db_bound(async {
            tokio::time::sleep(STANDARD).await;
            Ok(())
        })
        .await;
    assert_fixed(&idle.expect_err("out of time"), "a step that never asked");
    assert!(
        pool.get().await.is_ok() && pool.generation() == generation,
        "the connection it never used stays in place"
    );

    // a step that used a connection and then saw it replaced
    let answer = service
        .state
        .within_db_bound(async {
            let _held = service.state.db().await?;
            pool.force_reconnect().await;
            tokio::time::sleep(STANDARD).await;
            Ok(())
        })
        .await;
    assert_fixed(&answer.expect_err("out of time"), "a replaced connection");
    let current = pool.generation();
    assert_eq!(
        current,
        generation + 1,
        "the forced reconnect, nothing else"
    );
    assert!(
        pool.get().await.is_ok() && pool.generation() == current,
        "the connection that replaced the one it used is not condemned for it"
    );
}

/// A step that finishes in time is answered as before and costs nothing (the bound is invisible
/// on a healthy database).
#[tokio::test]
async fn a_step_inside_the_call_bound_is_answered_as_before() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::unconnected().await;
    let service = service_with_call_bound(&app, pool.clone());
    let generation = pool.generation();
    let answer = service
        .state
        .within_db_bound(async {
            let _db = service.state.db().await?;
            Ok(7)
        })
        .await;
    assert_eq!(answer.unwrap(), 7);
    let refused = service
        .state
        .within_db_bound(async { Err::<(), _>(fixed(Code::NotFound, "kept as it was")) })
        .await
        .expect_err("the step's own error");
    assert_eq!(
        refused.code(),
        Code::NotFound,
        "the step's error is not replaced"
    );
    assert_eq!(pool.generation(), generation);
}

/// The production value and the entry points are where the ticket put them (a source check:
/// nothing in a test run would notice a changed constant or a call that was left out).
#[test]
fn the_production_call_bound_is_fifteen_seconds_and_bounds_the_three_enrolment_calls() {
    let grpc = crate::source_corpus::GRPC_MODES.replace("\r\n", "\n");
    assert_eq!(grpc.matches("const ENROLMENT_DB_CALL_TIMEOUT").count(), 2);
    assert_eq!(
        grpc.matches(
            "#[cfg(not(test))]\nconst ENROLMENT_DB_CALL_TIMEOUT: StdDuration = StdDuration::from_secs(15);\n"
        )
        .count(),
        1,
        "a production build bounds the database part of an enrolment call to 15 s"
    );
    assert_eq!(
        grpc.matches(".within_db_bound(").count(),
        7,
        "join, reconnect, the owner gate and server lookup of mint, the CA, the identity secret, and (VEZHA-178 / 181) the renewal mint and the acknowledgement"
    );
    // (VEZHA-29 S-RAW-7: the take and the give-back of the bootstrap token (VEZHA-168) are the agent runtime port's calls, bounded by
    // `within_bound`, which drops the call and with it the connection it holds)
    assert_eq!(
        grpc.matches("within_bound(self.db_call_limit").count(),
        2,
        "the take and the give-back of the bootstrap token"
    );
    assert_eq!(
        grpc.matches("db_call_limit: ENROLMENT_DB_CALL_TIMEOUT")
            .count(),
        1
    );
}

/// VEZHA-37 G1k QA: four of the seven events that moved to `grpc_modes/runtime_state.rs` had only a source pin (the
/// whole-call table of `qa_g1c`) and no run that reads the line. This is the ERROR of a bounded step that ran out of time:
/// the line of the real code over a stalled connection carries the target of its new module and the bound. The bound is this
/// test's own (437 ms), so no line of another test is read (the capture is process-wide).
#[tokio::test]
async fn qa_g1k_a_stalled_bounded_step_logs_its_error_line_with_the_runtime_state_target() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let fake = FaultyPostgres::never_answering_a_query().await;
    let clock = ManualClock::new();
    let pool = pool_on(&fake, &clock).await;
    let app = TestApp::unconnected().await;
    let state = GrpcRuntimeState::new(
        pool.clone(),
        app.state.agent_hub.clone(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
    )
    // (VEZHA-29 S-RAW-7: the take is the agent runtime's statement, on the SAME stalled database)
    .with_agent_runtime(
        crate::bootstrap::config::open_agent_runtime(&pool.conn_str, 4).expect("the agent runtime"),
    )
    .with_db_call_limit(StdDuration::from_millis(437));
    let Err(status) = state
        .consume_bootstrap_token(&unissued_bootstrap_token())
        .await
    else {
        panic!("the statement never answers");
    };
    assert_fixed(&status, "a take on a stalled connection");
    let lines: Vec<String> = log
        .text()
        .lines()
        .filter(|line| {
            line.contains("did not answer a bounded step") && line.contains("bound=437ms")
        })
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "one ERROR line for the stalled step: {lines:?}"
    );
    assert_eq!(
        lines[0].trim_start(),
        "ERROR vezha_backend::grpc_modes::runtime_state: grpc: the agent runtime did not answer a bounded step (an enrolment call or a policy refresh) within its bound; its connection is closed. Logged at most once every 10 seconds bound=437ms held_back=0",
        "the whole line of the moved event: the level, the target, the message to its last character and the field"
    );
}

/// VEZHA-37 G1k QA: the WARN of a bootstrap token that could not be given back, read from the real code over a database that
/// fails every statement: the target of its module, the subject (a UUID of this test's own), the code, and the whole message.
#[tokio::test]
async fn qa_g1k_a_failed_give_back_logs_its_warning_with_the_runtime_state_target() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "qa-g1k-give-back").await.unwrap();
    let app = TestApp::unconnected().await;
    let state = GrpcRuntimeState::new(
        pool,
        app.state.agent_hub.clone(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
    );
    let server = Uuid::new_v4();
    let session = BootstrapSession {
        server_id: server,
        expires_at: datetime::plus_minutes(datetime::now(), 25),
    };
    state
        .restore_bootstrap_token(&unissued_bootstrap_token(), &session)
        .await;
    let lines: Vec<String> = log
        .text()
        .lines()
        .filter(|line| line.contains(&server.to_string()))
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "one WARN line for the failed give-back: {lines:?}"
    );
    assert_eq!(
        lines[0].trim_start(),
        format!(
            "WARN vezha_backend::grpc_modes::runtime_state: grpc: a bootstrap token could not be given back (database failure); it stays spent server_id={server} code=Internal"
        ),
        "the whole line of the moved event: the level, the target, the message to its last character and the fields"
    );
}

#[cfg(test)]
mod vezha33_d3_qa_statement;
