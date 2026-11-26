//! The blocked / deleted check when the database cannot answer (VEZHA-96).
//!
//! Every authenticated request asks the business database twice: who owns this
//! token (`ensure_oidc_user_db`, by e-mail) and is that account blocked or
//! deleted (`reject_if_blocked_or_deleted`, by id). The second answer used to be
//! swallowed when `pool.get()` or the query failed, so a blocked or deleted user
//! passed. `FaultyPostgres` (see `db_fault_harness`) puts a database that can go
//! away in front of the real pool; the identity provider stub's JWKS hook breaks
//! it BETWEEN the two lookups (the JWKS is fetched by `verify_admin_role`, which
//! runs after the first lookup and before the second).
//!
//! * the plain-tier tests call the function against a pool whose connection is
//!   dead, or whose every statement fails (a fake server, no database);
//! * the `db_*` tests (`#[ignore]`, see `rust-backend/TESTING.md`) drive the
//!   whole router over a disposable Postgres.
//!
//! `/api/auth/me` is the route that shows the bug in an HTTP answer: after the
//! extractor it reads the in-memory store only, so nothing else in the request
//! touches the database. Routes that do touch it fail on their own while the
//! database is down, which would hide the missing refusal.

use super::db_fault_harness::FaultyPostgres;
use super::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use super::oidc_stub::*;
use super::pg_test_harness::TestDb;
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

/// A route that reads only the in-memory store after the extractor.
const ME_ROUTE: &str = "/api/auth/me";
/// A route whose handler uses the database (`require_user`).
const USER_ROUTE: &str = "/api/clusters";
/// A platform-admin route (`require_admin`).
const ADMIN_ROUTE: &str = "/api/platform-admin/users";
/// Scrape route: its auth is `require_prometheus_auth` (the OIDC extractor too).
const METRICS_ROUTE: &str = "/metrics";

const ERR_DELETED: &str = "0x00010016";
const ERR_BLOCKED: &str = "0x00010017";
const ERR_MISSING_TOKEN: &str = "0x00010023";
const ERR_METRICS_MISSING_TOKEN: &str = "0x000A0001";
/// `PgPool::get` could not reconnect (answered by the FIRST lookup).
const ERR_POOL_UNAVAILABLE: &str = "0x00090001";
/// The `Retry-After` of every 503 an `ApiError` answers (VEZHA-214).
const RETRY_AFTER: &str = "5";
/// A statement of the FIRST lookup failed.
const ERR_FIRST_LOOKUP_FAILED: &str = "0x00FF0002";

/// A state of `app` whose business pool is `pool` (everything else shared).
fn app_with_pool(app: TestApp, pool: PgPool) -> TestApp {
    let mut state = (*app.state).clone();
    state.business_db = Some(pool);
    let state = Arc::new(state);
    TestApp {
        router: build_router(state.clone(), false),
        state,
        ..app
    }
}

async fn wait_until_closed(pool: &PgPool) {
    for _ in 0..500 {
        if pool.all_connections_closed() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("the pool's connection did not close");
}

// ---------------------------------------------------------------------------
// plain tier: the function itself
// ---------------------------------------------------------------------------

/// An in-memory `User` with the given standing (the shape `ensure_oidc_user_in_memory` stores).
pub(crate) fn memory_user(blocked: bool, deleted: bool, paused: bool, admin: bool) -> User {
    User {
        id: Uuid::new_v4(),
        email: format!("{}@vezha.test", Uuid::new_v4()),
        password: "oidc:x".to_string(),
        name: "memory".to_string(),
        is_admin: admin,
        created_at: datetime::now(),
        license_level: "Total".to_string(),
        license_expires_at: None,
        platform_paused: paused,
        ip_mismatch_policy: "Allow".to_string(),
        blocked_at: blocked.then(datetime::now),
        deleted_at: deleted.then(datetime::now),
    }
}

/// Situation (a): no business database (the in-memory mode of the dev and test builds).
/// VEZHA-55 (the pin `no_business_database_means_no_status_lookup` flipped on purpose): the
/// check no longer passes whoever the user is. The in-memory store answers with the same
/// codes as the database does, and a user it does not hold is refused with the fixed 503
/// `0x00010028` (nothing leaks: no cause in the body).
#[tokio::test]
async fn in_memory_standing_comes_from_the_store_and_fails_closed_without_it() {
    let app = TestApp::in_memory().await;
    assert!(app.state.business_db.is_none());

    // a user the store cannot answer for: refused, the fixed 503
    let err = reject_if_blocked_or_deleted(&app.state, &Uuid::new_v4())
        .await
        .expect_err("fails closed");
    assert_eq!(
        (err.status, err.code, err.message.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            0x0001_0028,
            "account status temporarily unavailable"
        )
    );

    // the other wrapper fails closed alike; the watchdog's read says "no row" (it keeps its rule)
    let unknown = Uuid::new_v4();
    let err = reject_if_blocked_deleted_or_paused(&app.state, &unknown)
        .await
        .expect_err("fails closed");
    assert_eq!(
        (err.status, err.code),
        (StatusCode::SERVICE_UNAVAILABLE, 0x0001_0028)
    );
    assert_eq!(
        read_account_standing(&app.state, &unknown, PausedRule::Refuse)
            .await
            .expect("no verdict"),
        AccountRow::Missing
    );

    // (blocked, deleted, paused, admin) -> (allow-paused rule, refuse-paused rule)
    let ok = None;
    let cases = [
        ("active", (false, false, false, false), ok, ok),
        (
            "blocked",
            (true, false, false, false),
            Some(0x0001_0017),
            Some(0x0001_0017),
        ),
        (
            "deleted",
            (false, true, false, false),
            Some(0x0001_0016),
            Some(0x0001_0016),
        ),
        (
            "blocked and deleted",
            (true, true, false, false),
            Some(0x0001_0016),
            Some(0x0001_0016),
        ),
        ("paused", (false, false, true, false), ok, Some(0x0001_0029)),
        ("paused admin", (false, false, true, true), ok, ok),
        (
            "blocked admin",
            (true, false, false, true),
            Some(0x0001_0017),
            Some(0x0001_0017),
        ),
    ];
    for (label, (blocked, deleted, paused, admin), allow, refuse) in cases {
        let user = memory_user(blocked, deleted, paused, admin);
        app.state
            .store
            .write()
            .await
            .users
            .insert(user.id, user.clone());
        for (rule, want) in [(PausedRule::Allow, allow), (PausedRule::Refuse, refuse)] {
            let got = read_account_standing(&app.state, &user.id, rule).await;
            match want {
                None => assert_eq!(
                    got.expect(label),
                    AccountRow::Stored { is_admin: admin },
                    "{label} {rule:?}"
                ),
                Some(code) => {
                    let err = got.expect_err(label);
                    assert_eq!(
                        (err.status, err.code),
                        (StatusCode::FORBIDDEN, code),
                        "{label} {rule:?}"
                    );
                }
            }
        }
        assert_eq!(
            reject_if_blocked_or_deleted(&app.state, &user.id)
                .await
                .err()
                .map(|e| e.code),
            allow,
            "{label}"
        );
    }
}

/// Through the router in the in-memory mode: a user the IdP vouches for who is marked
/// blocked, deleted or paused in the store is refused as the database mode refuses them
/// (it used to pass: the in-memory mode failed open), on the login-time route
/// (`/api/auth/me`, paused allowed) and on an ordinary one. The ordinary one is `/api/clusters`:
/// without a business database its handler answers the pool's 503 (VEZHA-33 D2), AFTER the
/// extractor, so a user the standing check lets through reaches that 503 and one it refuses never
/// does (403 with the standing code). The test needs no second in-memory route.
#[tokio::test]
async fn in_memory_mode_refuses_blocked_deleted_and_paused_users_through_the_router() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("standing@vezha.test"));
    let me = app
        .fetch(TestRequest::new("GET", ME_ROUTE).bearer(&token))
        .await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    let id = *app
        .state
        .store
        .read()
        .await
        .users_by_email
        .get("standing@vezha.test")
        .expect("provisioned in the store");

    // the answer of the ordinary route of a user the standing check lets through: the pool's 503
    const THROUGH: (StatusCode, Option<&str>) =
        (StatusCode::SERVICE_UNAVAILABLE, Some("0x00090001"));
    for (label, blocked, deleted, paused, me_code, route_want) in [
        (
            "blocked",
            true,
            false,
            false,
            Some(ERR_BLOCKED),
            (StatusCode::FORBIDDEN, Some(ERR_BLOCKED)),
        ),
        (
            "deleted",
            false,
            true,
            false,
            Some(ERR_DELETED),
            (StatusCode::FORBIDDEN, Some(ERR_DELETED)),
        ),
        (
            "paused",
            false,
            false,
            true,
            None,
            (StatusCode::FORBIDDEN, Some("0x00010029")),
        ),
        ("active again", false, false, false, None, THROUGH),
    ] {
        {
            let mut store = app.state.store.write().await;
            let user = store.users.get_mut(&id).expect("user");
            user.blocked_at = blocked.then(datetime::now);
            user.deleted_at = deleted.then(datetime::now);
            user.platform_paused = paused;
        }
        for (route, want) in [
            (
                ME_ROUTE,
                match me_code {
                    Some(code) => (StatusCode::FORBIDDEN, Some(code)),
                    None => (StatusCode::OK, None),
                },
            ),
            (USER_ROUTE, route_want),
        ] {
            let response = app
                .fetch(TestRequest::new("GET", route).bearer(&token))
                .await;
            let code = response.json()["code"].as_str().map(str::to_string);
            match want {
                (StatusCode::OK, _) => {
                    assert_eq!(response.status, StatusCode::OK, "{label} {route}")
                }
                (status, code_want) => assert_eq!(
                    (response.status, code.as_deref()),
                    (status, code_want),
                    "{label} {route}"
                ),
            }
        }
    }
}

/// Collects what is logged at warn level or above on THIS thread (the tests run
/// on a current-thread runtime, so the whole call is on it).
#[derive(Clone, Default)]
pub(crate) struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogBuffer;
    fn make_writer(&'a self) -> LogBuffer {
        self.clone()
    }
}

impl LogBuffer {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

pub(crate) fn capture_warnings() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

/// What the refusal looks like, for every cause: 503, the new code, a fixed
/// message with no trace of the database.
fn assert_status_unavailable(err: &ApiError) {
    assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err.code, 0x0001_0028);
    assert_eq!(err.message, "account status temporarily unavailable");
}

/// Situation (b), the connection: the pool's connection is dead and the
/// reconnect is refused (the database is down), so `pool.get()` fails. The
/// account is refused, whoever it is, and the cause is logged at warn.
#[tokio::test]
async fn a_pool_that_cannot_connect_refuses_the_account() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "outage-test").await.unwrap();
    fake.cut();
    wait_until_closed(&pool).await;
    assert!(
        pool.get().await.is_err(),
        "premise: the pool cannot get a client"
    );
    let app = app_with_pool(TestApp::in_memory().await, pool);
    let user = Uuid::new_v4();
    let (log, _guard) = capture_warnings();
    let err = reject_if_blocked_or_deleted(&app.state, &user)
        .await
        .expect_err("fail closed");
    assert_status_unavailable(&err);
    let log = log.text();
    assert!(
        log.contains("WARN") && log.contains(&user.to_string()),
        "the cause is logged at warn, with the user: {log}"
    );
    assert!(log.contains("no database connection"), "{log}");
    assert!(log.contains("0x00090001"), "the pool's own code: {log}");
}

/// Situation (b), the statement: the pool has a live connection and the
/// statement fails. Same refusal; the database's own message reaches the log
/// and never the answer.
#[tokio::test]
async fn a_failing_query_refuses_the_account() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "outage-test").await.unwrap();
    {
        let guard = pool.get().await.unwrap();
        assert!(
            guard.query_opt("SELECT 1", &[]).await.is_err(),
            "premise: statements fail"
        );
    }
    let app = app_with_pool(TestApp::in_memory().await, pool);
    let user = Uuid::new_v4();
    let (log, _guard) = capture_warnings();
    let err = reject_if_blocked_or_deleted(&app.state, &user)
        .await
        .expect_err("fail closed");
    assert_status_unavailable(&err);
    assert!(
        !err.message.contains("fault-endpoint-secret"),
        "no database text in the answer"
    );
    let log = log.text();
    assert!(
        log.contains("WARN") && log.contains(&user.to_string()),
        "{log}"
    );
    assert!(
        log.contains("fault-endpoint-secret"),
        "the cause is in the log: {log}"
    );
}

/// VEZHA-214: the pool that cannot hand out a connection answers the same kind of 503 as the
/// status lookup, with the pool's own code kept and a `Retry-After`; it used to be a 500.
#[tokio::test]
async fn a_pool_that_cannot_connect_answers_503_with_retry_after() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "outage-test").await.unwrap();
    fake.cut();
    wait_until_closed(&pool).await;
    let err = pool
        .get()
        .await
        .err()
        .expect("the pool cannot get a client");
    assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err.code, 0x0009_0001);
    assert_eq!(err.message, "database temporarily unavailable");
    let response = err.into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.headers().get("retry-after").map(|v| v.as_bytes()),
        Some(RETRY_AFTER.as_bytes())
    );
}

/// `Retry-After` belongs to the 503 only: no other `ApiError` carries it.
#[test]
fn only_a_503_carries_retry_after() {
    for (error, expected) in [
        (ApiError::service_unavailable(1, "x"), true),
        (ApiError::pool_unavailable(), true),
        (account_status_unavailable(), true),
        (ApiError::internal(1, "x"), false),
        (ApiError::forbidden(1, "x"), false),
        (ApiError::too_many_requests(1, "x"), false),
    ] {
        let status = error.status;
        let response = error.into_response();
        assert_eq!(
            response.headers().get("retry-after").is_some(),
            expected,
            "{status}"
        );
    }
}

/// QA (VEZHA-214): a 503 that is a CONFIGURATION error (the agent upgrade without a
/// `PUBLIC_BASE_URL`, VEZHA-225) is not a passing condition and carries no retry hint; every
/// transient 503 (the pool, the account status, the license level) does. The refusal is the real
/// one `upgrade_download_base` builds, not a stand-in.
#[tokio::test]
async fn a_configuration_503_carries_no_retry_after_and_the_transient_ones_do() {
    let mut state = (*TestApp::in_memory().await.state).clone();
    state.public_base_url = None;
    state.dev_upgrade_url_from_headers = false;
    let refusal = upgrade_download_base(&state, &HeaderMap::new()).expect_err("no base URL");
    assert_eq!(refusal.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal.code, ERR_UPGRADE_BASE_URL_UNSET);
    assert_eq!(refusal.retry_after_secs(), None);
    let response = refusal.into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        response.headers().get("retry-after").is_none(),
        "a retry changes nothing until an operator sets PUBLIC_BASE_URL"
    );
    // VEZHA-74: the upgrade whose agent binary is not installed is the second of them
    let not_installed = ApiError::service_unavailable(ERR_AGENT_BINARY_NOT_INSTALLED, "x");
    assert_eq!(not_installed.retry_after_secs(), None);
    assert!(
        not_installed
            .into_response()
            .headers()
            .get("retry-after")
            .is_none()
    );
    for transient in [
        ApiError::pool_unavailable(),
        account_status_unavailable(),
        ApiError::service_unavailable(ERR_LICENSE_LEVEL_UNAVAILABLE, "x"),
    ] {
        let code = transient.code;
        assert_eq!(transient.retry_after_secs(), Some(5), "{code:#x}");
        assert_eq!(
            transient
                .into_response()
                .headers()
                .get("retry-after")
                .map(|v| v.as_bytes()),
            Some(RETRY_AFTER.as_bytes()),
            "{code:#x}"
        );
    }
    // the exemption list names only 503s that exist, and never a transient one
    for code in NOT_TRANSIENT_503_CODES {
        for transient in [
            crate::ERR_POOL_UNAVAILABLE,
            ERR_ACCOUNT_STATUS_UNAVAILABLE,
            ERR_LICENSE_LEVEL_UNAVAILABLE,
        ] {
            assert_ne!(*code, transient);
        }
    }
}

// ---------------------------------------------------------------------------
// plain tier: the in-memory mode through the router (nothing may change)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn in_memory_mode_authenticates_as_before() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("memory@vezha.test"));
    let me = app
        .fetch(TestRequest::new("GET", ME_ROUTE).bearer(&token))
        .await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    assert_eq!(me.json()["email"], "memory@vezha.test");
    // anonymous: refused before any lookup
    let anonymous = app.fetch(TestRequest::new("GET", ME_ROUTE)).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.json()["code"], ERR_MISSING_TOKEN);
    // routes that do not use the extractor
    let healthz = app.fetch(TestRequest::new("GET", "/healthz")).await;
    assert_eq!(
        (healthz.status, healthz.text().as_str()),
        (StatusCode::OK, "ok")
    );
    let health = app.fetch(TestRequest::new("GET", "/api/health")).await;
    assert_eq!(
        (health.status, health.text().as_str()),
        (StatusCode::OK, "ok_in_memory")
    );
    let metrics = app.fetch(TestRequest::new("GET", METRICS_ROUTE)).await;
    assert_eq!(metrics.status, StatusCode::UNAUTHORIZED);
    assert_eq!(metrics.json()["code"], ERR_METRICS_MISSING_TOKEN);
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

/// How the database fails in the middle of a request.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// The connection is closed and the reconnect refused: `pool.get()` fails.
    ConnectionLost,
    /// The connection stays up and the statement fails (lock plus
    /// `statement_timeout`): the query fails.
    StatementFails,
}

const FAULTS: [Fault; 2] = [Fault::ConnectionLost, Fault::StatementFails];

/// One disposable database with the standard cast, a fault endpoint in front
/// of it, and an app whose business pool goes through that endpoint.
struct World {
    app: TestApp,
    fx: AuthFixture,
    endpoint: Arc<FaultyPostgres>,
    /// Direct connection to the database (not through the endpoint): holds the
    /// lock of `Fault::StatementFails` and flips rows.
    direct: Arc<tokio_postgres::Client>,
}

/// What came back, and whether the fault really fired before the answer.
struct Outcome {
    response: HttpResponse,
    fired: bool,
}

impl World {
    async fn new() -> World {
        let db = TestDb::create().await.expect("create the test database");
        let fx = AuthFixture::seed(&db).await;
        let direct = Arc::new(connect_postgres(db.url(), "outage-direct").await.unwrap());
        let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
        let app = TestApp::builder()
            .database_through(db, endpoint.url())
            .build()
            .await;
        World {
            app,
            fx,
            endpoint,
            direct,
        }
    }

    fn pool(&self) -> PgPool {
        self.app.state.business_db.clone().expect("database-backed")
    }

    async fn get(&self, route: &str, token: &str) -> HttpResponse {
        self.app
            .fetch(TestRequest::new("GET", route).bearer(token))
            .await
    }

    /// `GET route` as `token` while the database fails BETWEEN the first lookup
    /// (already answered) and the second (the status check). Undoes the fault
    /// afterwards, so the next call starts from a healthy database.
    async fn get_during(&self, fault: Fault, route: &str, token: &str) -> Outcome {
        self.send_during(fault, TestRequest::new("GET", route).bearer(token))
            .await
    }

    /// `get_during` for any request (the token routes are POSTs).
    async fn send_during(&self, fault: Fault, request: TestRequest) -> Outcome {
        // make the verifier fetch the JWKS (and so run the hook) again
        self.app.state.oidc.jwks_cache.write().await.fetched_at = None;
        let fired = Arc::new(AtomicBool::new(false));
        match fault {
            Fault::ConnectionLost => {
                let endpoint = self.endpoint.clone();
                let pool = self.pool();
                let fired = fired.clone();
                self.app.stub.on_jwks_request(move || {
                    let endpoint = endpoint.clone();
                    let pool = pool.clone();
                    let fired = fired.clone();
                    async move {
                        endpoint.cut();
                        wait_until_closed(&pool).await;
                        fired.store(true, Ordering::SeqCst);
                    }
                });
            }
            Fault::StatementFails => {
                // the pool's own session gives up on a statement after 500 ms
                self.pool()
                    .get()
                    .await
                    .expect("healthy pool")
                    .batch_execute("SET statement_timeout = '500ms'")
                    .await
                    .expect("set the statement timeout");
                let direct = self.direct.clone();
                let fired = fired.clone();
                self.app.stub.on_jwks_request(move || {
                    let direct = direct.clone();
                    let fired = fired.clone();
                    async move {
                        direct
                            .batch_execute("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
                            .await
                            .expect("lock app_users");
                        fired.store(true, Ordering::SeqCst);
                    }
                });
            }
        }
        let response = self.app.fetch(request).await;
        self.app.stub.clear_jwks_hook();
        match fault {
            Fault::ConnectionLost => self.endpoint.restore(),
            Fault::StatementFails => self
                .direct
                .batch_execute("ROLLBACK")
                .await
                .expect("release the lock"),
        }
        Outcome {
            response,
            fired: fired.load(Ordering::SeqCst),
        }
    }

    fn token(&self, user: &SeedUser) -> String {
        // The claim must match the stored flag, or the first lookup would write
        // (and the fault would hit that write instead of the status check).
        let spec = user.token_spec();
        self.app
            .stub
            .mint(&if user.is_admin { spec.admin() } else { spec })
    }
}

/// Words that would betray a database error in an HTTP body.
const LEAK_MARKERS: [&str; 10] = [
    "postgres",
    "sql",
    "statement",
    "timeout",
    "connect",
    "canceling",
    "relation",
    "127.0.0.1",
    "db error",
    "app_users",
];

fn assert_refused_as_unavailable(response: &HttpResponse, what: &str) {
    assert_eq!(
        response.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{what}: {}",
        response.text()
    );
    let body = response.json();
    assert_eq!(body["code"], "0x00010028", "{what}");
    assert_eq!(
        body["error"], "account status temporarily unavailable",
        "{what}"
    );
    assert_eq!(response.header("retry-after"), Some(RETRY_AFTER), "{what}");
    let text = response.text().to_lowercase();
    for marker in LEAK_MARKERS {
        assert!(!text.contains(marker), "{what}: {marker:?} in {text}");
    }
}

/// THE FIX. A blocked user, a deleted user, an ordinary user and an admin, each
/// with a valid token, on every kind of authenticated route, while the database
/// fails between the two lookups of the request (the connection is lost, or the
/// statement fails): ALL are refused with the same 503 and the same body,
/// before any handler runs. Healthy users are refused too: while the status
/// cannot be read, an active account cannot be told from a blocked one.
/// (Before the fix a blocked or deleted user got 200 on `/api/auth/me` and
/// `/metrics`.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_every_account_is_refused_when_the_status_lookup_fails() {
    let world = World::new().await;
    let users = [
        &world.fx.blocked,
        &world.fx.deleted,
        &world.fx.outsider,
        &world.fx.platform_admin,
    ];
    let mut bodies = std::collections::BTreeSet::new();
    for fault in FAULTS {
        for user in users {
            let token = world.token(user);
            for route in [ME_ROUTE, USER_ROUTE, ADMIN_ROUTE, METRICS_ROUTE] {
                let what = format!("{fault:?} {} {route}", user.email);
                let outcome = world.get_during(fault, route, &token).await;
                assert!(outcome.fired, "{what}: the fault must have happened");
                assert_refused_as_unavailable(&outcome.response, &what);
                bodies.insert(outcome.response.text());
            }
        }
    }
    assert_eq!(
        bodies.len(),
        1,
        "one uniform body for every cause: {bodies:?}"
    );
}

/// Recovery on the SAME pool: after each fault the very next request gets the
/// decision of a healthy database again (blocked and deleted with their own 403
/// codes, an ordinary user 200). For the lost connection the pool really
/// reconnected (the endpoint saw new connections).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_same_pool_decides_again_once_the_database_answers() {
    let world = World::new().await;
    let blocked = world.token(&world.fx.blocked);
    let deleted = world.token(&world.fx.deleted);
    let active = world.token(&world.fx.outsider);
    for fault in FAULTS {
        for token in [&blocked, &deleted, &active] {
            let outcome = world.get_during(fault, ME_ROUTE, token).await;
            assert_refused_as_unavailable(&outcome.response, &format!("{fault:?}"));
        }
        let before = world.endpoint.accepted();
        let response = world.get(ME_ROUTE, &blocked).await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{fault:?}");
        assert_eq!(response.json()["code"], ERR_BLOCKED, "{fault:?}");
        let response = world.get(ME_ROUTE, &deleted).await;
        assert_eq!(response.json()["code"], ERR_DELETED, "{fault:?}");
        let response = world.get(USER_ROUTE, &active).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{fault:?}: {}",
            response.text()
        );
        if matches!(fault, Fault::ConnectionLost) {
            assert!(
                world.endpoint.accepted() > before,
                "the pool reconnected through the endpoint"
            );
        }
    }
}

/// The database is already down when the request arrives: the FIRST lookup
/// cannot be answered either, and refuses everyone (blocked, deleted and
/// healthy alike) with the pool's own error. This is why the hole is a window
/// between the two lookups and not a plain outage.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_an_outage_before_the_request_is_already_refused_by_the_first_lookup() {
    let world = World::new().await;
    let tokens: Vec<(String, String)> = [
        &world.fx.blocked,
        &world.fx.deleted,
        &world.fx.outsider,
        &world.fx.platform_admin,
    ]
    .iter()
    .map(|user| (user.email.clone(), world.token(user)))
    .collect();
    world.endpoint.cut();
    wait_until_closed(&world.pool()).await;
    let mut bodies = std::collections::BTreeSet::new();
    for (email, token) in &tokens {
        for route in [ME_ROUTE, USER_ROUTE, ADMIN_ROUTE, METRICS_ROUTE] {
            let response = world.get(route, token).await;
            // VEZHA-214: a 503 with Retry-After (it was a 500), the pool's own code kept
            assert_eq!(
                response.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{email} {route}: {}",
                response.text()
            );
            assert_eq!(response.json()["code"], ERR_POOL_UNAVAILABLE);
            assert_eq!(response.header("retry-after"), Some(RETRY_AFTER));
            bodies.insert(response.text());
        }
    }
    assert_eq!(bodies.len(), 1, "one uniform body: {bodies:?}");
    // the routes that never use the extractor
    let healthz = world.app.fetch(TestRequest::new("GET", "/healthz")).await;
    assert_eq!(
        (healthz.status, healthz.text().as_str()),
        (StatusCode::OK, "ok")
    );
    let health = world
        .app
        .fetch(TestRequest::new("GET", "/api/health"))
        .await;
    assert_eq!(
        (health.status, health.text().as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "db_unavailable")
    );
    // anonymous callers are refused before any lookup
    let anonymous = world.app.fetch(TestRequest::new("GET", ME_ROUTE)).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.json()["code"], ERR_MISSING_TOKEN);
    let metrics = world
        .app
        .fetch(TestRequest::new("GET", METRICS_ROUTE))
        .await;
    assert_eq!(metrics.json()["code"], ERR_METRICS_MISSING_TOKEN);

    // the database returns: the same pool serves again, decisions as ever
    world.endpoint.restore();
    for (user, expected) in [
        (&world.fx.outsider, None),
        (&world.fx.blocked, Some(ERR_BLOCKED)),
        (&world.fx.deleted, Some(ERR_DELETED)),
    ] {
        let response = world.get(ME_ROUTE, &world.token(user)).await;
        match expected {
            None => assert_eq!(response.status, StatusCode::OK, "{}", response.text()),
            Some(code) => {
                assert_eq!(response.status, StatusCode::FORBIDDEN);
                assert_eq!(response.json()["code"], code);
            }
        }
    }
}

/// VEZHA-214: one outage, one kind of answer. The database that is gone BEFORE the request (the
/// first lookup meets it: the pool's `0x00090001`) and the one that goes BETWEEN the lookups (the
/// status lookup meets it: `0x00010028`) both answer 503 with the same `Retry-After`; the first
/// used to be a 500.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_one_outage_answers_503_with_retry_after_whichever_lookup_meets_it() {
    let world = World::new().await;
    let token = world.token(&world.fx.outsider);
    let between = world
        .get_during(Fault::ConnectionLost, ME_ROUTE, &token)
        .await;
    assert!(between.fired, "the fault must have happened");
    world.endpoint.cut();
    wait_until_closed(&world.pool()).await;
    let before = world.get(ME_ROUTE, &token).await;
    world.endpoint.restore();
    for (what, response, code) in [
        ("between the lookups", &between.response, "0x00010028"),
        ("before the request", &before, ERR_POOL_UNAVAILABLE),
    ] {
        assert_eq!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{what}: {}",
            response.text()
        );
        assert_eq!(response.json()["code"], code, "{what}");
        assert_eq!(response.header("retry-after"), Some(RETRY_AFTER), "{what}");
    }
}

/// VEZHA-214: `/metrics` keeps serving when the gauge statement fails and says the gauges are
/// stale (`vezha_db_up 0`) with the last values still under their own names; the next good
/// scrape says `vezha_db_up 1` again. (The statement fails by a lock on `servers` plus the
/// pool's 500 ms `statement_timeout`: the lookups of the authentication use `app_users`, so the
/// request itself is still authenticated.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_metrics_keep_serving_and_say_so_while_the_gauges_cannot_be_read() {
    let world = World::new().await;
    let token = world.token(&world.fx.platform_admin);
    let fresh = world.get(METRICS_ROUTE, &token).await;
    assert_eq!(fresh.status, StatusCode::OK, "{}", fresh.text());
    assert!(fresh.text().contains("vezha_db_up 1"), "{}", fresh.text());
    let users_line = fresh
        .text()
        .lines()
        .find(|line| line.starts_with("vezha_total_users "))
        .expect("the users gauge")
        .to_string();

    world
        .pool()
        .get()
        .await
        .expect("healthy pool")
        .batch_execute("SET statement_timeout = '500ms'")
        .await
        .expect("set the statement timeout");
    world
        .direct
        .batch_execute("BEGIN; LOCK TABLE servers IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock servers");
    let stale = world.get(METRICS_ROUTE, &token).await;
    world
        .direct
        .batch_execute("ROLLBACK")
        .await
        .expect("release the lock");
    assert_eq!(
        stale.status,
        StatusCode::OK,
        "still served: {}",
        stale.text()
    );
    let text = stale.text();
    assert!(text.contains("vezha_db_up 0"), "{text}");
    for gauge in [
        "vezha_connected_agents",
        "vezha_total_servers",
        "vezha_total_clusters",
    ] {
        assert!(text.contains(gauge), "{gauge} keeps its name: {text}");
    }
    assert!(
        text.contains(&users_line),
        "the last value is served: {text}"
    );

    let healed = world.get(METRICS_ROUTE, &token).await;
    assert_eq!(healed.status, StatusCode::OK, "{}", healed.text());
    assert!(healed.text().contains("vezha_db_up 1"), "{}", healed.text());
}

/// VEZHA-214: the Total-license gate against the real database. No active license is still Free
/// (a 403, `0x000D0032`); a level lookup that FAILS (the table is locked, the statement times
/// out) and a connection that is lost are 503s of the outage contract, never that 403; the gate
/// decides as before once the database answers.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_license_that_cannot_be_read_is_503_and_no_license_is_still_free() {
    let world = World::new().await;
    let state = &world.app.state;
    let server = Uuid::new_v4();
    let shape = |err: ApiError| (err.status, err.code);
    let decided = (StatusCode::FORBIDDEN, 0x000D_0032);
    assert_eq!(
        shape(
            require_total_license(state, server)
                .await
                .expect_err("Free")
        ),
        decided
    );

    world
        .pool()
        .get()
        .await
        .expect("healthy pool")
        .batch_execute("SET statement_timeout = '500ms'")
        .await
        .expect("set the statement timeout");
    world
        .direct
        .batch_execute("BEGIN; LOCK TABLE server_license_assignments IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock the assignments");
    let failed = require_total_license(state, server).await;
    world
        .direct
        .batch_execute("ROLLBACK")
        .await
        .expect("release the lock");
    assert_eq!(
        shape(failed.expect_err("a failed lookup is not Free")),
        (StatusCode::SERVICE_UNAVAILABLE, 0x000D_0047)
    );

    world.endpoint.cut();
    wait_until_closed(&world.pool()).await;
    assert_eq!(
        shape(
            require_total_license(state, server)
                .await
                .expect_err("no connection")
        ),
        (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001)
    );
    world.endpoint.restore();
    assert_eq!(
        shape(
            require_total_license(state, server)
                .await
                .expect_err("Free again")
        ),
        decided
    );
}

/// A user the database does not know yet is created by the first lookup, which
/// is a write; a database that fails in the middle of that request fails the
/// write, the request is refused (500 from the first lookup) and nothing is
/// stored. After the database is back the same token logs in and creates the
/// account.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_first_login_during_an_outage_is_refused_and_works_after_it() {
    let world = World::new().await;
    for (fault, email) in [
        (Fault::ConnectionLost, "newcomer-lost@vezha.test"),
        (Fault::StatementFails, "newcomer-fails@vezha.test"),
    ] {
        let sub = Uuid::new_v4();
        let token = world.app.stub.mint(&TokenSpec::user(email).sub(sub));
        let outcome = world.get_during(fault, ME_ROUTE, &token).await;
        assert!(outcome.fired, "{fault:?}");
        assert_eq!(
            outcome.response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{fault:?}: {}",
            outcome.response.text()
        );
        assert_eq!(outcome.response.json()["code"], ERR_FIRST_LOOKUP_FAILED);
        let rows = world
            .direct
            .query_one("SELECT count(*) FROM app_users WHERE email = $1", &[&email])
            .await
            .unwrap()
            .get::<_, i64>(0);
        assert_eq!(rows, 0, "{fault:?}: nothing was stored");

        let after = world.get(ME_ROUTE, &token).await;
        assert_eq!(after.status, StatusCode::OK, "{fault:?}: {}", after.text());
        assert_eq!(after.json()["id"], sub.to_string());
    }
}

/// With a healthy database, through the fault endpoint, the decisions are the
/// ones of `auth_tests`: blocked and deleted refused with their own codes, an
/// active user and an admin through, anonymous 401.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_with_a_healthy_database_the_decisions_are_unchanged() {
    let world = World::new().await;
    for route in [ME_ROUTE, USER_ROUTE, ADMIN_ROUTE, METRICS_ROUTE] {
        for (user, expected) in [
            (&world.fx.blocked, Some(ERR_BLOCKED)),
            (&world.fx.deleted, Some(ERR_DELETED)),
            (&world.fx.outsider, None),
            (&world.fx.platform_admin, None),
        ] {
            let response = world.get(route, &world.token(user)).await;
            match expected {
                Some(code) => {
                    assert_eq!(
                        response.status,
                        StatusCode::FORBIDDEN,
                        "{route} {}",
                        user.email
                    );
                    assert_eq!(response.json()["code"], code, "{route} {}", user.email);
                }
                // an ordinary user is refused by the admin route's own check
                None if route == ADMIN_ROUTE && !user.is_admin => {
                    assert_eq!(response.json()["code"], "0x00080038");
                }
                // VEZHA-64: `/metrics` is for a platform admin or the scrape token; an ordinary
                // signed-in user is refused by the route's own check (the account is not blocked)
                None if route == METRICS_ROUTE && !user.is_admin => {
                    assert_eq!(
                        response.status,
                        StatusCode::FORBIDDEN,
                        "{}",
                        response.text()
                    );
                    assert_eq!(response.json()["code"], "0x000A0004");
                }
                None => assert_eq!(
                    response.status,
                    StatusCode::OK,
                    "{route} {}: {}",
                    user.email,
                    response.text()
                ),
            }
        }
    }
}

/// Third situation of the rule, called directly with a healthy database: a row that
/// is not there marks nothing blocked or deleted, so it passes (it is only reachable
/// when the row vanishes between the two lookups of a request: the first one has
/// just created or loaded it), and the seeded rows are decided with their own 403
/// codes. QA of VEZHA-96: a mutation that refused a missing row survived the suite.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_missing_row_passes_and_the_seeded_rows_get_their_own_codes() {
    let world = World::new().await;
    let state = &world.app.state;
    assert!(
        reject_if_blocked_or_deleted(state, &Uuid::new_v4())
            .await
            .is_ok(),
        "no row: nothing marks the account blocked or deleted"
    );
    assert!(
        reject_if_blocked_or_deleted(state, &world.fx.outsider.id)
            .await
            .is_ok()
    );
    for (user, code) in [
        (&world.fx.blocked, 0x0001_0017),
        (&world.fx.deleted, 0x0001_0016),
    ] {
        let err = reject_if_blocked_or_deleted(state, &user.id)
            .await
            .expect_err("refused");
        assert_eq!((err.status, err.code), (StatusCode::FORBIDDEN, code));
    }
}

/// An established terminal / VNC / exec session is authorised once, at the
/// upgrade, and then re-checked every minute by `run_ws_with_session_watchdog`.
/// A database that cannot answer at a tick does not end the session (a hiccup
/// must not kill every open terminal); the next tick that CAN answer does end
/// the session of a user who was blocked meanwhile.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_ws_watchdog_survives_an_outage_and_still_drops_a_blocked_user() {
    let world = World::new().await;
    // a platform admin (the dashboard socket's session): the stored flag is true, so only the
    // block ends it (VEZHA-219: an outsider's dashboard socket would end for its flag)
    let user = world.fx.platform_admin.id;
    let task = tokio::spawn(run_ws_with_session_watchdog(
        world.app.state.clone(),
        user,
        SessionRecheck::PlatformAdmin,
        std::future::pending::<()>(),
    ));
    // let the watchdog create its interval before the clock moves
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    world.endpoint.cut();
    wait_until_closed(&world.pool()).await;
    let attempts = world.endpoint.accepted();
    let_the_watchdog_run().await;
    wait_until(
        || world.endpoint.accepted() > attempts,
        "the tick to try the database",
    )
    .await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    assert!(
        !task.is_finished(),
        "an outage at a tick must not end the session"
    );

    world.endpoint.restore();
    world
        .direct
        .execute(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = $1",
            &[&user],
        )
        .await
        .unwrap();
    let_the_watchdog_run().await;
    wait_until(|| task.is_finished(), "the blocked user's session to end").await;
}

/// Moves the clock past the 60 s re-authentication interval without waiting
/// (the watchdog's database access is real I/O: the clock is paused for the jump
/// only). Same as the streaming suite's.
async fn let_the_watchdog_run() {
    tokio::time::pause();
    tokio::time::advance(StdDuration::from_secs(61)).await;
    tokio::time::resume();
}

async fn wait_until(mut condition: impl FnMut() -> bool, what: &str) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// What a request to one of the four token routes looks like, from a fresh
/// client address each time (login and refresh are rate limited per address). VEZHA-64: the login
/// takes the e-mail of the account the identity provider answers for (another one is a 401), so
/// each request is built for the account under test.
type TokenRoute = (&'static str, fn(&str) -> TestRequest);

const TOKEN_ROUTES: [TokenRoute; 4] = [
    ("login", |email| {
        TestRequest::new("POST", "/api/auth/login")
            .json_body(&format!(
                r#"{{"email":"{email}","password":"correct horse"}}"#
            ))
            .client_ip(&next_client_ip())
    }),
    ("oidc-exchange", |_| {
        TestRequest::new("POST", "/api/auth/oidc-exchange")
            .json_body(r#"{"code":"c","code_verifier":"v","redirect_uri":"http://vezha.test/cb"}"#)
            .client_ip(&next_client_ip())
    }),
    ("refresh", |_| {
        TestRequest::new("POST", "/api/auth/refresh")
            .json_body(r#"{"refreshToken":"the-old-refresh-token"}"#)
            .client_ip(&next_client_ip())
    }),
    ("refresh-cookie", |_| {
        TestRequest::new("POST", "/api/auth/refresh-cookie")
            .cookie("auth_refresh_token", "the-old-refresh-token")
            .client_ip(&next_client_ip())
    }),
];

/// The routes that HAND OUT tokens run the status check after the identity
/// provider has issued them (login, code exchange, refresh): a refusal at that
/// point must not let anything out. While the status cannot be read the answer is
/// the uniform 503 with no `Set-Cookie` and no token in the body, for a blocked and
/// for an active account alike; once the database answers, the same routes decide
/// as ever (an active account gets its cookies, a blocked one its 403).
/// (Tech lead review of VEZHA-96. Before the fix a blocked account got 200 WITH
/// tokens from `/api/auth/login` in this window: QA saw it live.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_token_routes_issue_nothing_while_the_status_cannot_be_read() {
    let world = World::new().await;
    for fault in FAULTS {
        for user in [&world.fx.blocked, &world.fx.outsider] {
            world
                .app
                .stub
                .set_token_mode(TokenMode::Issue(user.token_spec()));
            for (name, request) in TOKEN_ROUTES {
                let what = format!("{fault:?} {name} {}", user.email);
                let outcome = world.send_during(fault, request(&user.email)).await;
                assert!(outcome.fired, "{what}: the fault must have happened");
                assert_refused_as_unavailable(&outcome.response, &what);
                assert!(
                    outcome.response.header_all("set-cookie").is_empty(),
                    "{what}: no cookie may be set"
                );
                let text = outcome.response.text();
                assert!(
                    !text.contains("access_token") && !text.contains("refresh"),
                    "{what}: no token in the body: {text}"
                );

                // the database is back: the same route decides as a healthy one
                let after = world.app.fetch(request(&user.email)).await;
                let cookies = after.header_all("set-cookie").join("; ");
                if user.blocked {
                    assert_eq!(
                        after.status,
                        StatusCode::FORBIDDEN,
                        "{what}: {}",
                        after.text()
                    );
                    assert_eq!(after.json()["code"], ERR_BLOCKED, "{what}");
                    assert!(
                        cookies.is_empty(),
                        "{what}: a blocked account gets no cookie"
                    );
                } else {
                    assert_eq!(after.status, StatusCode::OK, "{what}: {}", after.text());
                    assert!(cookies.contains("auth_token="), "{what}: {cookies}");
                }
            }
        }
    }
}
