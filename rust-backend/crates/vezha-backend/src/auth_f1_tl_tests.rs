//! VEZHA-33 wave C, slice F1: tech lead review tests (database tier).
//!
//! * `db_the_decision_table_...`: the front door as a TABLE, derived from the rules (not from the
//!   code under test): token kind x identity provider mode x `app_users` row x route class, 5 x 2 x 8
//!   x 5 cells, each against a small model written in this file. What the model says, in words:
//!   the identity provider (`userinfo`) authenticates; a token it refuses is a 401 before any
//!   database access; the local verdict on the token (`Admin` / `NotAdmin` / `NoClaim`) is the only
//!   thing that elevates a request and, when it is a decision, rewrites the stored flag; the standing
//!   of the stored row (deleted before blocked before paused, a paused row passing for a stored admin
//!   and on `/api/auth/me`) is checked before the route's own gate.
//! * `db_with_the_database_down_...`: the same tokens while the database is gone: an unauthenticated
//!   token is still a 401 (the identity provider decides before any database access), everything
//!   else is the pool's 503, never a 401 or 403 that would log a user out.
//! * `db_a_production_sized_pool_...`: the pool of a business API (10) under 200 concurrent
//!   authenticated requests while 50 other requests are stuck in the identity provider's key-set
//!   fetch: measured, not assumed.
//! * `db_residual_...`: what an e-mail reassigned to another person does today (the row of the old
//!   holder is the new person's), pinned as a residual of the identity model, not as a wish.

use super::db_fault_harness::FaultyPostgres;
use super::http_harness::{TestRequest, next_client_ip};
use super::oidc_stub::*;
use super::pg_test_harness::TestDb;
use super::*;
use std::time::Instant as StdInstant;

const ME: &str = "/api/auth/me";
const ADMIN_ROUTE: &str = "/api/platform-admin/servers/disk-usage";
const ERR_DELETED: &str = "0x00010016";
const ERR_BLOCKED: &str = "0x00010017";
const ERR_PAUSED: &str = "0x00010029";
const ERR_NOT_ADMIN: &str = "0x00080038";
const AUDIENCE: &str = "vezha";

async fn sql(app: &TestApp, statement: &str) {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "f1tl-probe").await.unwrap();
    client.batch_execute(statement).await.unwrap();
}

async fn scalar(app: &TestApp, query: &str) -> Option<String> {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "f1tl-probe").await.unwrap();
    client
        .query_opt(query, &[])
        .await
        .unwrap()
        .map(|row| row.get(0))
}

async fn status_of(app: &TestApp, route: &str, token: &str) -> (StatusCode, Option<String>) {
    let response = app
        .open(
            TestRequest::new("GET", route)
                .bearer(token)
                .client_ip(&next_client_ip()),
        )
        .await;
    let status = response.status();
    if status == StatusCode::OK {
        return (status, None);
    }
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap_or_default();
    let code = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|body| body["code"].as_str().map(String::from));
    (status, code)
}

// ---------------------------------------------------------------------------
// the model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Admin,
    NotAdmin,
    NoClaim,
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// valid, carries the realm role
    Admin,
    /// valid, a role list without it
    Plain,
    /// valid, no role list at all
    Silent,
    /// valid and with the role, but for another client of the realm
    OtherAudience,
    /// the identity provider's own refusal in strict mode (an expired token), a "vouched for" token
    /// the local verification rejects in lenient mode
    Expired,
    /// the same for a token signed by a key the realm does not publish
    Rogue,
    /// the same for another issuer
    WrongIssuer,
}

const KINDS: [Kind; 7] = [
    Kind::Admin,
    Kind::Plain,
    Kind::Silent,
    Kind::OtherAudience,
    Kind::Expired,
    Kind::Rogue,
    Kind::WrongIssuer,
];

impl Kind {
    fn spec(self, email: &str, id: Uuid) -> TokenSpec {
        let base = TokenSpec::user(email).sub(id);
        match self {
            Kind::Admin => base.admin(),
            Kind::Plain => base,
            Kind::Silent => base.no_realm_access(),
            Kind::OtherAudience => base
                .admin()
                .aud(serde_json::json!("someone-else"))
                .azp(serde_json::json!("other-client")),
            Kind::Expired => base.admin().expired(),
            Kind::Rogue => base.admin().signed_by_rogue_key(),
            Kind::WrongIssuer => base.admin().wrong_issuer(),
        }
    }

    /// Does the identity provider's userinfo endpoint vouch for it? Strict mode verifies the
    /// signature, the expiry and the issuer like Keycloak; lenient vouches for everything.
    fn authenticates(self, strict: bool) -> bool {
        !strict || !matches!(self, Kind::Expired | Kind::Rogue | Kind::WrongIssuer)
    }

    /// What the backend's own verification of the token says about the admin role.
    fn verdict(self) -> Verdict {
        match self {
            Kind::Admin => Verdict::Admin,
            Kind::Plain | Kind::Expired | Kind::Rogue | Kind::WrongIssuer => Verdict::NotAdmin,
            Kind::Silent | Kind::OtherAudience => Verdict::NoClaim,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Row {
    blocked: bool,
    deleted: bool,
    paused: bool,
    admin: bool,
}

/// `None` = absent row.
const ROWS: [(&str, Option<Row>); 8] = [
    ("absent", None),
    (
        "plain",
        Some(Row {
            blocked: false,
            deleted: false,
            paused: false,
            admin: false,
        }),
    ),
    (
        "blocked",
        Some(Row {
            blocked: true,
            deleted: false,
            paused: false,
            admin: false,
        }),
    ),
    (
        "deleted",
        Some(Row {
            blocked: false,
            deleted: true,
            paused: false,
            admin: false,
        }),
    ),
    (
        "blocked+deleted",
        Some(Row {
            blocked: true,
            deleted: true,
            paused: false,
            admin: false,
        }),
    ),
    (
        "paused",
        Some(Row {
            blocked: false,
            deleted: false,
            paused: true,
            admin: false,
        }),
    ),
    (
        "stored admin",
        Some(Row {
            blocked: false,
            deleted: false,
            paused: false,
            admin: true,
        }),
    ),
    (
        "paused stored admin",
        Some(Row {
            blocked: false,
            deleted: false,
            paused: true,
            admin: true,
        }),
    ),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Me,
    Ordinary,
    Admin,
    ClusterScoped,
    Stream,
}

const ROUTES: [Route; 5] = [
    Route::Me,
    Route::Ordinary,
    Route::Admin,
    Route::ClusterScoped,
    Route::Stream,
];

impl Route {
    fn path(self) -> String {
        match self {
            Route::Me => ME.to_string(),
            Route::Ordinary => "/api/clusters".to_string(),
            Route::Admin => ADMIN_ROUTE.to_string(),
            Route::ClusterScoped => format!("/api/clusters/{}", Uuid::new_v4()),
            Route::Stream => format!(
                "/api/clusters/{}/servers/{}/live-telemetry",
                Uuid::new_v4(),
                Uuid::new_v4()
            ),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Want {
    Unauthorized,
    Forbidden(&'static str),
    Ok,
    /// the route's own "not yours / not there" for an id nobody owns
    NotFound,
    /// 403 `0x00020001`: the caller has no role in that cluster (an id nobody owns)
    NoAccess,
    Other(u16, String),
}

/// The decision, from the rules. Returns the answer and the stored admin flag AFTER the request
/// (`None` = no row afterwards).
fn model(kind: Kind, strict: bool, row: Option<Row>, route: Route) -> (Want, Option<bool>) {
    if !kind.authenticates(strict) {
        return (Want::Unauthorized, row.map(|r| r.admin));
    }
    // a decided verdict rewrites the stored flag of a live or blocked row (the sync is before the
    // standing check, so a blocked row follows the identity provider too); a DELETED row is a
    // tombstone and is never rewritten (L1 of the TL review, closed by the integrator); an
    // undecided verdict leaves the flag; a new row starts at the verdict
    let decided = match kind.verdict() {
        Verdict::Admin => Some(true),
        Verdict::NotAdmin => Some(false),
        Verdict::NoClaim => None,
    };
    let stored_after = match (row, decided) {
        (None, d) => d.unwrap_or(false),
        (Some(r), _) if r.deleted => r.admin,
        (Some(_), Some(d)) => d,
        (Some(r), None) => r.admin,
    };
    // the standing of the stored row, after the sync
    let refusal = match row {
        Some(r) if r.deleted => Some(ERR_DELETED),
        Some(r) if r.blocked => Some(ERR_BLOCKED),
        Some(r) if r.paused && !stored_after && route != Route::Me => Some(ERR_PAUSED),
        _ => None,
    };
    if let Some(code) = refusal {
        return (Want::Forbidden(code), Some(stored_after));
    }
    // this request is elevated only by a verified admin token
    let elevated = kind.verdict() == Verdict::Admin;
    let want = match route {
        Route::Me | Route::Ordinary => Want::Ok,
        Route::Admin if elevated => Want::Ok,
        Route::Admin => Want::Forbidden(ERR_NOT_ADMIN),
        Route::ClusterScoped => Want::NoAccess,
        Route::Stream => Want::NotFound,
    };
    (want, Some(stored_after))
}

async fn seed_row(app: &TestApp, email: &str, id: Uuid, row: Row) {
    sql(
        app,
        &format!(
            "INSERT INTO app_users (id, email, password, name, is_admin, blocked_at, deleted_at, \
             platform_paused) VALUES ('{id}', '{email}', 'oidc:{id}', 'T', {}, {}, {}, {})",
            row.admin,
            if row.blocked { "NOW()" } else { "NULL" },
            if row.deleted { "NOW()" } else { "NULL" },
            row.paused
        ),
    )
    .await;
}

fn observed(status: StatusCode, code: Option<String>) -> Want {
    match (status, code.as_deref()) {
        (StatusCode::UNAUTHORIZED, _) => Want::Unauthorized,
        (StatusCode::OK, _) => Want::Ok,
        (StatusCode::NOT_FOUND, _) => Want::NotFound,
        (StatusCode::FORBIDDEN, Some(ERR_DELETED)) => Want::Forbidden(ERR_DELETED),
        (StatusCode::FORBIDDEN, Some(ERR_BLOCKED)) => Want::Forbidden(ERR_BLOCKED),
        (StatusCode::FORBIDDEN, Some(ERR_PAUSED)) => Want::Forbidden(ERR_PAUSED),
        (StatusCode::FORBIDDEN, Some(ERR_NOT_ADMIN)) => Want::Forbidden(ERR_NOT_ADMIN),
        (StatusCode::FORBIDDEN, Some("0x00020001")) => Want::NoAccess,
        (status, code) => Want::Other(status.as_u16(), code.unwrap_or_default().to_string()),
    }
}

// ---------------------------------------------------------------------------
// the table
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_decision_table_token_by_identity_provider_by_row_by_route() {
    let db = TestDb::create().await.expect("create the test database");
    let app = TestApp::builder()
        .database(db)
        .config_value("OIDC_AUDIENCE", AUDIENCE)
        .build()
        .await;
    let mut cells = 0_usize;
    let mut wrong: Vec<String> = Vec::new();
    for strict in [true, false] {
        app.stub.set_userinfo_mode(if strict {
            UserinfoMode::Strict
        } else {
            UserinfoMode::Lenient
        });
        for kind in KINDS {
            for (row_name, row) in ROWS {
                for route in ROUTES {
                    let email = format!("t{cells}@vezha.test");
                    let id = Uuid::new_v4();
                    sql(
                        &app,
                        &format!("DELETE FROM app_users WHERE email = '{email}'"),
                    )
                    .await;
                    if let Some(row) = row {
                        seed_row(&app, &email, id, row).await;
                    }
                    let token = app.stub.mint(&kind.spec(&email, id));
                    let (status, code) = status_of(&app, &route.path(), &token).await;
                    let got = observed(status, code);
                    let (want, flag_after) = model(kind, strict, row, route);
                    let stored = scalar(
                        &app,
                        &format!("SELECT is_admin::text FROM app_users WHERE email = '{email}'"),
                    )
                    .await
                    .map(|flag| flag == "true");
                    let label = format!(
                        "strict={strict} kind={kind:?} row={row_name} route={route:?}: \
                         got {got:?} want {want:?}; flag after {stored:?} want {flag_after:?}"
                    );
                    if got != want || stored != flag_after {
                        wrong.push(label);
                    }
                    cells += 1;
                }
            }
        }
    }
    eprintln!(
        "F1-TL decision table: {cells} cells, {} differ",
        wrong.len()
    );
    for line in &wrong {
        eprintln!("F1-TL DIFF {line}");
    }
    assert_eq!(cells, 2 * 7 * 8 * 5);
    assert!(
        wrong.is_empty(),
        "{} cells differ from the model",
        wrong.len()
    );
}

// ---------------------------------------------------------------------------
// the database down
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_with_the_database_down_an_unauthenticated_token_is_401_and_every_other_is_503() {
    let db = TestDb::create().await.expect("create the test database");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .config_value("OIDC_AUDIENCE", AUDIENCE)
        .build()
        .await;
    app.stub.set_userinfo_mode(UserinfoMode::Strict);
    // the people are known; one request each warms the key set
    let mut people = Vec::new();
    for (i, kind) in KINDS.iter().enumerate() {
        let email = format!("down{i}@vezha.test");
        let id = Uuid::new_v4();
        seed_row(
            &app,
            &email,
            id,
            Row {
                blocked: false,
                deleted: false,
                paused: false,
                admin: false,
            },
        )
        .await;
        people.push((*kind, app.stub.mint(&kind.spec(&email, id))));
    }
    for (kind, token) in &people {
        if kind.authenticates(true) {
            assert_eq!(status_of(&app, ME, token).await.0, StatusCode::OK);
        }
    }
    endpoint.cut();
    let mut noticed = false;
    for _ in 0..200 {
        let token = &people[0].1;
        if status_of(&app, ME, token).await.0 == StatusCode::SERVICE_UNAVAILABLE {
            noticed = true;
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    assert!(noticed, "the outage was never noticed");
    let mut seen_codes = std::collections::BTreeSet::new();
    for (kind, token) in &people {
        for route in [
            Route::Me,
            Route::Ordinary,
            Route::Admin,
            Route::ClusterScoped,
        ] {
            let (status, code) = status_of(&app, &route.path(), token).await;
            if kind.authenticates(true) {
                assert_eq!(
                    status,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{kind:?} {route:?}: {code:?}"
                );
                seen_codes.insert(code.unwrap_or_default());
            } else {
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{kind:?} {route:?}: the identity provider decides before any database access"
                );
            }
        }
    }
    eprintln!("F1-TL database down: the 503 codes seen: {seen_codes:?}");
}

// ---------------------------------------------------------------------------
// a production-sized pool
// ---------------------------------------------------------------------------

/// An app like `TestApp::builder().database(db).build()` whose business pool has `size`
/// connections (a test pool has 4; a business API has 10).
async fn app_with_pool(db: TestDb, size: usize) -> TestApp {
    let stub = OidcStub::start().await;
    let mut config = AppConfig::from_lookup(&|key: &str| match key {
        "OIDC_ISSUER_URL" => Some(stub.issuer().to_string()),
        "OIDC_CLIENT_ID" => Some(CLIENT_ID.to_string()),
        "KEYCLOAK_ADMIN" => Some("stub-admin".to_string()),
        "TRUSTED_PROXY_COUNT" => Some("1".to_string()),
        _ => None,
    })
    .expect("test app config");
    config.business_db_url = Some(db.url().to_string());
    let clock = MovableClock::new();
    let mut state = build_app_state_with_clock(
        config,
        PathBuf::from("."),
        grpc_modes::AgentHub::new(),
        clock.clone(),
    )
    .await
    .expect("build the real AppState");
    {
        let inner = Arc::get_mut(&mut state).expect("the state is not shared yet");
        let pool = inner.business_db.clone();
        inner.business_db = pool.with_max_size(size);
    }
    let router = build_router(state.clone(), false);
    TestApp {
        router,
        state,
        stub,
        clock,
        client_ip: next_client_ip(),
        db: Some(db),
        metrics_db: None,
    }
}

struct Latencies {
    ok: usize,
    errors: Vec<(StatusCode, Option<String>)>,
    ms: Vec<f64>,
}

impl Latencies {
    fn pct(&self, p: f64) -> f64 {
        let mut sorted = self.ms.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
        sorted[((sorted.len() as f64 - 1.0) * p).round() as usize]
    }
    fn line(&self, name: &str) -> String {
        format!(
            "{name}: n={} ok={} errors={} p50={:.0} ms p99={:.0} ms max={:.0} ms",
            self.ms.len(),
            self.ok,
            self.errors.len(),
            self.pct(0.5),
            self.pct(0.99),
            self.pct(1.0)
        )
    }
}

async fn concurrent_me(app: &Arc<TestApp>, tokens: &[String], count: usize) -> Latencies {
    let tasks: Vec<_> = (0..count)
        .map(|i| {
            let (app, token) = (app.clone(), tokens[i % tokens.len()].clone());
            tokio::spawn(async move {
                let begun = StdInstant::now();
                let answer = status_of(&app, ME, &token).await;
                (answer, begun.elapsed().as_secs_f64() * 1000.0)
            })
        })
        .collect();
    let mut out = Latencies {
        ok: 0,
        errors: Vec::new(),
        ms: Vec::new(),
    };
    for task in tasks {
        let (answer, ms) = task.await.unwrap();
        out.ms.push(ms);
        if answer.0 == StatusCode::OK {
            out.ok += 1;
        } else {
            out.errors.push(answer);
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_production_sized_pool_serves_200_requests_while_50_wait_for_the_identity_provider() {
    let db = TestDb::create().await.expect("create the test database");
    let app = Arc::new(app_with_pool(db, 10).await);
    assert_eq!(
        app.state.business_db.stats().max_size,
        10,
        "the pool of a business API"
    );
    const PEOPLE: usize = 40;
    let mut ids = Vec::new();
    let mut tokens = Vec::new();
    for i in 0..PEOPLE {
        let email = format!("pool{i}@vezha.test");
        let spec = TokenSpec::user(&email);
        let token = app.stub.mint(&spec);
        assert_eq!(status_of(&app, ME, &token).await.0, StatusCode::OK);
        ids.push((email, spec.sub.parse::<Uuid>().unwrap()));
        tokens.push(token);
    }
    // warm-up, then the baseline: 200 at once, nobody waiting for anybody
    let _ = concurrent_me(&app, &tokens, 200).await;
    let baseline = concurrent_me(&app, &tokens, 200).await;
    eprintln!(
        "F1-TL pool 10 {}",
        baseline.line("baseline 200 concurrent /me")
    );
    assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);

    // 50 requests whose key-set fetch never returns: tokens under a kid the cache does not hold
    // make each of them ask the identity provider (single flight); the stub parks every fetch
    app.stub.set_userinfo_mode(UserinfoMode::Lenient);
    let park = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let (park, entered) = (park.clone(), entered.clone());
        app.stub.on_jwks_request(move || {
            let (park, entered) = (park.clone(), entered.clone());
            async move {
                entered.add_permits(1);
                let _ = park.acquire().await.map(|permit| permit.forget());
            }
        });
    }
    let stalled: Vec<_> = (0..50)
        .map(|i| {
            let (email, id) = ids[i % PEOPLE].clone();
            let token = app
                .stub
                .mint(&TokenSpec::user(&email).sub(id).rogue_key_unknown_kid());
            let app = app.clone();
            tokio::spawn(async move { status_of(&app, ME, &token).await })
        })
        .collect();
    tokio::time::timeout(StdDuration::from_secs(30), entered.acquire())
        .await
        .expect("a fetch of the key set starts")
        .expect("semaphore")
        .forget();
    tokio::time::sleep(StdDuration::from_millis(500)).await;
    assert!(stalled.iter().all(|task| !task.is_finished()), "they wait");

    let during = concurrent_me(&app, &tokens, 200).await;
    eprintln!(
        "F1-TL pool 10 {}",
        during.line("200 concurrent /me, 50 stalled in the IdP fetch")
    );
    assert!(during.errors.is_empty(), "{:?}", during.errors);
    // the pool is entirely free for somebody else too
    let pool = app.state.business_db.clone();
    let held = tokio::time::timeout(StdDuration::from_secs(10), async {
        let mut held = Vec::new();
        for _ in 0..10 {
            held.push(pool.get().await.expect("a free connection"));
        }
        held
    })
    .await
    .expect(
        "every connection of the pool is free while 50 requests wait for the identity provider",
    );
    drop(held);
    assert!(
        stalled.iter().all(|task| !task.is_finished()),
        "still waiting"
    );

    park.add_permits(10_000);
    let mut served = 0;
    for task in stalled {
        let answer = task.await.unwrap();
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
        served += 1;
    }
    assert_eq!(served, 50);
    let after = concurrent_me(&app, &tokens, 200).await;
    eprintln!(
        "F1-TL pool 10 {}",
        after.line("after the release, 200 concurrent /me")
    );
    assert!(after.errors.is_empty());
}

// ---------------------------------------------------------------------------
// the residual of the identity model
// ---------------------------------------------------------------------------

/// The identity is the e-mail, not the `sub`: when an address is given to another person (a new
/// identity-provider account, a new `sub`), the new person's sign-in finds the row of the old holder
/// and is that account: its id, its memberships. Old behaviour (the lookup was by e-mail on the
/// base as well); recorded here so that a change of the identity model flips this test on purpose.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_residual_an_email_reassigned_to_a_new_sub_signs_in_as_the_old_account() {
    let app = TestApp::on_database().await;
    let old_holder = app.stub.mint(&TokenSpec::user("shared@vezha.test"));
    let (status, first) = app.request("GET", ME, Some(&old_holder)).await;
    assert_eq!(status, StatusCode::OK);
    let old_id = first["id"].as_str().unwrap().to_string();
    // another person (another `sub`) now holds the address at the identity provider
    let new_person = app.stub.mint(&TokenSpec::user("shared@vezha.test"));
    let (status, second) = app.request("GET", ME, Some(&new_person)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        second["id"].as_str().unwrap(),
        old_id,
        "the new person is the old account (pinned residual)"
    );
    assert_eq!(
        scalar(&app, "SELECT count(*)::text FROM app_users")
            .await
            .as_deref(),
        Some("1")
    );
}

/// L1 of the TL review (old behaviour, closed by the integrator): the admin-flag sync runs before
/// the standing check, so a token used to rewrite the `is_admin` of a DELETED row while the request
/// was refused with 403. The UPDATE now leaves a tombstone alone. A blocked row is NOT guarded (the
/// TL text asks for `deleted_at IS NULL` only): its flag still follows the identity provider's
/// decided verdict, so the demotion of a blocked admin is recorded, and the request is 403 either way.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_token_never_rewrites_the_admin_flag_of_a_deleted_row_and_the_request_is_still_refused()
 {
    let app = TestApp::on_database().await;
    let row = |blocked: bool, deleted: bool, admin: bool| Row {
        blocked,
        deleted,
        paused: false,
        admin,
    };
    let cases: [(&str, Row, Kind, &str, &str); 5] = [
        // a deleted plain row, an admin token: not promoted, 403 deleted
        (
            "del-plain@vezha.test",
            row(false, true, false),
            Kind::Admin,
            ERR_DELETED,
            "false",
        ),
        // a deleted admin row, a plain token: not demoted, 403 deleted
        (
            "del-admin@vezha.test",
            row(false, true, true),
            Kind::Plain,
            ERR_DELETED,
            "true",
        ),
        // blocked and deleted: the tombstone wins both ways
        (
            "del-blocked@vezha.test",
            row(true, true, true),
            Kind::Plain,
            ERR_DELETED,
            "true",
        ),
        // a blocked admin row, a plain token: the demotion IS recorded (pinned, not guarded)
        (
            "blocked-admin@vezha.test",
            row(true, false, true),
            Kind::Plain,
            ERR_BLOCKED,
            "false",
        ),
        // a blocked plain row, an admin token: the promotion is recorded too, the request refused
        (
            "blocked-plain@vezha.test",
            row(true, false, false),
            Kind::Admin,
            ERR_BLOCKED,
            "true",
        ),
    ];
    for (email, stored, kind, refusal, flag_after) in cases {
        let id = Uuid::new_v4();
        seed_row(&app, email, id, stored).await;
        let token = app.stub.mint(&kind.spec(email, id));
        for route in [ME, ADMIN_ROUTE] {
            let (status, code) = status_of(&app, route, &token).await;
            assert_eq!(
                (status, code.as_deref()),
                (StatusCode::FORBIDDEN, Some(refusal)),
                "{email} on {route}"
            );
        }
        let stored_flag = scalar(
            &app,
            &format!("SELECT is_admin::text FROM app_users WHERE email = '{email}'"),
        )
        .await;
        assert_eq!(stored_flag.as_deref(), Some(flag_after), "{email}");
    }
    // the control: a live row still follows the verified verdict, and the request is served
    let id = Uuid::new_v4();
    seed_row(&app, "live@vezha.test", id, row(false, false, false)).await;
    let token = app.stub.mint(&Kind::Admin.spec("live@vezha.test", id));
    assert_eq!(status_of(&app, ADMIN_ROUTE, &token).await.0, StatusCode::OK);
    let live_flag = scalar(
        &app,
        "SELECT is_admin::text FROM app_users WHERE email = 'live@vezha.test'",
    )
    .await;
    assert_eq!(live_flag.as_deref(), Some("true"));
}
