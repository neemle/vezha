//! VEZHA-29 S-RAW-11b QA (the independent round after the developer's S-RAW-11b): what the developer's F-8 tests did not reach, and the
//! first sign-in at the HTTP level beside the legacy tables.
//!
//! * every other call of the accounts and licences ports into a network black hole (`provision`, `set_admin_flag`, `legacy_by_email`,
//!   the acceptance's first read, and every unit and read of the licences port): cut at the client bound, an error, never an answer,
//!   the connection thrown away. The developer tested the lookup and one unit (`pause`); `provision` and the acceptance were listed as
//!   "not planted".
//! * a first sign-in of a person the legacy tables know, with the legacy table LOCKED: refused (not a 200), no account created, and
//!   never "provisioned as an ordinary user" (a legacy admin does not lose, and a stranger does not gain, anything by a failed read).
//!
//! Nothing here asserts a wall-clock threshold: the clock is moved, and every real wait is the net of a loop that ends on a condition.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_adapter_postgres::{PgAccounts, PgLicences, PgPool};
use vezha_application::accounts::Accounts;
use vezha_application::licences::{AssignLicence, IssueLicence, Licences, NewLicence};
use vezha_domain::datetime::{self, Day};
use vezha_domain::entities::User;

use crate::bootstrap::config::{account_pool_config, favorites_pool_config};
use crate::db_fault_harness::FaultyPostgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::pg_test_harness::TestDb;

async fn jump(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

async fn poll_until(what: &str, mut condition: impl FnMut() -> bool) {
    let net = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < net, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn pools(url: &str) -> (PgPool, PgPool) {
    let mut account = account_pool_config(url, 10).expect("the account class");
    account.reconnect_backoff = Duration::ZERO;
    let mut favourites = favorites_pool_config(url, 10).expect("the favourites class");
    favourites.reconnect_backoff = Duration::ZERO;
    (
        PgPool::build(&account).expect("the account pool"),
        PgPool::build(&favourites).expect("the favourites pool"),
    )
}

fn user(email: &str) -> User {
    User {
        id: Uuid::new_v4(),
        email: email.to_string(),
        password: "oidc:x".into(),
        name: "N".into(),
        is_admin: false,
        created_at: datetime::from_unix(1_798_761_600, 0).expect("an instant"),
        license_level: "Total".into(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".into(),
        blocked_at: None,
        deleted_at: None,
    }
}

fn shown<T, E: std::fmt::Display>(result: Result<T, E>) -> String {
    match result {
        Ok(_) => "ANSWERED".to_string(),
        Err(error) => error.to_string(),
    }
}

type Call = Box<
    dyn Fn(Arc<PgAccounts>, Arc<PgLicences>) -> Pin<Box<dyn Future<Output = String> + Send>>
        + Send
        + Sync,
>;

fn call<F, Fut>(f: F) -> Call
where
    F: Fn(Arc<PgAccounts>, Arc<PgLicences>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = String> + Send + 'static,
{
    Box::new(move |accounts, licences| Box::pin(f(accounts, licences)))
}

/// Every case, each in a task of its own: a case that fails does not hide the ones after it (the failures are named at the end).
async fn run_cases(cases: Vec<(&'static str, bool, bool, Call)>) {
    let mut failed: Vec<&'static str> = Vec::new();
    for (name, unit, on_account, make) in cases {
        let make = Arc::new(make);
        let outcome =
            tokio::spawn(async move { into_a_hole(name, unit, on_account, &make).await }).await;
        if outcome.is_err() {
            failed.push(name);
        }
    }
    assert!(
        failed.is_empty(),
        "calls that did not end at their bound as an error: {failed:?}"
    );
}

/// One call into a black hole: the hole opens after the pools are warm (a connection handed out a moment ago is inside its verify window, so
/// the call's own statement is the first to meet the hole), the clock is moved to one second before the bound and then past it.
async fn into_a_hole(name: &str, unit: bool, on_account_pool: bool, make: &Call) {
    let db = TestDb::create().await.expect("a test database");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let (account, favourites) = pools(endpoint.url());
    let bound = if on_account_pool {
        account.statement_bound()
    } else if unit {
        favourites.statement_bound() * 2
    } else {
        favourites.statement_bound()
    };
    let accounts = Arc::new(PgAccounts::new(account.clone(), favourites.clone()));
    let licences = Arc::new(PgLicences::new(favourites.clone()));
    // warm both pools
    accounts.by_id(Uuid::new_v4()).await.expect("warm account");
    licences
        .cancellation_state(Uuid::new_v4())
        .await
        .expect("warm favourites");
    // the legacy tables of the legacy case are not needed: an undefined table is `None` and the transaction is the first statement anyway
    endpoint.blackhole();
    let swallowed_before = endpoint.swallowed();
    let finished = Arc::new(AtomicBool::new(false));
    let answer: Arc<Mutex<Option<String>>> = Arc::default();
    let running = {
        let (accounts, licences, finished, answer) = (
            accounts.clone(),
            licences.clone(),
            finished.clone(),
            answer.clone(),
        );
        let future = make(accounts, licences);
        async move {
            let text = future.await;
            *answer.lock().unwrap() = Some(text);
            finished.store(true, Ordering::SeqCst);
        }
    };
    let driver = async {
        poll_until("the statement to be swallowed by the hole", || {
            endpoint.swallowed() > swallowed_before
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "{name}: a call that is not answered waits for its bound"
        );
        jump(bound - Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "{name}: a second before the bound the call still waits"
        );
        jump(Duration::from_secs(2)).await;
        poll_until("the call to end at its bound, the hole still up", || {
            finished.load(Ordering::SeqCst)
        })
        .await;
    };
    tokio::join!(running, driver);
    let answer = answer.lock().unwrap().clone().expect("an answer");
    assert!(
        !answer.starts_with("ANSWERED") && answer.contains("lost under the statement"),
        "{name}: a call that was cut is an error (never an answer): {answer}"
    );
    let (pool, other) = if on_account_pool {
        (&account, &favourites)
    } else {
        (&favourites, &account)
    };
    assert_eq!(
        pool.stats().size,
        0,
        "{name}: the connection of a call that was cut is thrown away, not given back"
    );
    let _ = other;
    // the network is back: the next call is served by a NEW connection
    endpoint.restore();
    let accepted = endpoint.accepted();
    // (the pool the call did not use still holds a connection the hole swallowed: it may cost ONE error, then it is served)
    let mut served_accounts = false;
    for _ in 0..3 {
        let attempt = tokio::time::timeout(
            Duration::from_secs(30),
            // (`by_email` and `log`, not the calls of the cases: a mutant of one of those must not fail the heal of every other case)
            accounts.by_email("heal@x.test"),
        )
        .await
        .expect("the account pool must not wait on a cut connection");
        if attempt.is_ok() {
            served_accounts = true;
            break;
        }
    }
    assert!(
        served_accounts,
        "{name}: the account pool is not served after the heal"
    );
    let mut served_licences = false;
    for _ in 0..3 {
        let attempt = tokio::time::timeout(
            Duration::from_secs(30),
            licences.log(Uuid::new_v4(), None, None),
        )
        .await
        .expect("the favourites pool must not wait on a cut connection");
        if attempt.is_ok() {
            served_licences = true;
            break;
        }
    }
    assert!(
        served_licences,
        "{name}: the favourites pool is not served after the heal"
    );
    assert!(endpoint.accepted() > accepted, "{name}: on new connections");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_every_call_of_the_accounts_port_into_a_black_hole_ends_at_its_bound() {
    let cases: Vec<(&str, bool, bool, Call)> = vec![
        (
            "by_email",
            false,
            true,
            call(|a, _| async move { shown(a.by_email("hole@x.test").await) }),
        ),
        (
            "by_id",
            false,
            true,
            call(|a, _| async move { shown(a.by_id(Uuid::new_v4()).await) }),
        ),
        (
            "legacy_by_email",
            false,
            false,
            call(|a, _| async move { shown(a.legacy_by_email("hole@x.test").await) }),
        ),
        (
            "set_admin_flag",
            false,
            false,
            call(|a, _| async move { shown(a.set_admin_flag(Uuid::new_v4(), true).await) }),
        ),
        (
            "provision",
            false,
            false,
            call(|a, _| async move {
                shown(
                    a.provision(&user(&format!("{}@hole.test", Uuid::new_v4())))
                        .await
                        .map_err(|e| e.error),
                )
            }),
        ),
        (
            "accept_invitations (the first read, on the account pool)",
            false,
            true,
            call(|a, _| async move {
                shown(
                    a.accept_invitations(Uuid::new_v4(), "hole@x.test")
                        .await
                        .map_err(|e| {
                            format!(
                                "accept failed: sqlstate {:?} (lost under the statement)",
                                e.sqlstate
                            )
                        }),
                )
            }),
        ),
    ];
    run_cases(cases).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_every_call_of_the_licences_port_into_a_black_hole_ends_at_its_bound() {
    let today: Day = Day::from_date(
        time::Date::from_calendar_date(2030, time::Month::January, 1).expect("a date"),
    )
    .expect("a supported day");
    let cases: Vec<(&str, bool, Call)> = vec![
        (
            "create",
            true,
            call(move |_, l| async move {
                shown(
                    l.create(&NewLicence {
                        customer: Uuid::new_v4(),
                        level: "Total".into(),
                        start: Some(today),
                        duration_months: 1,
                        created_by: Uuid::new_v4(),
                        id: Uuid::new_v4(),
                    })
                    .await,
                )
            }),
        ),
        (
            "unpause",
            true,
            call(|_, l| async move { shown(l.unpause(Uuid::new_v4()).await) }),
        ),
        (
            "cancel",
            true,
            call(|_, l| async move { shown(l.cancel(Uuid::new_v4(), "r", None).await) }),
        ),
        (
            "delete",
            true,
            call(|_, l| async move { shown(l.delete(Uuid::new_v4()).await) }),
        ),
        (
            "issue",
            true,
            call(move |_, l| async move {
                shown(
                    l.issue(&IssueLicence {
                        server_id: Uuid::new_v4(),
                        licence_id: Uuid::new_v4(),
                        customer: Uuid::new_v4(),
                        level: "Total".to_string(),
                        start: today,
                        duration_months: 1,
                        end: today,
                        admin: Uuid::new_v4(),
                        assignment_id: Uuid::new_v4(),
                        ip: None,
                    })
                    .await,
                )
            }),
        ),
        (
            "assign",
            true,
            call(|_, l| async move {
                shown(
                    l.assign(&AssignLicence {
                        server_id: Uuid::new_v4(),
                        licence_id: Uuid::new_v4(),
                        assignment_id: Uuid::new_v4(),
                        caller: Uuid::new_v4(),
                        ip: None,
                    })
                    .await,
                )
            }),
        ),
        (
            "assignments",
            false,
            call(|_, l| async move { shown(l.assignments(Uuid::new_v4()).await) }),
        ),
        (
            "log",
            false,
            call(|_, l| async move { shown(l.log(Uuid::new_v4(), None, None).await) }),
        ),
        (
            "cancellation_state",
            false,
            call(|_, l| async move { shown(l.cancellation_state(Uuid::new_v4()).await) }),
        ),
    ];
    run_cases(
        cases
            .into_iter()
            .map(|(name, unit, make)| (name, unit, false, make))
            .collect(),
    )
    .await;
}

const LEGACY_TABLES: &str = "\
    CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
    CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
    INSERT INTO customers VALUES ('00000000-0000-4000-8000-000000000001', 'Level360', NULL, false); \
    INSERT INTO users VALUES ('00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-8000-000000000001', 'legacy.admin@qb.test', 'h', 'Legacy Admin', true, now()), \
                             ('00000000-0000-4000-8000-0000000000a2', '00000000-0000-4000-8000-000000000001', 'legacy.admin2@qb.test', 'h', 'Legacy Admin Two', true, now())";

fn me(token: &str) -> TestRequest {
    TestRequest::new("GET", "/api/auth/me")
        .bearer(token)
        .client_ip(&next_client_ip())
}

/// A first sign-in of a legacy platform administrator: with the legacy table readable the account is the legacy row's (administrator);
/// with it LOCKED the request is refused and nothing is created (a read that failed is never "no such user", which would provision an
/// ordinary account and lose the legacy row's data). Also: a person the legacy tables do not know signs in as an ordinary user beside
/// readable legacy tables, and is refused with them locked (the old code waited at the lock and failed too).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_first_sign_in_beside_a_locked_legacy_table_is_refused_and_creates_nothing() {
    let db = TestDb::create().await.expect("a test database");
    let probe = crate::connect_postgres(db.url(), "qb-probe")
        .await
        .expect("probe");
    let app = TestApp::with_database(db).await;
    // the legacy tables appear AFTER the start: the start-up import copies the legacy users once, and a person it copied is no first
    // sign-in (the first version of this test created them before the start and met no legacy read at all)
    probe.batch_execute(LEGACY_TABLES).await.expect("legacy");

    // control 1: the legacy administrator, the legacy tables readable: 200, the account is an administrator
    let token = app.stub.mint(&TokenSpec::user("legacy.admin@qb.test"));
    let r = app.fetch(me(&token)).await;
    assert_eq!(r.status.as_u16(), 200, "control: {r:?}");
    // (the administrator flag is the token's, synced by the very next lookup of the same request: the legacy row's data that survives is
    // the NAME, which tells an account the legacy tables made from one provisioned from the token)
    let name: String = probe
        .query_one(
            "SELECT name FROM app_users WHERE email = 'legacy.admin@qb.test'",
            &[],
        )
        .await
        .expect("the account")
        .get(0);
    assert_eq!(
        name, "Legacy Admin",
        "control: the account is the legacy row's"
    );

    // control 2: a stranger, the legacy tables readable: 200, an ordinary account
    let token = app.stub.mint(&TokenSpec::user("stranger@qb.test"));
    let r = app.fetch(me(&token)).await;
    assert_eq!(r.status.as_u16(), 200, "control: {r:?}");
    let admin: bool = probe
        .query_one(
            "SELECT is_admin FROM app_users WHERE email = 'stranger@qb.test'",
            &[],
        )
        .await
        .expect("the account")
        .get(0);
    assert!(!admin, "a stranger is an ordinary account");

    // the legacy table locked: the legacy read waits for its lock and is cut by the server
    probe
        .batch_execute("BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let mut refused = Vec::new();
    for email in ["legacy.admin2@qb.test", "newcomer@qb.test"] {
        let token = app.stub.mint(&TokenSpec::user(email));
        let r = app.fetch(me(&token)).await;
        refused.push((email, r.status.as_u16()));
    }
    probe.batch_execute("ROLLBACK").await.expect("unlock");
    for (email, status) in &refused {
        assert!(
            *status >= 500,
            "{email}: a first sign-in beside a locked legacy table answered {status}, not a refusal"
        );
        let rows: i64 = probe
            .query_one("SELECT count(*) FROM app_users WHERE email = $1", &[email])
            .await
            .expect("count")
            .get(0);
        assert_eq!(
            rows, 0,
            "{email}: an account was created by a refused sign-in"
        );
    }
    eprintln!("QB-HTTP first sign-ins beside a locked legacy table: {refused:?}");

    // and once the lock is gone the same person signs in (the failure left nothing behind)
    let token = app.stub.mint(&TokenSpec::user("legacy.admin2@qb.test"));
    let r = app.fetch(me(&token)).await;
    assert_eq!(r.status.as_u16(), 200, "after the unlock: {r:?}");
    let name: String = probe
        .query_one(
            "SELECT name FROM app_users WHERE email = 'legacy.admin2@qb.test'",
            &[],
        )
        .await
        .expect("the account")
        .get(0);
    assert_eq!(name, "Legacy Admin Two");
}

/// Plain tier: the lab seam of the account class (`SRAW11B_LAB_ACCOUNT_POOL`) is read ONLY in a test build. It is a runtime `cfg!(test)`, not a
/// `#[cfg(test)]` item (`sraw2c_tests` reads the production half of the file up to the first such attribute), so a change of the guard to a
/// condition that holds in production (`if true`) compiled, passed every test and let an environment variable of the operator resize the
/// class the budget pins at eight. The variable's name may appear only inside the branch that `cfg!(test)` guards.
#[test]
fn the_lab_seam_of_the_account_class_is_read_only_under_cfg_test() {
    let config = include_str!("bootstrap/config.rs").replace("\r\n", "\n");
    let start = config
        .find("fn account_class_size()")
        .expect("the size of the account class");
    let body = &config[start..];
    let body = &body[..body.find("\n}\n").expect("the end of the function")];
    let guard = body
        .find("if cfg!(test) {")
        .expect("the seam is under `if cfg!(test)`");
    let name = body
        .find("SRAW11B_LAB_ACCOUNT_POOL")
        .expect("the seam reads its variable");
    assert!(
        guard < name,
        "the variable of the lab seam is read outside the `cfg!(test)` branch"
    );
    let outside = &body[body.find("} else {").expect("the production branch")..];
    assert!(
        outside.contains("ACCOUNT_POOL_MAX_SIZE") && !outside.contains("env::var"),
        "the production branch is the constant and reads no environment"
    );
    // and nothing else of the file reads the variable
    assert_eq!(
        config.matches("SRAW11B_LAB_ACCOUNT_POOL").count(),
        2,
        "the doc and the seam: no other reader of the variable"
    );
}
