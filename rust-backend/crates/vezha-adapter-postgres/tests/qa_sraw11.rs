//! VEZHA-29 S-RAW-11 QA: the adversarial tier of the accounts and licences adapters, written by the QA role (not the developer) against
//! the REAL adapters on a database of their own. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! * **a session killed at EVERY statement of EVERY unit** (a planted trigger terminates the backend that runs it): the call answers an
//!   error, never an answer, the database is exactly as it was (a digest of the licences, the assignments, the audit rows, the
//!   servers' ingest mode; the accounts, the memberships, the invitations), and the pool serves the next call. The same with the
//!   session killed at COMMIT (a deferred constraint trigger): the two autocommit writes of the accounts port (`provision`,
//!   `set_admin_flag`) and every transactional unit.
//! * **exact counts under 200 callers** (issues, attaches, cancels, trial attaches), and N first sign-ins of one person with the same
//!   subject and with different subjects.
//! * **the advisory keys by the catalogue**: the lock a unit waits for is, in `pg_locks`, the very (classid, objid, objsubid) the OLD
//!   statement text takes.
//! * **the licence day** at the zones of the real world (a DST zone, a half-hour zone, the date line both ways), judged against a probe
//!   that asks the zone by name and never uses the adapter's own mechanism.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::accounts_db::RealAccountFixture;
use common::favorites_db::FavoritesDb;
use common::licences_db::RealLicenceFixture;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{PgAccounts, PgLicences};
use vezha_application::accounts::Accounts;
use vezha_application::licences::{
    AssignLicence, AssignOutcome, CancelOutcome, IssueLicence, IssueOutcome, Licences, NewLicence,
};
use vezha_application::testing::{
    AccountFixture, AccountSpec, LicenceFixture, LifecycleLicenceSpec, day_after,
};
use vezha_domain::datetime::{self, Day};
use vezha_domain::entities::User;

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    v: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect("probe");
    rows.into_iter().next().map(|r| r.v).unwrap_or_default()
}

async fn plant(db: &FavoritesDb, sql: &str) {
    let mut probe = db.connection().await;
    probe.batch_execute(sql).await.expect("plant");
}

async fn set_zone(db: &FavoritesDb, zone: &str) {
    plant(
        db,
        &format!(
            "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET timezone TO %L', current_database(), '{zone}'); END $$;"
        ),
    )
    .await;
}

/// A digest of everything a licence unit may write.
const LICENCE_DIGEST: &str = "SELECT md5( \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM licenses t), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM server_license_assignments t), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM audit_log t), '') || '#' || \
    coalesce((SELECT string_agg(id::text || ingest_mode, '|' ORDER BY id) FROM servers), '')) AS v";

/// A digest of everything an account unit may write.
const ACCOUNT_DIGEST: &str = "SELECT md5( \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM app_users t), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM cluster_members t), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM cluster_invitations t), '')) AS v";

/// The killer: a trigger function that terminates the backend that runs it and then waits for the signal to be taken (the statement
/// can never complete, whatever the signal's latency).
const KILLER: &str = "CREATE OR REPLACE FUNCTION qa_kill() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(5); RETURN COALESCE(NEW, OLD); END $$;";

async fn arm(db: &FavoritesDb, table: &str, when: &str) {
    // `when`: "BEFORE INSERT", "BEFORE UPDATE", "BEFORE DELETE", or "COMMIT" (a deferred constraint trigger: the kill is at COMMIT)
    let sql = if when == "COMMIT" {
        format!(
            "DROP TRIGGER IF EXISTS qa_kill_t ON {table}; \
             CREATE CONSTRAINT TRIGGER qa_kill_t AFTER INSERT OR UPDATE OR DELETE ON {table} DEFERRABLE INITIALLY DEFERRED \
             FOR EACH ROW EXECUTE FUNCTION qa_kill();"
        )
    } else {
        format!(
            "DROP TRIGGER IF EXISTS qa_kill_t ON {table}; \
             CREATE TRIGGER qa_kill_t {when} ON {table} FOR EACH ROW EXECUTE FUNCTION qa_kill();"
        )
    };
    plant(db, &sql).await;
}

async fn disarm(db: &FavoritesDb, table: &str) {
    plant(db, &format!("DROP TRIGGER IF EXISTS qa_kill_t ON {table};")).await;
}

fn licences_world(db: &FavoritesDb, pool: usize) -> Arc<PgLicences> {
    Arc::new(PgLicences::new(db.pool(pool)))
}

fn issue_request(server: Uuid, customer: Uuid, admin: Uuid, start: Day, end: Day) -> IssueLicence {
    IssueLicence {
        server_id: server,
        licence_id: Uuid::new_v4(),
        customer,
        level: "Total".to_string(),
        start,
        duration_months: 1,
        end,
        admin,
        assignment_id: Uuid::new_v4(),
        ip: None,
    }
}

fn attach(server: Uuid, licence: Uuid, caller: Uuid) -> AssignLicence {
    AssignLicence {
        server_id: server,
        licence_id: licence,
        assignment_id: Uuid::new_v4(),
        caller,
        ip: None,
    }
}

async fn open_assignments(fx: &RealLicenceFixture, server: Uuid) -> usize {
    fx.held(server)
        .await
        .iter()
        .filter(|r| r.deactivated.is_none())
        .count()
}

/// Which unit, which table, which event.
#[derive(Clone, Copy, Debug)]
enum Unit {
    Create,
    Pause,
    Unpause,
    Cancel,
    Delete,
    Issue,
    Assign,
}

/// (unit, table, event, the unit MUST touch it). A unit that does not write a table can finish: the pair is then only a control.
const KILLS: &[(Unit, &str, &str, bool)] = &[
    (Unit::Create, "licenses", "BEFORE INSERT", true),
    (Unit::Pause, "licenses", "BEFORE UPDATE", true),
    (Unit::Unpause, "licenses", "BEFORE UPDATE", true),
    (Unit::Cancel, "licenses", "BEFORE UPDATE", true),
    (
        Unit::Cancel,
        "server_license_assignments",
        "BEFORE UPDATE",
        true,
    ),
    (Unit::Delete, "licenses", "BEFORE UPDATE", true),
    (
        Unit::Delete,
        "server_license_assignments",
        "BEFORE UPDATE",
        true,
    ),
    (Unit::Issue, "servers", "BEFORE UPDATE", true),
    (
        Unit::Issue,
        "server_license_assignments",
        "BEFORE UPDATE",
        true,
    ),
    (Unit::Issue, "licenses", "BEFORE INSERT", true),
    (
        Unit::Issue,
        "server_license_assignments",
        "BEFORE INSERT",
        true,
    ),
    (Unit::Issue, "audit_log", "BEFORE INSERT", true),
    (
        Unit::Assign,
        "server_license_assignments",
        "BEFORE INSERT",
        true,
    ),
    (
        Unit::Assign,
        "server_license_assignments",
        "BEFORE UPDATE",
        true,
    ),
    (Unit::Assign, "audit_log", "BEFORE INSERT", true),
    // a session killed at COMMIT, every unit: the deferred constraint trigger fires after the last statement
    (Unit::Create, "licenses", "COMMIT", true),
    (Unit::Pause, "licenses", "COMMIT", true),
    (Unit::Unpause, "licenses", "COMMIT", true),
    (Unit::Cancel, "licenses", "COMMIT", true),
    (Unit::Delete, "licenses", "COMMIT", true),
    (Unit::Issue, "audit_log", "COMMIT", true),
    (Unit::Assign, "audit_log", "COMMIT", true),
    (Unit::Issue, "servers", "COMMIT", true),
    (Unit::Assign, "server_license_assignments", "COMMIT", true),
];

/// A session killed under every statement of every licence unit: an error, never an answer, nothing changed, the pool recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_session_killed_at_any_statement_of_a_licence_unit_is_an_error_and_changes_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let store = licences_world(&db, 4);
    let fx = RealLicenceFixture::connect(db.url()).await;
    plant(&db, KILLER).await;
    let mut probe = db.connection().await;
    for (unit, table, when, must) in KILLS {
        let (before, after, outcome) = {
            // seed
            let (admin, customer) = (fx.account().await, fx.account().await);
            let server = fx.server().await;
            let held = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
            fx.assignment(server.server, held, -1, None).await;
            let target = match unit {
                Unit::Unpause => {
                    let mut spec = LifecycleLicenceSpec::in_force(customer);
                    spec.paused = true;
                    fx.licence(spec).await
                }
                _ => fx.licence(LifecycleLicenceSpec::in_force(customer)).await,
            };
            let today = fx.today().await;
            let before = text(&mut probe, LICENCE_DIGEST).await;
            arm(&db, table, when).await;
            let outcome: Result<(), String> = match unit {
                Unit::Create => store
                    .create(&NewLicence {
                        customer,
                        level: "Total".into(),
                        start: Some(today),
                        duration_months: 1,
                        created_by: admin,
                        id: Uuid::new_v4(),
                    })
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                Unit::Pause => store
                    .pause(target, "qa")
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                Unit::Unpause => store
                    .unpause(target)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                Unit::Cancel => store
                    .cancel(held, "qa", None)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                Unit::Delete => store
                    .delete(held)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                Unit::Issue => store
                    .issue(&issue_request(
                        server.server,
                        customer,
                        admin,
                        today,
                        day_after(today, 30),
                    ))
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                Unit::Assign => store
                    .assign(&attach(server.server, target, admin))
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
            };
            disarm(&db, table).await;
            let after = text(&mut probe, LICENCE_DIGEST).await;
            (before, after, outcome)
        };
        if *must {
            assert!(
                outcome.is_err(),
                "{unit:?} with the session killed at {when} on {table}: ANSWERED instead of failing (a fail-open)"
            );
            assert_eq!(
                before, after,
                "{unit:?} killed at {when} on {table}: the database changed although the call failed"
            );
            // VEZHA-29 S-RAW-11b (F-6 of the S-RAW-11 QA, 701.1: an assertion ADDED, none relaxed): the step a failure is reported at is the
            // step that ran. A session killed under a statement used to read as a failed COMMIT (24 of 24 of this matrix: diesel-async
            // answers a failed closure with the ROLLBACK's error when the rollback cannot run on a dead connection, and the closure's
            // error was lost); only the kill AT commit is a commit.
            let message = outcome.as_ref().expect_err("an error");
            if *when == "COMMIT" {
                assert!(
                    message.starts_with("Commit:"),
                    "{unit:?} killed at COMMIT: the step is the commit: {message}"
                );
            } else {
                let name = format!("{unit:?}");
                let expected = match (name.as_str(), *table) {
                    (_, "audit_log") => "Audit:",
                    ("Create" | "Pause" | "Unpause", _) => "Write:",
                    ("Cancel" | "Delete" | "Issue" | "Assign", "server_license_assignments")
                        if *when == "BEFORE UPDATE" =>
                    {
                        "Release:"
                    }
                    _ => "",
                };
                assert!(
                    !message.starts_with("Commit:") && !message.starts_with("Begin:"),
                    "{unit:?} killed at {when} on {table}: reported at the wrong step: {message}"
                );
                assert!(
                    message.starts_with(expected),
                    "{unit:?} killed at {when} on {table}: the step is {expected}: {message}"
                );
            }
        }
        // the pool recovers: the next call is served (a dead connection may cost one error, never more than the pool's size)
        let mut served = false;
        for _ in 0..8 {
            if store.assignments(Uuid::new_v4()).await.is_ok() {
                served = true;
                break;
            }
        }
        assert!(
            served,
            "{unit:?} killed at {when} on {table}: the pool did not recover"
        );
        eprintln!("killed: {unit:?} {table} {when}: {outcome:?}");
    }
}

/// The two autocommit writes, the acceptance and the lookups of the accounts port, with the session killed at each statement and at COMMIT.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_session_killed_at_any_statement_of_an_account_call_is_an_error_and_changes_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgAccounts::new(db.pool(4), db.pool(4)));
    let fx = RealAccountFixture::connect(db.url()).await;
    plant(&db, KILLER).await;
    let mut probe = db.connection().await;
    let new_user = |email: &str| User {
        id: Uuid::new_v4(),
        email: email.to_string(),
        password: "oidc:x".into(),
        name: "N".into(),
        is_admin: false,
        created_at: vezha_domain::datetime::from_unix(1_798_761_600, 0).expect("an instant"),
        license_level: "Total".into(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".into(),
        blocked_at: None,
        deleted_at: None,
    };
    // provision: the INSERT, the ON CONFLICT update, and COMMIT
    for (when, existing) in [
        ("BEFORE INSERT", false),
        ("BEFORE UPDATE", true),
        ("COMMIT", false),
        ("COMMIT", true),
    ] {
        let email = format!("{}@kill.test", Uuid::new_v4());
        if existing {
            fx.account(AccountSpec::live(&email)).await;
        }
        let before = text(&mut probe, ACCOUNT_DIGEST).await;
        arm(&db, "app_users", when).await;
        let outcome = store.provision(&new_user(&email)).await;
        disarm(&db, "app_users").await;
        let after = text(&mut probe, ACCOUNT_DIGEST).await;
        assert!(
            outcome.is_err(),
            "provision killed at {when} (existing {existing}): ANSWERED instead of failing"
        );
        assert_eq!(before, after, "provision killed at {when}: state changed");
        for _ in 0..8 {
            if store.by_email("nobody@kill.test").await.is_ok() {
                break;
            }
        }
    }
    // the admin flag: UPDATE, COMMIT
    for when in ["BEFORE UPDATE", "COMMIT"] {
        let id = fx
            .account(AccountSpec::live(&format!("{}@flag.test", Uuid::new_v4())))
            .await;
        let before = text(&mut probe, ACCOUNT_DIGEST).await;
        arm(&db, "app_users", when).await;
        let outcome = store.set_admin_flag(id, true).await;
        disarm(&db, "app_users").await;
        let after = text(&mut probe, ACCOUNT_DIGEST).await;
        assert!(
            outcome.is_err(),
            "set_admin_flag killed at {when}: ANSWERED instead of failing"
        );
        assert_eq!(
            before, after,
            "set_admin_flag killed at {when}: state changed"
        );
        let stored = fx.stored(id).await.expect("the account");
        assert!(!stored.is_admin, "the flag was written by a killed call");
        for _ in 0..8 {
            if store.by_id(id).await.is_ok() {
                break;
            }
        }
    }
    // the acceptance: the membership insert, the invitation delete, COMMIT
    for (table, when) in [
        ("cluster_members", "BEFORE INSERT"),
        ("cluster_invitations", "BEFORE DELETE"),
        ("cluster_members", "COMMIT"),
        ("cluster_invitations", "COMMIT"),
    ] {
        let email = format!("{}@inv.test", Uuid::new_v4());
        let user = fx.account(AccountSpec::live(&email)).await;
        let cluster = fx.cluster().await;
        fx.invite(cluster, &email, "Admin").await;
        let before = text(&mut probe, ACCOUNT_DIGEST).await;
        arm(&db, table, when).await;
        let outcome = store.accept_invitations(user, &email).await;
        disarm(&db, table).await;
        let after = text(&mut probe, ACCOUNT_DIGEST).await;
        assert!(
            outcome.is_err(),
            "accept_invitations killed at {when} on {table}: ANSWERED instead of failing"
        );
        assert_eq!(
            before, after,
            "accept killed at {when} on {table}: state changed"
        );
        assert!(fx.roles_of(user).await.is_empty(), "a membership leaked");
        assert_eq!(
            fx.pending_of(&email.to_lowercase()).await.len(),
            1,
            "an invitation was consumed by a killed call"
        );
        // and it is still acceptable afterwards
        let mut granted = None;
        for _ in 0..8 {
            if let Ok(g) = store.accept_invitations(user, &email).await {
                granted = Some(g);
                break;
            }
        }
        assert_eq!(granted.expect("recovers").len(), 1);
    }
    // the lookups: killed at the statement; every answer is the true row or an error
    let id = fx.account(AccountSpec::live("lookup@kill.test")).await;
    for round in 0..40u64 {
        let killer = {
            let mut k = db.connection().await;
            tokio::spawn(async move {
                // staggered kills: 1 ms apart from the call, drifting with the round
                tokio::time::sleep(Duration::from_micros(200 * round)).await;
                let _ = k
                    .batch_execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                         WHERE datname = current_database() AND pid <> pg_backend_pid() AND application_name = ''",
                    )
                    .await;
            })
        };
        for _ in 0..6 {
            match store.by_email("lookup@kill.test").await {
                Ok(Some(row)) => assert_eq!(row.id, id),
                Ok(None) => panic!("a killed lookup answered 'no such user'"),
                Err(_) => {}
            }
            match store.by_id(id).await {
                Ok(Some(row)) => assert_eq!(row.id, id),
                Ok(None) => panic!("a killed lookup by id answered 'no such user'"),
                Err(_) => {}
            }
        }
        killer.await.unwrap();
    }
}

/// 200 callers: the counts are exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_two_hundred_callers_leave_exact_counts() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let store = {
        let mut config = db.config(12);
        config.acquire_timeout = Duration::from_secs(120);
        config.connect_timeout = Duration::from_secs(120);
        Arc::new(PgLicences::new(
            vezha_adapter_postgres::PgPool::build(&config).expect("a pool"),
        ))
    };
    let fx = Arc::new(RealLicenceFixture::connect(db.url()).await);
    let today = fx.today().await;
    let t0 = std::time::Instant::now();
    let (admin, customer) = (fx.account().await, fx.account().await);

    // 200 issues on 5 servers: exactly one open assignment per server, 200 licences, 200 audit rows
    let servers: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..5 {
            v.push(fx.server().await);
        }
        v
    };
    let mut tasks = Vec::new();
    for n in 0..200usize {
        let store = store.clone();
        let server = servers[n % 5].server;
        tasks.push(tokio::spawn(async move {
            store
                .issue(&issue_request(
                    server,
                    customer,
                    admin,
                    today,
                    day_after(today, 30),
                ))
                .await
        }));
    }
    let mut issued = 0;
    for t in tasks {
        match t.await.unwrap().expect("an issue is served") {
            IssueOutcome::Issued(_) => issued += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(issued, 200);
    for s in &servers {
        assert_eq!(
            open_assignments(&fx, s.server).await,
            1,
            "one open per server"
        );
    }
    let mut probe = db.connection().await;
    assert_eq!(
        text(
            &mut probe,
            "SELECT count(*)::text AS v FROM audit_log WHERE action = 'LicenseIssue'"
        )
        .await,
        "200"
    );
    assert_eq!(
        text(&mut probe, "SELECT count(*)::text AS v FROM licenses WHERE customer_id = (SELECT customer_id FROM licenses LIMIT 1)").await,
        "200"
    );

    // 200 attaches of 20 licences to ONE server: one open assignment at the end (every licence is in force)
    let server = fx.server().await;
    let mut licences = Vec::new();
    for _ in 0..20 {
        licences.push(fx.licence(LifecycleLicenceSpec::in_force(customer)).await);
    }
    let mut tasks = Vec::new();
    for n in 0..200usize {
        let store = store.clone();
        let licence = licences[n % 20];
        tasks.push(tokio::spawn(async move {
            store.assign(&attach(server.server, licence, admin)).await
        }));
    }
    for t in tasks {
        assert!(matches!(
            t.await
                .unwrap()
                .unwrap_or_else(|e| panic!("an attach is served: {e:?} after {:?}", t0.elapsed())),
            AssignOutcome::Assigned(_)
        ));
    }
    assert_eq!(open_assignments(&fx, server.server).await, 1);

    // 200 cancels of one licence: one winner, 199 already cancelled; the assignments are released once
    let victim = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    let holder = fx.server().await;
    fx.assignment(holder.server, victim, -1, None).await;
    let mut tasks = Vec::new();
    for _ in 0..200 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store.cancel(victim, "qa", Some("c")).await
        }));
    }
    let (mut won, mut again) = (0, 0);
    for t in tasks {
        match t.await.unwrap().expect("a cancel is served") {
            CancelOutcome::Cancelled(_) => won += 1,
            CancelOutcome::AlreadyCancelled => again += 1,
            CancelOutcome::NotFound => panic!("not found"),
        }
    }
    assert_eq!((won, again), (1, 199));
    assert_eq!(open_assignments(&fx, holder.server).await, 0);

    // 200 attaches of ONE trial to 200 servers: exactly ONE server holds it
    let mut trial = LifecycleLicenceSpec::in_force(customer);
    trial.trial = true;
    let trial = fx.licence(trial).await;
    let mut many = Vec::new();
    for _ in 0..200 {
        many.push(fx.server().await);
    }
    let mut tasks = Vec::new();
    for s in &many {
        let store = store.clone();
        let server = s.server;
        tasks.push(tokio::spawn(async move {
            store.assign(&attach(server, trial, admin)).await
        }));
    }
    let mut bound = 0;
    for t in tasks {
        if matches!(
            t.await.unwrap().expect("served"),
            AssignOutcome::Assigned(_)
        ) {
            bound += 1;
        }
    }
    assert_eq!(bound, 1, "a trial binds to exactly one server");
    assert_eq!(
        text(&mut probe, &format!("SELECT count(*)::text AS v FROM server_license_assignments WHERE license_id = '{trial}' AND deactivated_at IS NULL")).await,
        "1"
    );
}

/// N first sign-ins: of one subject (one id), and of N subjects with ONE e-mail (N ids): one row either way, every caller served.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_first_sign_ins_store_one_account_for_one_email() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let store = Arc::new(PgAccounts::new(db.pool(4), db.pool(8)));
    let mk = |id: Uuid, email: &str| User {
        id,
        email: email.to_string(),
        password: "oidc:x".into(),
        name: "N".into(),
        is_admin: false,
        created_at: vezha_domain::datetime::from_unix(1_798_761_600, 0).expect("an instant"),
        license_level: "Total".into(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".into(),
        blocked_at: None,
        deleted_at: None,
    };
    let same = Uuid::new_v4();
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store.provision(&mk(same, "one-subject@race.test")).await
        }));
    }
    for t in tasks {
        let row = t.await.unwrap().expect("served").expect("a row");
        assert_eq!(row.id, same);
    }
    // N subjects, one e-mail: the unique index on `email` decides; every caller is served the SAME account
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .provision(&mk(Uuid::new_v4(), "many-subjects@race.test"))
                .await
        }));
    }
    let mut ids = std::collections::BTreeSet::new();
    for t in tasks {
        let row = t.await.unwrap().expect("served").expect("a row");
        ids.insert(row.id);
    }
    assert_eq!(
        ids.len(),
        1,
        "every caller got the one stored account: {ids:?}"
    );
    let mut probe = db.connection().await;
    assert_eq!(
        text(&mut probe, "SELECT count(*)::text AS v FROM app_users WHERE email IN ('one-subject@race.test','many-subjects@race.test')").await,
        "2"
    );
}

/// The advisory key as the catalogue shows it: what a unit waits for is the (classid, objid, objsubid) the OLD statement text takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_advisory_keys_are_the_old_statements_keys_in_pg_locks() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let store = licences_world(&db, 6);
    let fx = RealLicenceFixture::connect(db.url()).await;
    let today = fx.today().await;
    let (admin, customer) = (fx.account().await, fx.account().await);
    let server = fx.server().await;
    let licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    let mut probe = db.connection().await;
    for (family, id, unit) in [
        ("license-server", server.server, "issue"),
        ("license-server", server.server, "assign"),
        ("license", licence, "pause"),
        ("license", licence, "cancel"),
        ("license", licence, "delete"),
        ("license", licence, "unpause"),
    ] {
        let mut holder = db.connection().await;
        holder.batch_execute("BEGIN").await.unwrap();
        // the OLD text, verbatim
        holder
            .batch_execute(&format!(
                "SELECT pg_advisory_xact_lock(hashtextextended('vezha:{family}:' || '{id}'::uuid::text, 0))"
            ))
            .await
            .unwrap();
        let held = text(
            &mut holder,
            "SELECT classid::text || '/' || objid::text || '/' || objsubid::text AS v FROM pg_locks \
             WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND granted",
        )
        .await;
        let call = {
            let store = store.clone();
            tokio::spawn(async move {
                match unit {
                    "issue" => store
                        .issue(&issue_request(
                            server.server,
                            customer,
                            admin,
                            today,
                            day_after(today, 30),
                        ))
                        .await
                        .map(|_| ()),
                    "assign" => store
                        .assign(&attach(server.server, licence, admin))
                        .await
                        .map(|_| ()),
                    "pause" => store.pause(licence, "x").await.map(|_| ()),
                    "unpause" => store.unpause(licence).await.map(|_| ()),
                    "cancel" => store.cancel(licence, "x", None).await.map(|_| ()),
                    "delete" => store.delete(licence).await.map(|_| ()),
                    other => panic!("{other}"),
                }
            })
        };
        let mut waiting = String::new();
        for _ in 0..200 {
            waiting = text(
                &mut probe,
                "SELECT coalesce(string_agg(classid::text || '/' || objid::text || '/' || objsubid::text, ','), '') AS v \
                 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
                 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            )
            .await;
            if !waiting.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            waiting, held,
            "{unit}: the key the unit waits for is not the old statement's ({family})"
        );
        holder.batch_execute("COMMIT").await.unwrap();
        call.await.unwrap().expect("the unit ends after the lock");
        // `unpause` of a licence that was never paused, `delete` and `cancel` above changed the licence: bring it back for the next unit
        plant(
            &db,
            &format!("UPDATE licenses SET deleted_at = NULL, cancelled_at = NULL, is_active = true, paused_at = NULL WHERE id = '{licence}'"),
        )
        .await;
    }
}

/// The licence day at the zones of the real world: the activation day of an attach, the release rule at the boundaries and the label
/// of a pending assignment are the DATABASE's day in its zone, judged by a probe that asks the zone by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_licence_day_is_the_databases_in_every_zone_and_at_the_boundaries() {
    let _ = NEEDS_DATABASE;
    for zone in [
        "America/New_York",
        "Europe/London",
        "Pacific/Apia",
        "Pacific/Kiritimati",
        "Etc/GMT+12",
        "Australia/Lord_Howe",
        "Asia/Kolkata",
        "Pacific/Chatham",
        "America/St_Johns",
    ] {
        let db = FavoritesDb::create().await;
        set_zone(&db, zone).await;
        let store = licences_world(&db, 4);
        let fx = RealLicenceFixture::connect(db.url()).await;
        let mut probe = db.connection().await;
        let expected = text(
            &mut probe,
            &format!("SELECT (now() AT TIME ZONE '{zone}')::date::text AS v"),
        )
        .await;
        let (admin, customer) = (fx.account().await, fx.account().await);
        let server = fx.server().await;
        let spec = |start: i64, end: i64| {
            let mut s = LifecycleLicenceSpec::in_force(customer);
            s.start = start;
            s.end = end;
            s
        };
        let ends_today = fx.licence(spec(-5, 0)).await;
        let starts_tomorrow = fx.licence(spec(1, 30)).await;
        let ended_yesterday = fx.licence(spec(-30, -1)).await;
        let only_today = fx.licence(spec(0, 0)).await;
        // the first attach (ends today = in force on the last day): activates on the database's day
        let AssignOutcome::Assigned(row) = store
            .assign(&attach(server.server, ends_today, admin))
            .await
            .expect("served")
        else {
            panic!("{zone}: not assigned")
        };
        assert_eq!(
            datetime::day_to_string(row.activates_at),
            expected,
            "{zone}: the activation day is not the database's"
        );
        assert!(
            !row.pending_today,
            "{zone}: an assignment of today is not pending"
        );
        // a licence that starts tomorrow and one that ended yesterday do NOT license the server today: the current one stays
        for (label, licence) in [
            ("starts tomorrow", starts_tomorrow),
            ("ended yesterday", ended_yesterday),
        ] {
            store
                .assign(&attach(server.server, licence, admin))
                .await
                .expect("served");
            assert_eq!(
                open_assignments(&fx, server.server).await,
                if label == "starts tomorrow" { 2 } else { 3 },
                "{zone}: {label} released the current assignment although it does not license today"
            );
        }
        // one that is in force today (start = end = today) releases everything open
        store
            .assign(&attach(server.server, only_today, admin))
            .await
            .expect("served");
        assert_eq!(
            open_assignments(&fx, server.server).await,
            1,
            "{zone}: a licence of exactly today did not replace the others"
        );
        let listed = store.assignments(server.server).await.expect("list");
        let pending: Vec<_> = listed.iter().filter(|r| r.pending_today).collect();
        // the rows that were deactivated are not pending; the one that starts tomorrow was released too (deactivated_at set): none pending
        assert!(
            pending.is_empty(),
            "{zone}: a released assignment is labelled pending"
        );
        // the closed rows carry the database's day
        for r in listed.iter().filter(|r| r.deactivated_at.is_some()) {
            assert_eq!(
                datetime::day_to_string(r.deactivated_at.unwrap()),
                expected,
                "{zone}: a release was written on another day"
            );
        }
        eprintln!("licence day: {zone} = {expected}: green");
    }
}

/// A stored `Owner` membership is the highest rank: no invitation lowers it, and a role of unknown text ranks last (any invitation replaces
/// it), as the old statement's `CASE` ranked them. (Found by the QA's mutant `rank("Owner") = 5`, which survived the developer's contract.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_invitation_never_lowers_an_owner_row_and_replaces_a_role_of_unknown_text() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let store = PgAccounts::new(db.pool(4), db.pool(4));
    let fx = RealAccountFixture::connect(db.url()).await;
    let email = "owner-row@qa.test";
    let user = fx.account(AccountSpec::live(email)).await;
    let (c_owner, c_admin, c_weird, c_none) = (
        fx.cluster().await,
        fx.cluster().await,
        fx.cluster().await,
        fx.cluster().await,
    );
    fx.member(c_owner, user, "Owner").await;
    fx.member(c_admin, user, "Admin").await;
    fx.member(c_weird, user, "Janitor").await;
    for (cluster, role) in [
        (c_owner, "Viewer"),
        (c_admin, "Manager"),
        (c_weird, "Viewer"),
        (c_none, "Manager"),
    ] {
        fx.invite(cluster, email, role).await;
    }
    let granted = store
        .accept_invitations(user, email)
        .await
        .expect("accepted");
    assert_eq!(granted.len(), 4);
    let mut roles = fx.roles_of(user).await;
    roles.sort();
    let want = |cluster: Uuid, role: &str| (cluster, role.to_string());
    let mut expected = vec![
        want(c_owner, "Owner"),
        want(c_admin, "Admin"),
        want(c_weird, "Viewer"),
        want(c_none, "Manager"),
    ];
    expected.sort();
    assert_eq!(roles, expected);
}
