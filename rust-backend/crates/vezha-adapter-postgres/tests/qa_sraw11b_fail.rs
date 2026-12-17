//! VEZHA-29 S-RAW-11b QA: the accounts and licences adapters FAIL CLOSED when the database around them is taken away, locked, unreadable
//! or exhausted. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! * the legacy read (now on the favourites pool, in a bounded transaction): a lock on the legacy table, a table that cannot be read
//!   (privilege), a column that is gone, a view that fails, and a favourites pool with no free connection are ERRORS, never `None` ("no
//!   such user" would provision an ordinary account for a person the legacy tables know); the one `None` of an undefined table is the old
//!   code's. A lock on the legacy table does not delay the lookups of the account pool (F-1).
//! * every call of both ports with `app_users` / `licenses` / `audit_log` renamed away, with a role that may not read the table, with
//!   the table locked, and with every connection of the pool held: an error, never an answer, nothing written.
//! * 200 callers at the PRODUCTION sizes of the classes (account 8, favourites 2): the rows the callers made are exactly the callers
//!   that were answered, and 64 first sign-ins of one e-mail leave one account.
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
use vezha_adapter_postgres::{PgAccounts, PgLicences, PgPool};
use vezha_application::accounts::Accounts;
use vezha_application::licences::{
    AssignLicence, AssignOutcome, IssueLicence, IssueOutcome, Licences, NewLicence,
};
use vezha_application::testing::{
    AccountFixture, AccountSpec, LicenceFixture, LifecycleLicenceSpec, day_after,
};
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

const LEGACY_TABLES: &str = "\
    CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
    CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
    INSERT INTO customers VALUES ('00000000-0000-4000-8000-000000000001', 'Level360', NULL, false); \
    INSERT INTO users VALUES ('00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-8000-000000000001', 'legacy.admin@qb.test', 'h', 'Legacy Admin', true, now())";

fn user(email: &str) -> User {
    User {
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
    }
}

/// A pool with the bounds short enough for a test: the lock of a read ends in a second, the acquire in two.
fn quick_pool(db: &FavoritesDb, url: &str, size: usize) -> PgPool {
    let _ = db;
    let mut config = common::config(url, size);
    config.acquire_timeout = Duration::from_secs(2);
    config.lock_timeout = Some(Duration::from_millis(800));
    config.statement_timeout = Some(Duration::from_secs(5));
    PgPool::build(&config).expect("a pool")
}

/// The URL of the test database for a role (trust authentication on the disposable server).
fn url_as(db: &FavoritesDb, role: &str) -> String {
    db.url()
        .replacen("postgres://postgres@", &format!("postgres://{role}@"), 1)
}

/// A login role that may read every table of the schema but the ones named in `except`; dropped by the caller with `drop_role`.
async fn make_role(db: &FavoritesDb, except: &[&str]) -> String {
    let role = format!("qb_{}", Uuid::new_v4().simple());
    let mut admin = db.connection().await;
    admin
        .batch_execute(&format!(
            "CREATE ROLE {role} LOGIN; GRANT USAGE ON SCHEMA public TO {role}; \
             GRANT SELECT ON ALL TABLES IN SCHEMA public TO {role}; \
             GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}"
        ))
        .await
        .expect("a role");
    for table in except {
        admin
            .batch_execute(&format!("REVOKE ALL ON {table} FROM {role}"))
            .await
            .expect("revoke");
    }
    role
}

async fn drop_role(db: &FavoritesDb, role: &str) {
    let mut admin = db.connection().await;
    // the role holds nothing but grants in the test database
    let _ = admin
        .batch_execute(&format!(
            "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}; REVOKE ALL ON SCHEMA public FROM {role}; DROP ROLE IF EXISTS {role}"
        ))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_the_legacy_read_is_an_error_in_every_way_it_can_fail_and_never_no_such_user() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(LEGACY_TABLES).await.expect("legacy");
    let account = quick_pool(&db, db.url(), 4);
    let favourites = quick_pool(&db, db.url(), 2);
    let store = PgAccounts::new(account.clone(), favourites.clone())
        .with_legacy_read_bound(Duration::from_millis(400));
    // control: the row is found, the admin flag is the legacy row's
    let found = store
        .legacy_by_email("Legacy.Admin@QB.test")
        .await
        .expect("read")
        .expect("found");
    assert!(found.is_admin);

    // 1. a lock on the legacy table: the server cuts the read at its bound; the lookups of the account pool are not delayed behind it
    let id = RealAccountFixture::connect(db.url())
        .await
        .account(AccountSpec::live("served@qb.test"))
        .await;
    let users_before = text(&mut conn, "SELECT count(*)::text AS v FROM app_users").await;
    conn.batch_execute("BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let legacy = {
        let store = store.clone();
        tokio::spawn(async move { store.legacy_by_email("legacy.admin@qb.test").await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let during = store.by_email("served@qb.test").await;
    assert_eq!(
        during
            .expect("the lookup is served while the legacy read waits")
            .map(|u| u.id),
        Some(id),
        "F-1: a lock on the legacy table must not hold the lookups of the account pool"
    );
    let locked = legacy
        .await
        .expect("task")
        .map(|found| found.map(|u| u.email));
    conn.batch_execute("ROLLBACK").await.expect("unlock");
    assert!(
        locked.is_err(),
        "a legacy read that waited for a lock past its bound ANSWERED {locked:?} (`None` here provisions an ordinary account for a legacy admin)"
    );

    // 2. a legacy table the role may not read
    let role = make_role(&db, &["users"]).await;
    let denied_account = quick_pool(&db, &url_as(&db, &role), 2);
    let denied_favourites = quick_pool(&db, &url_as(&db, &role), 2);
    let denied = PgAccounts::new(denied_account, denied_favourites);
    let answer = denied
        .legacy_by_email("legacy.admin@qb.test")
        .await
        .map(|found| found.map(|u| u.email));
    assert!(
        answer.is_err(),
        "an unreadable legacy table (42501) ANSWERED {answer:?}: it must be an error, never `no such user`"
    );
    drop_role(&db, &role).await;

    // 3. a column that is gone
    conn.batch_execute("ALTER TABLE users RENAME COLUMN password_hash TO pw")
        .await
        .expect("rename");
    let answer = store
        .legacy_by_email("legacy.admin@qb.test")
        .await
        .map(|found| found.map(|u| u.email));
    assert!(answer.is_err(), "a missing column ANSWERED {answer:?}");
    conn.batch_execute("ALTER TABLE users RENAME COLUMN pw TO password_hash")
        .await
        .expect("rename back");

    // 4. a legacy `users` that fails when it is read (a view)
    conn.batch_execute(
        "ALTER TABLE users RENAME TO users_real; \
         CREATE VIEW users AS SELECT id, customer_id, ((1 / (length(email) - length(email)))::text || email) AS email, password_hash, name, is_platform_admin, created_at FROM users_real",
    )
    .await
    .expect("a failing view");
    let answer = store
        .legacy_by_email("legacy.admin@qb.test")
        .await
        .map(|found| found.map(|u| u.email));
    assert!(
        answer.is_err(),
        "a legacy table that fails when it is read (division by zero, 22012) ANSWERED {answer:?}"
    );
    conn.batch_execute("DROP VIEW users; ALTER TABLE users_real RENAME TO users")
        .await
        .expect("restore");

    // 5. every connection of the favourites pool held: an error from the pool, not `None`
    let held_a = favourites.get().await.expect("held");
    let held_b = favourites.get().await.expect("held");
    let answer = store
        .legacy_by_email("legacy.admin@qb.test")
        .await
        .map(|found| found.map(|u| u.email));
    assert!(
        answer.is_err(),
        "the favourites pool had no connection and the legacy read ANSWERED {answer:?}"
    );
    drop((held_a, held_b));

    // 6. the table the join needs is gone: the old code's `None` (SQLSTATE 42P01), recorded as the same on both trees
    conn.batch_execute("DROP TABLE customers")
        .await
        .expect("drop");
    let answer = store
        .legacy_by_email("legacy.admin@qb.test")
        .await
        .map(|found| found.map(|u| u.email));
    eprintln!("QB-LEGACY customers missing, users present: {answer:?}");
    conn.batch_execute("DROP TABLE users").await.expect("drop");
    assert!(
        store
            .legacy_by_email("legacy.admin@qb.test")
            .await
            .expect("an undefined table is the old code's `None`")
            .is_none()
    );

    // nothing was written by any of it
    let users_after = text(&mut conn, "SELECT count(*)::text AS v FROM app_users").await;
    assert_eq!(users_before, users_after);
}

/// One seed per call: a fresh server with a licence attached, a spare licence, an account and a pending invitation to it.
struct Seed {
    existing: Uuid,
    email: String,
    admin: Uuid,
    customer: Uuid,
    server: Uuid,
    held: Uuid,
    spare: Uuid,
    paused: Uuid,
    today: vezha_domain::datetime::Day,
}

async fn seed(lic_fx: &RealLicenceFixture, acc_fx: &RealAccountFixture) -> Seed {
    let (admin, customer) = (lic_fx.account().await, lic_fx.account().await);
    let server = lic_fx.server().await;
    let held = lic_fx
        .licence(LifecycleLicenceSpec::in_force(customer))
        .await;
    lic_fx.assignment(server.server, held, -1, None).await;
    let spare = lic_fx
        .licence(LifecycleLicenceSpec::in_force(customer))
        .await;
    let paused = {
        let mut spec = LifecycleLicenceSpec::in_force(customer);
        spec.paused = true;
        lic_fx.licence(spec).await
    };
    let today = lic_fx.today().await;
    let email = format!("{}@qb.test", Uuid::new_v4());
    let existing = acc_fx.account(AccountSpec::live(&email)).await;
    let cluster = acc_fx.cluster().await;
    acc_fx.invite(cluster, &email, "Admin").await;
    Seed {
        existing,
        email,
        admin,
        customer,
        server: server.server,
        held,
        spare,
        paused,
        today,
    }
}

/// Every call of both ports (the name is what a failure prints).
const CALLS: &[&str] = &[
    "by_email",
    "by_id",
    "set_admin_flag",
    "provision",
    "accept_invitations",
    "pause",
    "unpause",
    "cancel",
    "delete",
    "create",
    "issue",
    "assign",
    "assignments",
    "cancellation_state",
];

/// Runs ONE call against the seed; `true` when it failed.
async fn run_call(name: &str, accounts: &PgAccounts, licences: &PgLicences, s: &Seed) -> bool {
    match name {
        "by_email" => accounts.by_email(&s.email).await.is_err(),
        "by_id" => accounts.by_id(s.existing).await.is_err(),
        "set_admin_flag" => accounts.set_admin_flag(s.existing, true).await.is_err(),
        "provision" => accounts
            .provision(&user(&format!("{}@qb.test", Uuid::new_v4())))
            .await
            .is_err(),
        "accept_invitations" => accounts
            .accept_invitations(s.existing, &s.email)
            .await
            .is_err(),
        "pause" => licences.pause(s.spare, "qb").await.is_err(),
        "unpause" => licences.unpause(s.paused).await.is_err(),
        "cancel" => licences.cancel(s.held, "qb", None).await.is_err(),
        "delete" => licences.delete(s.held).await.is_err(),
        "create" => licences
            .create(&NewLicence {
                customer: s.customer,
                level: "Total".into(),
                start: Some(s.today),
                duration_months: 1,
                created_by: s.admin,
                id: Uuid::new_v4(),
            })
            .await
            .is_err(),
        "issue" => licences
            .issue(&IssueLicence {
                server_id: s.server,
                licence_id: Uuid::new_v4(),
                customer: s.customer,
                level: "Total".to_string(),
                start: s.today,
                duration_months: 1,
                end: day_after(s.today, 30),
                admin: s.admin,
                assignment_id: Uuid::new_v4(),
                ip: None,
            })
            .await
            .is_err(),
        "assign" => licences
            .assign(&AssignLicence {
                server_id: s.server,
                licence_id: s.spare,
                assignment_id: Uuid::new_v4(),
                caller: s.admin,
                ip: None,
            })
            .await
            .is_err(),
        "assignments" => licences.assignments(s.server).await.is_err(),
        "cancellation_state" => licences.cancellation_state(s.held).await.is_err(),
        other => panic!("{other}"),
    }
}

const DIGEST: &str = "SELECT md5(coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM licenses t), '') || \
     coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM server_license_assignments t), '') || \
     coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM audit_log t), '') || \
     coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM app_users t), '') || \
     coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM cluster_members t), '') || \
     coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM cluster_invitations t), '')) AS v";

/// For each way of taking the database away: the calls that touch the thing MUST fail, and a call that fails must have changed nothing. The
/// calls that do not touch it may answer (a rename of `app_users` does not stop a licence unit: its foreign keys are by object id).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_every_call_of_both_ports_is_an_error_when_the_table_is_gone_locked_unreadable_or_the_pool_is_held()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut probe = db.connection().await;
    let lic_fx = RealLicenceFixture::connect(db.url()).await;
    let acc_fx = RealAccountFixture::connect(db.url()).await;
    const ACCOUNTS: &[&str] = &[
        "by_email",
        "by_id",
        "set_admin_flag",
        "provision",
        "accept_invitations",
    ];
    let mut failures: Vec<String> = Vec::new();
    let mut checked = 0usize;

    // (a) tables renamed away, one at a time: (table, the calls that MUST fail)
    let renames: &[(&str, &[&str])] = &[
        ("app_users", ACCOUNTS),
        (
            "licenses",
            &[
                "pause",
                "unpause",
                "cancel",
                "delete",
                "create",
                "issue",
                "assign",
                "assignments",
                "cancellation_state",
            ],
        ),
        (
            "server_license_assignments",
            &["cancel", "delete", "issue", "assign", "assignments"],
        ),
        ("servers", &["issue", "assign"]),
        ("audit_log", &["issue", "assign"]),
    ];
    let accounts = PgAccounts::new(quick_pool(&db, db.url(), 2), quick_pool(&db, db.url(), 2));
    let licences = PgLicences::new(quick_pool(&db, db.url(), 2));
    for (table, must_fail) in renames {
        for name in CALLS {
            let s = seed(&lic_fx, &acc_fx).await;
            let before = text(&mut probe, DIGEST).await;
            probe
                .batch_execute(&format!("ALTER TABLE {table} RENAME TO {table}_gone"))
                .await
                .expect("rename");
            let failed = run_call(name, &accounts, &licences, &s).await;
            probe
                .batch_execute(&format!("ALTER TABLE {table}_gone RENAME TO {table}"))
                .await
                .expect("rename back");
            let after = text(&mut probe, DIGEST).await;
            checked += 1;
            if must_fail.contains(name) && !failed {
                failures.push(format!("{table} renamed: `{name}` ANSWERED"));
            }
            if failed && before != after {
                failures.push(format!(
                    "{table} renamed: `{name}` failed but changed the database"
                ));
            }
        }
    }

    // (b) a role that may not read the table
    for (table, must_fail) in [
        ("app_users", ACCOUNTS),
        (
            "licenses",
            &[
                "pause",
                "unpause",
                "cancel",
                "delete",
                "create",
                "issue",
                "assign",
                "assignments",
                "cancellation_state",
            ][..],
        ),
        ("audit_log", &["issue", "assign"][..]),
    ] {
        let role = make_role(&db, &[table]).await;
        let url = url_as(&db, &role);
        let accounts = PgAccounts::new(quick_pool(&db, &url, 2), quick_pool(&db, &url, 2));
        let licences = PgLicences::new(quick_pool(&db, &url, 2));
        for name in CALLS {
            let s = seed(&lic_fx, &acc_fx).await;
            let before = text(&mut probe, DIGEST).await;
            let failed = run_call(name, &accounts, &licences, &s).await;
            let after = text(&mut probe, DIGEST).await;
            checked += 1;
            if must_fail.contains(name) && !failed {
                failures.push(format!("no privilege on {table}: `{name}` ANSWERED"));
            }
            if failed && before != after {
                failures.push(format!(
                    "no privilege on {table}: `{name}` failed but changed the database"
                ));
            }
        }
        drop_role(&db, &role).await;
    }

    // (c) the account table locked (the pools' lock bound ends the wait): the calls that read or write it fail, never `None`
    let mut locker = db.connection().await;
    for name in ACCOUNTS {
        let s = seed(&lic_fx, &acc_fx).await;
        let before = text(&mut probe, DIGEST).await;
        locker
            .batch_execute("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
            .await
            .expect("lock");
        let failed = run_call(name, &accounts, &licences, &s).await;
        locker.batch_execute("ROLLBACK").await.expect("unlock");
        let after = text(&mut probe, DIGEST).await;
        checked += 1;
        if !failed {
            failures.push(format!("app_users locked: `{name}` ANSWERED"));
        }
        if before != after {
            failures.push(format!("app_users locked: `{name}` changed the database"));
        }
    }

    // (d) every connection of every pool held: an error from the pool, never an answer
    let (read, write) = (quick_pool(&db, db.url(), 1), quick_pool(&db, db.url(), 1));
    let licence_pool = quick_pool(&db, db.url(), 1);
    let held = (
        read.get().await.expect("held"),
        write.get().await.expect("held"),
        licence_pool.get().await.expect("held"),
    );
    let held_accounts = PgAccounts::new(read, write);
    let held_licences = PgLicences::new(licence_pool);
    for name in CALLS {
        let s = seed(&lic_fx, &acc_fx).await;
        let before = text(&mut probe, DIGEST).await;
        let failed = run_call(name, &held_accounts, &held_licences, &s).await;
        let after = text(&mut probe, DIGEST).await;
        checked += 1;
        if !failed {
            failures.push(format!("pools held: `{name}` ANSWERED"));
        }
        if before != after {
            failures.push(format!("pools held: `{name}` changed the database"));
        }
    }
    drop(held);
    eprintln!("QB-FAIL checked {checked} call/fault pairs");
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_two_hundred_callers_at_the_production_pool_sizes_leave_exact_counts() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut probe = db.connection().await;
    let lic_fx = RealLicenceFixture::connect(db.url()).await;
    // the production sizes: account class 8, favourites class 2 (the acquire bound is the test's own)
    let mut config = common::config(db.url(), 8);
    config.acquire_timeout = Duration::from_secs(60);
    let account = PgPool::build(&config).expect("account pool");
    let mut config = common::config(db.url(), 2);
    config.acquire_timeout = Duration::from_secs(60);
    let favourites = PgPool::build(&config).expect("favourites pool");
    let accounts = Arc::new(PgAccounts::new(account, favourites.clone()));
    let licences = Arc::new(PgLicences::new(favourites));

    // 64 first sign-ins of ONE e-mail: one account, whatever the ids
    let email = "one@qb.test".to_string();
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let (accounts, email) = (accounts.clone(), email.clone());
        tasks.push(tokio::spawn(async move {
            accounts.provision(&user(&email)).await
        }));
    }
    let mut answered = 0usize;
    let mut ids = std::collections::BTreeSet::new();
    for t in tasks {
        if let Ok(Some(row)) = t.await.expect("task") {
            answered += 1;
            ids.insert(row.id);
        }
    }
    let rows = text(
        &mut probe,
        "SELECT count(*)::text AS v FROM app_users WHERE email = 'one@qb.test'",
    )
    .await;
    assert_eq!(
        rows, "1",
        "64 first sign-ins of one e-mail left {rows} accounts"
    );
    assert_eq!(ids.len(), 1, "every answered caller read the same account");
    assert!(answered > 0);

    // 200 issues to 20 servers (10 each), one customer
    let customer = lic_fx.account().await;
    let admin = lic_fx.account().await;
    let today = lic_fx.today().await;
    let mut servers = Vec::new();
    for _ in 0..20 {
        servers.push(lic_fx.server().await.server);
    }
    let mut tasks = Vec::new();
    for i in 0..200usize {
        let (licences, server) = (licences.clone(), servers[i % 20]);
        tasks.push(tokio::spawn(async move {
            licences
                .issue(&IssueLicence {
                    server_id: server,
                    licence_id: Uuid::new_v4(),
                    customer,
                    level: "Total".to_string(),
                    start: today,
                    duration_months: 1,
                    end: day_after(today, 30),
                    admin,
                    assignment_id: Uuid::new_v4(),
                    ip: None,
                })
                .await
        }));
    }
    let mut issued = 0usize;
    for t in tasks {
        if let Ok(IssueOutcome::Issued(_)) = t.await.expect("task") {
            issued += 1;
        }
    }
    let made = text(
        &mut probe,
        &format!("SELECT count(*)::text AS v FROM licenses WHERE customer_id = '{customer}'"),
    )
    .await;
    let open = text(
        &mut probe,
        "SELECT count(*)::text AS v FROM server_license_assignments WHERE deactivated_at IS NULL",
    )
    .await;
    let audited = text(&mut probe, "SELECT count(*)::text AS v FROM audit_log").await;
    eprintln!("QB-COUNTS issued {issued} licences {made} open {open} audit {audited}");
    assert_eq!(made, issued.to_string(), "licences made != issues answered");
    assert_eq!(open, "20", "exactly one open assignment per server");
    assert_eq!(
        audited,
        issued.to_string(),
        "an audit row per answered issue"
    );
    assert!(issued >= 20);

    // 200 attaches of ONE trial licence to different servers: at most one holds it
    let trial = lic_fx
        .licence({
            let mut spec = LifecycleLicenceSpec::in_force(customer);
            spec.trial = true;
            spec
        })
        .await;
    let mut tasks = Vec::new();
    for i in 0..200usize {
        let (licences, server) = (licences.clone(), servers[i % 20]);
        tasks.push(tokio::spawn(async move {
            licences
                .assign(&AssignLicence {
                    server_id: server,
                    licence_id: trial,
                    assignment_id: Uuid::new_v4(),
                    caller: admin,
                    ip: None,
                })
                .await
        }));
    }
    let mut attached = 0usize;
    for t in tasks {
        if let Ok(AssignOutcome::Assigned(_)) = t.await.expect("task") {
            attached += 1;
        }
    }
    let holders = text(
        &mut probe,
        &format!(
            "SELECT count(DISTINCT server_id)::text AS v FROM server_license_assignments WHERE license_id = '{trial}' AND deactivated_at IS NULL"
        ),
    )
    .await;
    eprintln!("QB-COUNTS trial attaches answered {attached}, servers holding it {holders}");
    assert_eq!(
        holders, "1",
        "a trial licence is held by exactly one server"
    );
}

/// A storm of every licence unit at once on a few servers and licences (production favourites size 2): no deadlock, no trial held by two
/// servers, an audit row for exactly the issues and attaches that were answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_a_mixed_storm_of_every_licence_unit_deadlocks_nowhere_and_keeps_its_invariants() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut probe = db.connection().await;
    let lic_fx = RealLicenceFixture::connect(db.url()).await;
    let mut config = common::config(db.url(), 2);
    config.acquire_timeout = Duration::from_secs(120);
    let licences = Arc::new(PgLicences::new(PgPool::build(&config).expect("pool")));
    let customer = lic_fx.account().await;
    let admin = lic_fx.account().await;
    let today = lic_fx.today().await;
    let mut servers = Vec::new();
    for _ in 0..6 {
        servers.push(lic_fx.server().await.server);
    }
    let mut pool_of_licences = Vec::new();
    for i in 0..12 {
        // one trial per customer (a unique index): every trial licence has a customer of its own
        let owner = if i % 3 == 0 {
            lic_fx.account().await
        } else {
            customer
        };
        let mut spec = LifecycleLicenceSpec::in_force(owner);
        spec.trial = i % 3 == 0;
        pool_of_licences.push(lic_fx.licence(spec).await);
    }
    let mut tasks = Vec::new();
    for i in 0..400usize {
        let licences = licences.clone();
        let servers = servers.clone();
        let pool_of_licences = pool_of_licences.clone();
        tasks.push(tokio::spawn(async move {
            let s = servers[(i * 7 + i / 5) % servers.len()];
            let l = pool_of_licences[(i * 11 + i / 3) % pool_of_licences.len()];
            match i % 8 {
                0 | 1 => licences
                    .issue(&IssueLicence {
                        server_id: s,
                        licence_id: Uuid::new_v4(),
                        customer,
                        level: "Total".to_string(),
                        start: today,
                        duration_months: 1,
                        end: day_after(today, 30),
                        admin,
                        assignment_id: Uuid::new_v4(),
                        ip: None,
                    })
                    .await
                    .map(|o| ("issue", matches!(o, IssueOutcome::Issued(_))))
                    .map_err(|e| e.to_string()),
                2..=4 => licences
                    .assign(&AssignLicence {
                        server_id: s,
                        licence_id: l,
                        assignment_id: Uuid::new_v4(),
                        caller: admin,
                        ip: None,
                    })
                    .await
                    .map(|o| ("assign", matches!(o, AssignOutcome::Assigned(_))))
                    .map_err(|e| e.to_string()),
                5 => licences
                    .cancel(l, "storm", None)
                    .await
                    .map(|_| ("cancel", false))
                    .map_err(|e| e.to_string()),
                6 => licences
                    .pause(l, "storm")
                    .await
                    .map(|_| ("pause", false))
                    .map_err(|e| e.to_string()),
                _ => licences
                    .delete(l)
                    .await
                    .map(|_| ("delete", false))
                    .map_err(|e| e.to_string()),
            }
        }));
    }
    let (mut issued, mut attached) = (0usize, 0usize);
    let mut errors: Vec<String> = Vec::new();
    for t in tasks {
        match t.await.expect("task") {
            Ok(("issue", true)) => issued += 1,
            Ok(("assign", true)) => attached += 1,
            Ok(_) => {}
            Err(e) => errors.push(e),
        }
    }
    eprintln!(
        "QB-STORM issued {issued} attached {attached} errors {}",
        errors.len()
    );
    for e in errors.iter().take(5) {
        eprintln!("QB-STORM error: {e}");
    }
    assert!(
        errors
            .iter()
            .all(|e| !e.to_lowercase().contains("deadlock")),
        "a deadlock between the units: {errors:?}"
    );
    let audited = text(&mut probe, "SELECT count(*)::text AS v FROM audit_log").await;
    assert_eq!(
        audited,
        (issued + attached).to_string(),
        "an audit row for exactly the issues and attaches that were answered"
    );
    let trial_held_twice = text(
        &mut probe,
        "SELECT count(*)::text AS v FROM (SELECT license_id FROM server_license_assignments a JOIN licenses l ON l.id = a.license_id \
         WHERE l.is_trial AND a.deactivated_at IS NULL GROUP BY license_id HAVING count(DISTINCT server_id) > 1) t",
    )
    .await;
    assert_eq!(
        trial_held_twice, "0",
        "a trial licence is held by two servers"
    );
}

/// The production figure of the legacy read's server-side bound, asked of the SERVER (no sleep, no clock): the legacy `users` is a view
/// whose `email` is the `statement_timeout` the reading transaction runs with, so the read of the e-mail `5s` finds a row if and only if
/// the transaction of the read was bound to five seconds. (The adapter's own tests inject a short bound; nothing but this pins the
/// constant itself, which a mutant of 60 s survived.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_the_legacy_read_runs_with_a_server_side_bound_of_five_seconds() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(
        "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
         INSERT INTO customers VALUES ('00000000-0000-4000-8000-000000000001', 'Total', NULL, false); \
         CREATE VIEW users AS SELECT '00000000-0000-4000-8000-0000000000a1'::uuid AS id, '00000000-0000-4000-8000-000000000001'::uuid AS customer_id, \
            current_setting('statement_timeout')::text AS email, 'h'::text AS password_hash, 'Bound'::text AS name, false AS is_platform_admin, now() AS created_at",
    )
    .await
    .expect("the view that reports its own bound");
    let store = PgAccounts::new(db.pool(2), db.pool(2));
    let found = store
        .legacy_by_email("5s")
        .await
        .expect("the legacy read")
        .map(|u| u.name);
    assert_eq!(
        found.as_deref(),
        Some("Bound"),
        "the legacy read must run with statement_timeout = 5s (the transaction's SET LOCAL)"
    );
}
