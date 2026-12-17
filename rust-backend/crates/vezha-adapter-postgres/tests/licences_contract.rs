//! VEZHA-29 S-RAW-11: the contract suite of the licences port (`vezha_application::testing::port_contract_licences`), the same text that
//! runs against the in-memory double in the application crate, run against the REAL adapter (`PgLicences`) on a database of its own (the
//! baseline schema, `common::favorites_db`), and again with the DATABASE's time zone at UTC+14 and at UTC-12 (every pooled session is UTC:
//! the units judge the licence day in the database's own zone, and the fixture reads its "today" in that zone too). Database tier
//! (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts that the port does not express:
//!
//! * every unit is ATOMIC: an issue or an attach whose AUDIT row cannot be written (a planted trigger) changes nothing and fails at
//!   `Step::Audit`; one whose later statement fails takes the earlier ones with it; a DEFERRED constraint that raises at COMMIT fails the
//!   call at `Step::Commit` instead of answering for a write the server rolled back;
//! * the advisory locks: a unit waits behind the lock the OLD statement took (the key text is the same, so a replica on the old code and
//!   one on this code exclude each other), and N concurrent issues / attaches of one server leave exactly ONE open assignment, N concurrent
//!   attaches of a customer's trial to N servers leave it with exactly ONE server, two cancels of one licence have one winner;
//! * the refusals that wrote nothing, the text with a NUL byte, an issue for a server that is gone with a start before the first storable
//!   day, the tie-break of the list, a pool with no database behind it.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use common::licences_db::RealLicenceFixture;
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgLicences;
use vezha_application::RepoError;
use vezha_application::licences::{
    AssignLicence, AssignOutcome, CancelOutcome, CreateOutcome, IssueLicence, IssueOutcome,
    Licences, NewLicence, Step,
};
use vezha_application::testing::{
    LicenceFixture, LifecycleLicenceSpec, day_after, port_contract_licences,
};
use vezha_domain::datetime;

async fn world(db: &FavoritesDb) -> (Arc<PgLicences>, RealLicenceFixture) {
    let store = Arc::new(PgLicences::new(db.pool(8)));
    let fixture = RealLicenceFixture::connect(db.url()).await;
    (store, fixture)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_licences_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db).await;
    port_contract_licences(store.as_ref(), &fixture).await;
}

/// The licence day is the DATABASE's, not the session's (every pooled session is UTC): with the database at UTC+14 and at UTC-12 (one of
/// the two differs from the UTC date at every hour of the day) the whole contract holds against the database's own `CURRENT_DATE`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_contract_holds_on_the_databases_own_day_at_utc_plus_14_and_utc_minus_12() {
    let _ = NEEDS_DATABASE;
    for zone in ["Pacific/Kiritimati", "Etc/GMT+12"] {
        let db = FavoritesDb::create().await;
        set_zone(&db, zone).await;
        let (store, fixture) = world(&db).await;
        port_contract_licences(store.as_ref(), &fixture).await;
        eprintln!("licences contract: green at {zone}");
    }
}

const FAIL_AUDIT: &str = "CREATE FUNCTION sraw11_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
     CREATE TRIGGER sraw11_refuse_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw11_refuse();";

fn issue_request(
    server: Uuid,
    customer: Uuid,
    admin: Uuid,
    start: datetime::Day,
    end: datetime::Day,
) -> IssueLicence {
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

/// The audit row is part of the unit: a row that cannot be written stops the issue and the attach, each at `Step::Audit`, and leaves
/// everything as it was (the release, the activation of ingestion, the licence and the assignment all undone).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_unit_whose_audit_row_cannot_be_written_changes_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let today = fx.today().await;
    let (admin, customer) = (fx.account().await, fx.account().await);
    let server = fx.server().await;
    let held_licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    let held = fx.assignment(server.server, held_licence, -2, None).await;
    plant(&db, FAIL_AUDIT).await;

    let request = issue_request(server.server, customer, admin, today, day_after(today, 30));
    let failed = store
        .issue(&request)
        .await
        .expect_err("the issue went through without its audit row");
    assert_eq!(failed.step, Step::Audit, "{failed}");
    assert!(fx.marks(request.licence_id).await.is_none(), "no licence");
    assert!(
        !fx.ingest_active(server.server).await,
        "the ingest mode is as it was"
    );
    assert_eq!(
        open_assignments(&fx, server.server).await,
        1,
        "the release is undone"
    );
    assert_eq!(
        fx.held(server.server).await.len(),
        1,
        "no assignment was added"
    );
    let _ = held;

    let licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    let failed = store
        .assign(&attach(server.server, licence, admin))
        .await
        .expect_err("the attach went through without its audit row");
    assert_eq!(failed.step, Step::Audit, "{failed}");
    assert_eq!(
        fx.held(server.server).await.len(),
        1,
        "no assignment was added"
    );
    assert_eq!(
        open_assignments(&fx, server.server).await,
        1,
        "and the release is undone"
    );
}

/// A later statement fails (the insert of the assignment is refused by a planted trigger): the licence insert and the release before it
/// are undone, at `Step::Write`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_unit_whose_later_statement_fails_takes_the_earlier_ones_with_it() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let today = fx.today().await;
    let (admin, customer) = (fx.account().await, fx.account().await);
    let server = fx.server().await;
    let held_licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    fx.assignment(server.server, held_licence, -2, None).await;
    plant(
        &db,
        "CREATE FUNCTION sraw11_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
         CREATE TRIGGER sraw11_refuse_sla BEFORE INSERT ON server_license_assignments FOR EACH ROW EXECUTE FUNCTION sraw11_refuse();",
    )
    .await;
    let request = issue_request(server.server, customer, admin, today, day_after(today, 30));
    let failed = store.issue(&request).await.expect_err("issue");
    assert_eq!(failed.step, Step::Write, "{failed}");
    assert!(
        fx.marks(request.licence_id).await.is_none(),
        "the licence insert is undone"
    );
    assert!(
        !fx.ingest_active(server.server).await,
        "the activation is undone"
    );
    assert_eq!(
        open_assignments(&fx, server.server).await,
        1,
        "the release is undone"
    );
}

/// A DEFERRED constraint that raises at COMMIT: every unit is a transaction whose COMMIT is a statement of its own, so the failure is
/// the call's (`Step::Commit`), and nothing the unit wrote stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_unit_the_server_rolls_back_at_commit_is_an_error_at_the_commit() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let today = fx.today().await;
    let (admin, customer) = (fx.account().await, fx.account().await);
    let server = fx.server().await;
    let licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    plant(
        &db,
        "CREATE FUNCTION sraw11_late() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted at commit' USING ERRCODE = 'P0001'; END $$; \
         CREATE CONSTRAINT TRIGGER sraw11_late_sla AFTER INSERT OR UPDATE ON server_license_assignments DEFERRABLE INITIALLY DEFERRED \
           FOR EACH ROW EXECUTE FUNCTION sraw11_late(); \
         CREATE CONSTRAINT TRIGGER sraw11_late_licences AFTER INSERT OR UPDATE ON licenses DEFERRABLE INITIALLY DEFERRED \
           FOR EACH ROW EXECUTE FUNCTION sraw11_late();",
    )
    .await;
    let request = issue_request(server.server, customer, admin, today, day_after(today, 30));
    let failed = store.issue(&request).await.expect_err("issue");
    assert_eq!(failed.step, Step::Commit, "{failed}");
    assert!(fx.marks(request.licence_id).await.is_none());
    let failed = store
        .assign(&attach(server.server, licence, admin))
        .await
        .expect_err("assign");
    assert_eq!(failed.step, Step::Commit, "{failed}");
    assert!(
        fx.held(server.server).await.is_empty(),
        "the attach is not there"
    );
    let failed = store.pause(licence, "x").await.expect_err("pause");
    assert_eq!(failed.step, Step::Commit, "{failed}");
    assert!(
        !fx.marks(licence).await.expect("marks").paused,
        "the pause is not there"
    );
    let failed = store.cancel(licence, "x", None).await.expect_err("cancel");
    assert_eq!(failed.step, Step::Commit, "{failed}");
    assert!(!fx.marks(licence).await.expect("marks").cancelled);
    let failed = store.delete(licence).await.expect_err("delete");
    assert_eq!(failed.step, Step::Commit, "{failed}");
    assert!(!fx.marks(licence).await.expect("marks").deleted);
    let failed = store
        .create(&NewLicence {
            customer,
            level: "Total".into(),
            start: Some(today),
            duration_months: 1,
            created_by: admin,
            id: Uuid::new_v4(),
        })
        .await
        .expect_err("create");
    assert_eq!(failed.step, Step::Commit, "{failed}");
}

/// The lock key is the text the old statements computed: a unit waits behind a lock taken with the OLD key (the probe computes it with
/// `hashtextextended('vezha:license-server:' || $1::uuid::text, 0)` in SQL, as the old statement did), and goes on when it is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_unit_waits_behind_the_lock_the_old_statement_took() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let today = fx.today().await;
    let (admin, customer) = (fx.account().await, fx.account().await);
    let server = fx.server().await;
    let licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    // (family of the old key, the unit that takes it)
    for (family, id, unit) in [
        ("license-server", server.server, "issue"),
        ("license-server", server.server, "assign"),
        ("license", licence, "assign"),
        ("license", licence, "pause"),
        ("license", licence, "cancel"),
        ("license", licence, "delete"),
        ("license", licence, "unpause"),
    ] {
        let mut holder = db.connection().await;
        holder.batch_execute("BEGIN").await.unwrap();
        holder
            .batch_execute(&format!(
                "SELECT pg_advisory_xact_lock(hashtextextended('vezha:{family}:' || '{id}'::uuid::text, 0))"
            ))
            .await
            .unwrap();
        let store = store.clone();
        let call = tokio::spawn(async move {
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
        });
        // the call is waiting for an advisory lock
        let mut waiting = false;
        let mut probe = db.connection().await;
        for _ in 0..100 {
            let n = waiters(&mut probe).await;
            if n > 0 {
                waiting = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(
            waiting,
            "{unit} under the {family} lock did not wait for it"
        );
        assert!(!call.is_finished(), "{unit} went on without the lock");
        holder.batch_execute("COMMIT").await.unwrap();
        call.await
            .expect("the task")
            .expect("the unit ends once the lock is free");
    }
}

async fn waiters(conn: &mut diesel_async::AsyncPgConnection) -> i64 {
    use diesel::sql_types::BigInt;
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let rows: Vec<Count> = diesel::sql_query(
        "SELECT count(*)::bigint AS n FROM pg_locks WHERE locktype = 'advisory' AND NOT granted",
    )
    .load(conn)
    .await
    .expect("count the waiters");
    rows[0].n
}

/// N concurrent issues for ONE server: the second one's statements start after the first one committed, so exactly one assignment is open
/// at the end, every call is served, and there is one audit row per issue.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_issues_for_one_server_leave_exactly_one_open_assignment() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let (admin, customer) = (fx.account().await, fx.account().await);
    for round in 0..4 {
        let server = fx.server().await;
        let today = fx.today().await;
        let mut tasks = Vec::new();
        for _ in 0..12 {
            let store = store.clone();
            let request =
                issue_request(server.server, customer, admin, today, day_after(today, 30));
            tasks.push(tokio::spawn(async move { store.issue(&request).await }));
        }
        for task in tasks {
            assert!(matches!(
                task.await.expect("a task").expect("a call is served"),
                IssueOutcome::Issued(_)
            ));
        }
        assert_eq!(
            open_assignments(&fx, server.server).await,
            1,
            "round {round}: exactly one open assignment"
        );
        assert_eq!(
            fx.held(server.server).await.len(),
            12,
            "round {round}: twelve rows in all"
        );
        assert_eq!(
            fx.audit_of(server.cluster).await.len(),
            12,
            "round {round}: one audit row per issue"
        );
    }
}

/// N concurrent attaches of N DIFFERENT licences in force to one server: exactly one stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_attaches_to_one_server_leave_exactly_one_open_assignment() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let (caller, customer) = (fx.account().await, fx.account().await);
    for round in 0..4 {
        let server = fx.server().await;
        let mut licences = Vec::new();
        for _ in 0..12 {
            licences.push(fx.licence(LifecycleLicenceSpec::in_force(customer)).await);
        }
        let mut tasks = Vec::new();
        for licence in licences {
            let store = store.clone();
            let request = attach(server.server, licence, caller);
            tasks.push(tokio::spawn(async move { store.assign(&request).await }));
        }
        for task in tasks {
            assert!(matches!(
                task.await.expect("a task").expect("a call is served"),
                AssignOutcome::Assigned(_)
            ));
        }
        assert_eq!(
            open_assignments(&fx, server.server).await,
            1,
            "round {round}: exactly one open assignment"
        );
        assert_eq!(
            fx.audit_of(server.cluster).await.len(),
            12,
            "round {round}: one audit row per attach"
        );
    }
}

/// N servers race for ONE trial: it is bound to exactly ONE of them (the advisory lock of the licence makes the "held elsewhere" check of
/// the second attach see the first one's row).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_attaches_of_one_trial_to_many_servers_bind_it_to_exactly_one() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let caller = fx.account().await;
    for round in 0..6 {
        // (a customer's trial is minted at most once: the partial unique index of VEZHA-164)
        let customer = fx.account().await;
        let trial = fx
            .licence(LifecycleLicenceSpec {
                trial: true,
                ..LifecycleLicenceSpec::in_force(customer)
            })
            .await;
        let mut servers = Vec::new();
        for _ in 0..10 {
            servers.push(fx.server().await);
        }
        let mut tasks = Vec::new();
        for server in &servers {
            let store = store.clone();
            let request = attach(server.server, trial, caller);
            tasks.push(tokio::spawn(async move { store.assign(&request).await }));
        }
        let (mut taken, mut refused) = (0, 0);
        for task in tasks {
            match task.await.expect("a task").expect("a call is served") {
                AssignOutcome::Assigned(_) => taken += 1,
                AssignOutcome::LicenceNotFound => refused += 1,
                AssignOutcome::ServerNotFound => panic!("a server that is there"),
            }
        }
        assert_eq!((taken, refused), (1, 9), "round {round}: one winner");
        let mut holders = 0;
        for server in &servers {
            holders += open_assignments(&fx, server.server).await;
        }
        assert_eq!(
            holders, 1,
            "round {round}: the trial is open on exactly one server"
        );
    }
}

/// Two cancels of one licence race: ONE cancels it, the other is told it was cancelled, and the first reason is the one stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_cancels_of_one_licence_have_one_winner() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let customer = fx.account().await;
    let server = fx.server().await;
    for round in 0..6 {
        let licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
        fx.assignment(server.server, licence, -1, None).await;
        let mut tasks = Vec::new();
        for n in 0..10 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store.cancel(licence, &format!("reason {n}"), None).await
            }));
        }
        let (mut winners, mut losers) = (0, 0);
        for task in tasks {
            match task.await.expect("a task").expect("a call is served") {
                CancelOutcome::Cancelled(_) => winners += 1,
                CancelOutcome::AlreadyCancelled => losers += 1,
                CancelOutcome::NotFound => panic!("the licence is there"),
            }
        }
        assert_eq!((winners, losers), (1, 9), "round {round}");
    }
}

/// A text with a NUL byte is refused by the server when the statement is bound: the unit fails at the write and changes nothing (the route
/// keeps the 404 / 409 of the licences that cannot be cancelled by reading first).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_nul_byte_in_the_reason_fails_the_write_and_changes_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let customer = fx.account().await;
    let server = fx.server().await;
    let licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    let held = fx.assignment(server.server, licence, -1, None).await;
    let failed = store
        .cancel(licence, "a\0b", None)
        .await
        .expect_err("a NUL byte");
    assert_eq!(failed.step, Step::Write, "{failed}");
    assert!(!fx.marks(licence).await.expect("marks").cancelled);
    assert_eq!(open_assignments(&fx, server.server).await, 1);
    let _ = held;
    assert_eq!(
        store.cancellation_state(licence).await.unwrap(),
        Some(false)
    );
}

/// An issue for a server that is not there AND a start before the first storable day: the date is bound first (22008 at the bind, as the
/// old statement failed before it touched anything), so the answer is the start date's, not "no such server".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_start_before_the_first_storable_day_wins_over_a_server_that_is_gone() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let (admin, customer) = (fx.account().await, fx.account().await);
    let early = datetime::parse_day("-4713-11-23").expect("a day");
    let today = fx.today().await;
    let gone = Uuid::new_v4();
    assert_eq!(
        store
            .issue(&issue_request(gone, customer, admin, early, today))
            .await
            .expect("issue"),
        IssueOutcome::StartOutOfRange
    );
    assert_eq!(
        store
            .issue(&issue_request(
                gone,
                customer,
                admin,
                today,
                day_after(today, 3)
            ))
            .await
            .expect("issue"),
        IssueOutcome::ServerNotFound
    );
    // create: the customer is checked by the insert, which binds the date first
    let first = datetime::parse_day("-4713-11-24").expect("a day");
    assert!(matches!(
        store
            .create(&NewLicence {
                customer: Uuid::new_v4(),
                level: "Total".into(),
                start: Some(early),
                duration_months: 1,
                created_by: admin,
                id: Uuid::new_v4(),
            })
            .await
            .expect("create"),
        CreateOutcome::StartOutOfRange
    ));
    assert!(matches!(
        store
            .create(&NewLicence {
                customer: Uuid::new_v4(),
                level: "Total".into(),
                start: Some(first),
                duration_months: 1,
                created_by: admin,
                id: Uuid::new_v4(),
            })
            .await
            .expect("create"),
        CreateOutcome::CustomerNotFound
    ));
}

/// The rows of one activation day come newest first (the tie-break the old `ORDER BY activates_at DESC` lacked).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_rows_of_one_activation_day_come_newest_first() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let (caller, customer) = (fx.account().await, fx.account().await);
    let server = fx.server().await;
    let mut made = Vec::new();
    for _ in 0..5 {
        let licence = fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
        let request = attach(server.server, licence, caller);
        made.push(request.assignment_id);
        store.assign(&request).await.expect("assign");
    }
    let listed: Vec<Uuid> = store
        .assignments(server.server)
        .await
        .expect("list")
        .iter()
        .map(|r| r.id)
        .collect();
    made.reverse();
    assert_eq!(listed, made, "newest made first among the rows of one day");
}

/// A pool with no database behind it is `Unavailable` for every call, at the step that began the unit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pool_with_no_database_behind_it_is_unavailable_for_every_call() {
    let _ = NEEDS_DATABASE;
    let config = common::config("postgres://postgres@127.0.0.1:1/none?sslmode=disable", 1);
    let store =
        PgLicences::new(vezha_adapter_postgres::PgPool::build(&config).expect("a lazy pool"));
    let id = Uuid::new_v4();
    let failed = store.pause(id, "x").await.expect_err("pause");
    assert_eq!(failed.step, Step::Begin);
    assert!(
        matches!(failed.error, RepoError::Unavailable(_)),
        "{failed}"
    );
    assert!(matches!(
        store.assignments(id).await,
        Err(RepoError::Unavailable(_))
    ));
    assert!(matches!(
        store.cancellation_state(id).await,
        Err(RepoError::Unavailable(_))
    ));
    let failed = store.log(id, None, None).await.expect_err("log");
    assert!(
        matches!(failed.error, RepoError::Unavailable(_)),
        "{failed}"
    );
}
