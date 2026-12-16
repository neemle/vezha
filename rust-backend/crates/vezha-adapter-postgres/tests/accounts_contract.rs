//! VEZHA-29 S-RAW-11: the contract suite of the accounts port (`vezha_application::testing::port_contract_accounts`), the same text that
//! runs against the in-memory double in the application crate, run against the REAL adapter (`PgAccounts`) on a database of its own (the
//! baseline schema, `common::favorites_db`). A double and an adapter that disagree on one line of it are a bug in one of them. Database
//! tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts that the port does not express:
//!
//! * a read that GATES access never turns a failure into an answer: with the sessions of its pool killed under it, every answer of
//!   `by_email` and `by_id` is the true row or an error, never `None` for an account that is there (the hammer);
//! * the legacy read answers `None` for the one failure the old code meant (an undefined table) and for nothing else;
//! * the acceptance is ONE unit: a statement that fails at the end takes the memberships with it (nothing granted, everything pending) and
//!   the failure carries the SQLSTATE; a deferred constraint that raises at COMMIT fails the call instead of answering for a rolled-back
//!   write (the killer of the `get_result`-on-a-write hole of S-RAW-12, for the two autocommit writes of this port);
//! * an invitation that arrives DURING the unit is not consumed (the unit deletes by the ids it read);
//! * the races: N first sign-ins of one person store ONE account and every caller is served; N accepts of one invitation leave ONE
//!   membership and no invitation.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::accounts_db::RealAccountFixture;
use common::favorites_db::FavoritesDb;
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgAccounts;
use vezha_application::RepoError;
use vezha_application::accounts::{Accounts, ProvisionStep};
use vezha_application::testing::{AccountFixture, AccountSpec, LegacyUser, port_contract_accounts};
use vezha_domain::entities::User;

async fn world(db: &FavoritesDb) -> (Arc<PgAccounts>, RealAccountFixture) {
    let store = Arc::new(PgAccounts::new(db.pool(4), db.pool(4)));
    let fixture = RealAccountFixture::connect(db.url()).await;
    (store, fixture)
}

async fn plant(db: &FavoritesDb, sql: &str) {
    let mut probe = db.connection().await;
    probe.batch_execute(sql).await.expect("plant");
}

fn user(email: &str, name: &str) -> User {
    let now = vezha_domain::datetime::from_unix(1_798_761_600, 0).expect("an instant");
    User {
        id: Uuid::new_v4(),
        email: email.to_string(),
        password: "oidc:subject".to_string(),
        name: name.to_string(),
        is_admin: false,
        created_at: now,
        license_level: "Total".to_string(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".to_string(),
        blocked_at: None,
        deleted_at: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_accounts_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db).await;
    port_contract_accounts(store.as_ref(), &fixture).await;
}

/// The two instants a sign-in reads as "set or not" are read the way the old `row.try_get(..).ok().flatten()` read them: an `infinity` (or a
/// `-infinity`) is not an error and not a refusal of the row, it is "not set" (a finding for the owner, `## VEZHA-29 S-RAW-11`: the move
/// keeps it, a refactor changes no answer). An instant that IS one is read as it is, and a row that cannot be read at all in its other
/// columns is still an error, never `None`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_infinite_blocked_or_deleted_instant_reads_as_not_set_as_the_old_code_read_it() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, _) = world(&db).await;
    let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    plant(
        &db,
        &format!(
            "INSERT INTO app_users (id, email, password, name, blocked_at, deleted_at) VALUES \
               ('{a}', 'inf-del@sraw11.test', 'x', 'A', NULL, 'infinity'), \
               ('{b}', 'inf-blk@sraw11.test', 'x', 'B', '-infinity', NULL), \
               ('{c}', 'real@sraw11.test', 'x', 'C', '2030-05-06 07:08:09.123456+00', NULL)"
        ),
    )
    .await;
    let infinite_deleted = store
        .by_email("inf-del@sraw11.test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(infinite_deleted.id, a);
    assert!(infinite_deleted.deleted_at.is_none() && infinite_deleted.blocked_at.is_none());
    let infinite_blocked = store.by_id(b).await.unwrap().unwrap();
    assert!(infinite_blocked.blocked_at.is_none() && infinite_blocked.deleted_at.is_none());
    let real = store.by_email("real@sraw11.test").await.unwrap().unwrap();
    assert_eq!(
        real.blocked_at,
        vezha_domain::datetime::from_unix(1_904_281_689, 123_456_000),
        "an instant is read as it is, to the microsecond"
    );
}

/// A read that gates access, under attack: the sessions of its pool are terminated every few milliseconds while six workers ask for
/// an account that IS there. Every answer is the true row or an error; `None` (no such account) is never an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_user_lookup_is_an_error_and_never_no_such_user() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = RealAccountFixture::connect(db.url()).await;
    let id = fixture
        .account(AccountSpec::live("hammer@sraw11.test"))
        .await;
    let victim = Arc::new(PgAccounts::new(db.pool(4), db.pool(2)));
    let stop = Arc::new(AtomicBool::new(false));
    let killer = {
        let stop = stop.clone();
        let mut probe = db.connection().await;
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let _ = probe
                    .batch_execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                          WHERE datname = current_database() AND pid <> pg_backend_pid() \
                            AND application_name = ''",
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(7)).await;
            }
        })
    };
    let mut workers = Vec::new();
    for _ in 0..6 {
        let victim = victim.clone();
        workers.push(tokio::spawn(async move {
            let (mut answers, mut errors) = (0u32, 0u32);
            for _ in 0..150 {
                match victim.by_email("hammer@sraw11.test").await {
                    Ok(Some(row)) => {
                        assert_eq!(row.id, id);
                        answers += 1;
                    }
                    Ok(None) => panic!("a failed lookup by e-mail was read as no such user"),
                    Err(_) => errors += 1,
                }
                match victim.by_id(id).await {
                    Ok(Some(row)) => {
                        assert_eq!(row.email, "hammer@sraw11.test");
                        answers += 1;
                    }
                    Ok(None) => panic!("a failed lookup by id was read as no such user"),
                    Err(_) => errors += 1,
                }
            }
            (answers, errors)
        }));
    }
    let (mut answers, mut errors) = (0, 0);
    for worker in workers {
        let (a, e) = worker
            .await
            .expect("a worker never panics: no wrong answer was seen");
        answers += a;
        errors += e;
    }
    stop.store(true, Ordering::SeqCst);
    killer.await.unwrap();
    assert!(
        errors > 0,
        "the sessions were never killed under a call: the hammer proved nothing ({answers} answers)"
    );
    assert!(answers > 0, "no call was ever answered");
    let mut recovered = false;
    for _ in 0..20 {
        if matches!(victim.by_email("hammer@sraw11.test").await, Ok(Some(_))) {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(recovered, "the store did not recover after the attack");
    eprintln!("accounts gate hammer: {answers} answers, {errors} errors, no wrong answer");
}

/// A missing `app_users` is an error of every read and every write, never an empty answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_missing_table_is_an_error_of_every_call_and_never_an_answer() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, _fixture) = world(&db).await;
    plant(&db, "DROP TABLE app_users CASCADE").await;
    assert!(store.by_email("x@y.test").await.is_err(), "by_email");
    assert!(store.by_id(Uuid::new_v4()).await.is_err(), "by_id");
    assert!(
        store.set_admin_flag(Uuid::new_v4(), true).await.is_err(),
        "set_admin_flag"
    );
    let failed = store
        .provision(&user("a@b.test", "A"))
        .await
        .err()
        .expect("provision");
    assert_eq!(failed.step, ProvisionStep::Upsert);
    let accepted = store.accept_invitations(Uuid::new_v4(), "a@b.test").await;
    assert_eq!(
        accepted.expect_err("accept").sqlstate.as_deref(),
        Some("42P01"),
        "the failure of an acceptance names the SQLSTATE and nothing else"
    );
}

/// The legacy read is absent ONLY for an undefined table. A table that exists with another shape is an error, never "no such user"; so is
/// one of the two tables missing (the join names both: the first the server cannot find is the undefined table, which the old code read
/// as absent too).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_read_is_absent_for_an_undefined_table_and_an_error_for_anything_else() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db).await;
    assert!(store.legacy_by_email("a@b.test").await.unwrap().is_none());
    fixture
        .legacy(&[LegacyUser {
            id: Uuid::new_v4(),
            customer: Uuid::new_v4(),
            email: "a@b.test".to_string(),
            password_hash: "h".to_string(),
            name: "A".to_string(),
            admin: false,
            level: "Total".to_string(),
            paused: false,
        }])
        .await;
    assert!(store.legacy_by_email("a@b.test").await.unwrap().is_some());
    // one table gone: the old statement failed with 42P01, which it read as absent; so does this
    plant(&db, "DROP TABLE customers CASCADE").await;
    assert!(
        store.legacy_by_email("a@b.test").await.unwrap().is_none(),
        "a missing table of the pair is the undefined table"
    );
    // a table of another shape: an error, not an answer
    plant(
        &db,
        "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, platform_paused boolean NOT NULL DEFAULT false)",
    )
    .await;
    assert!(
        store.legacy_by_email("a@b.test").await.is_err(),
        "a column the read needs is missing: an error, never `no such user`"
    );
    // two users for one e-mail in two cases: the old `query_opt` failed on two rows, so does this
    plant(
        &db,
        "DROP TABLE customers; DROP TABLE users; \
         CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
         CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text NOT NULL, password_hash text NOT NULL, name text NOT NULL, \
           is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
         INSERT INTO customers (id, license_level) VALUES ('a1000000-0000-4000-8000-000000000001', 'Total'); \
         INSERT INTO users (id, customer_id, email, password_hash, name) VALUES \
           ('a2000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000001', 'Two@x.test', 'h', 'one'), \
           ('a2000000-0000-4000-8000-000000000002', 'a1000000-0000-4000-8000-000000000001', 'two@X.test', 'h', 'two')",
    )
    .await;
    assert!(
        store.legacy_by_email("two@x.test").await.is_err(),
        "two legacy users for one e-mail are an error, as `query_opt` made them"
    );
}

/// The acceptance is ONE unit: the last statement (the delete of the invitations) fails, so the memberships written before it are
/// undone: nothing is granted and everything is still pending. The failure names the SQLSTATE of the planted trigger.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_acceptance_that_fails_at_its_end_grants_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let person = fx.account(AccountSpec::live("unit@sraw11.test")).await;
    let (a, b) = (fx.cluster().await, fx.cluster().await);
    fx.invite(a, "unit@sraw11.test", "Admin").await;
    fx.invite(b, "unit@sraw11.test", "Viewer").await;
    plant(
        &db,
        "CREATE FUNCTION sraw11_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
         CREATE TRIGGER sraw11_refuse_delete BEFORE DELETE ON cluster_invitations FOR EACH ROW EXECUTE FUNCTION sraw11_refuse();",
    )
    .await;
    let failure = store
        .accept_invitations(person, "unit@sraw11.test")
        .await
        .expect_err("the unit fails");
    assert_eq!(failure.sqlstate.as_deref(), Some("P0001"));
    assert!(
        fx.roles_of(person).await.is_empty(),
        "the memberships written before the failing delete are undone"
    );
    assert_eq!(
        fx.pending_of("unit@sraw11.test").await.len(),
        2,
        "both invitations are still pending"
    );
    // the plant gone, the same call accepts both
    plant(
        &db,
        "DROP TRIGGER sraw11_refuse_delete ON cluster_invitations",
    )
    .await;
    let got = store
        .accept_invitations(person, "unit@sraw11.test")
        .await
        .expect("accept");
    assert_eq!(got.len(), 2);
    assert!(fx.pending_of("unit@sraw11.test").await.is_empty());
}

/// A DEFERRED constraint that raises at COMMIT: the two autocommit writes of the port (`set_admin_flag` and the provisioning upsert) must
/// fail, not answer `Ok` for a write the server rolled back (S-RAW-12: `get_result` drops the stream that carries the COMMIT; `execute`
/// reads it). The unit of the acceptance is a transaction whose COMMIT is a statement of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_write_the_server_rolls_back_at_commit_is_an_error_and_never_an_answer() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let id = fx.account(AccountSpec::live("commit@sraw11.test")).await;
    plant(
        &db,
        "CREATE FUNCTION sraw11_late() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted at commit' USING ERRCODE = 'P0001'; END $$; \
         CREATE CONSTRAINT TRIGGER sraw11_late_users AFTER INSERT OR UPDATE ON app_users DEFERRABLE INITIALLY DEFERRED \
           FOR EACH ROW EXECUTE FUNCTION sraw11_late();",
    )
    .await;
    assert!(
        store.set_admin_flag(id, true).await.is_err(),
        "the flag write the server rolled back at COMMIT was answered `Ok`"
    );
    assert!(
        !fx.stored(id).await.expect("row").is_admin,
        "nothing changed"
    );
    let failed = store
        .provision(&user("late@sraw11.test", "Late"))
        .await
        .err()
        .expect("the upsert the server rolled back at COMMIT was answered `Ok`");
    assert_eq!(failed.step, ProvisionStep::Upsert);
    assert!(
        store.by_email("late@sraw11.test").await.unwrap().is_none(),
        "nothing was stored"
    );
    // the same constraint on the memberships: the acceptance (a transaction) fails at its COMMIT
    plant(
        &db,
        "DROP TRIGGER sraw11_late_users ON app_users; \
         CREATE CONSTRAINT TRIGGER sraw11_late_members AFTER INSERT OR UPDATE ON cluster_members DEFERRABLE INITIALLY DEFERRED \
           FOR EACH ROW EXECUTE FUNCTION sraw11_late();",
    )
    .await;
    let cluster = fx.cluster().await;
    fx.invite(cluster, "commit@sraw11.test", "Viewer").await;
    let failure = store
        .accept_invitations(id, "commit@sraw11.test")
        .await
        .expect_err("the acceptance the server rolled back at COMMIT was answered `Ok`");
    assert_eq!(failure.sqlstate.as_deref(), Some("P0001"));
    assert!(fx.roles_of(id).await.is_empty());
    assert_eq!(fx.pending_of("commit@sraw11.test").await.len(), 1);
}

/// An invitation that arrives while the unit runs is not consumed: the unit deletes the ids it READ, never "every invitation of the
/// e-mail" (the old statement's snapshot said the same). A trigger on the memberships makes a NEW grantable invitation of the same e-mail
/// in the middle of the unit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_invitation_that_arrives_during_the_unit_stays_pending() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let person = fx.account(AccountSpec::live("late@arrival.test")).await;
    let (first, second) = (fx.cluster().await, fx.cluster().await);
    fx.invite(first, "late@arrival.test", "Viewer").await;
    plant(
        &db,
        &format!(
            "CREATE FUNCTION sraw11_arrive() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
               INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) \
               SELECT gen_random_uuid(), '{second}', 'late@arrival.test', 'Admin', owner_id FROM clusters WHERE id = '{second}'; \
               RETURN NEW; END $$; \
             CREATE TRIGGER sraw11_arrive_member AFTER INSERT ON cluster_members FOR EACH ROW EXECUTE FUNCTION sraw11_arrive();"
        ),
    )
    .await;
    let got = store
        .accept_invitations(person, "late@arrival.test")
        .await
        .expect("accept");
    assert_eq!(got.len(), 1, "the unit granted what it read");
    assert_eq!(
        fx.pending_of("late@arrival.test").await,
        vec![(second, "Admin".to_string())],
        "the invitation that arrived during the unit is still pending"
    );
    assert_eq!(fx.roles_of(person).await.len(), 1);
}

/// N first sign-ins of ONE person at once (the same id, the token's `sub`, and the same e-mail): exactly one account, every caller served
/// (the loser of the race on the primary key is retried once and finds the winner's row).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn many_first_sign_ins_of_one_person_store_one_account_and_serve_every_caller() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    for round in 0..6 {
        let email = format!("racer{round}@sraw11.test");
        let first = user(&email, "Racer");
        let mut tasks = Vec::new();
        for n in 0..24 {
            let store = store.clone();
            let mut candidate = first.clone();
            candidate.name = format!("Racer {n}");
            tasks.push(tokio::spawn(
                async move { store.provision(&candidate).await },
            ));
        }
        let mut served = 0;
        for task in tasks {
            match task.await.expect("a task") {
                Ok(Some(row)) => {
                    assert_eq!(row.id, first.id);
                    assert_eq!(row.email, email);
                    served += 1;
                }
                Ok(None) => panic!("a stored row was not read back"),
                Err(e) => panic!("a caller of the race was refused: {e}"),
            }
        }
        assert_eq!(served, 24, "every caller is served");
        let stored = fx.stored(first.id).await.expect("the account");
        assert_eq!(stored.email, email);
        assert_eq!(
            store.by_email(&email).await.unwrap().map(|u| u.id),
            Some(first.id),
            "ONE account for the e-mail"
        );
    }
}

async fn parked_upserts(conn: &mut diesel_async::AsyncPgConnection) -> i64 {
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
    .expect("count the parked upserts");
    rows[0].n
}

/// The race the provisioning retry exists for, made to happen EVERY round: a trigger parks every upsert of the e-mail before its check, on
/// an advisory lock this test holds, so the two statements pass the speculative check together and collide on the PRIMARY key (the
/// statement arbitrates `email` only). The loser must be retried once and find the winner's row: both calls are served, one account. A
/// provisioning that does not retry (the mutant of the QA) answers the loser with the unique violation in about half the rounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_loser_of_a_race_on_the_primary_key_is_retried_and_served() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    plant(
        &db,
        "CREATE FUNCTION sraw11_barrier() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_lock_shared(72411); PERFORM pg_advisory_unlock_shared(72411); RETURN NEW; END $$; \
         CREATE TRIGGER sraw11_barrier BEFORE INSERT ON app_users FOR EACH ROW \
         WHEN (NEW.email LIKE 'barrier.%@sraw11.test') EXECUTE FUNCTION sraw11_barrier()",
    )
    .await;
    let mut holder = db.connection().await;
    let mut watcher = db.connection().await;
    for round in 0..10 {
        let email = format!("barrier.{round}@sraw11.test");
        let first = user(&email, "Racer");
        holder
            .batch_execute("SELECT pg_advisory_lock(72411)")
            .await
            .expect("close the barrier");
        let mut tasks = Vec::new();
        for n in 0..2 {
            let store = store.clone();
            let mut candidate = first.clone();
            candidate.name = format!("Racer {n}");
            tasks.push(tokio::spawn(
                async move { store.provision(&candidate).await },
            ));
        }
        for _ in 0..200 {
            if parked_upserts(&mut watcher).await >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        holder
            .batch_execute("SELECT pg_advisory_unlock(72411)")
            .await
            .expect("open the barrier");
        for task in tasks {
            match task.await.expect("a task") {
                Ok(Some(row)) => assert_eq!(row.id, first.id),
                Ok(None) => panic!("round {round}: a stored row was not read back"),
                Err(e) => panic!("round {round}: a caller of the race was refused: {e}"),
            }
        }
        assert_eq!(fx.stored(first.id).await.expect("the account").email, email);
        assert_eq!(
            store.by_email(&email).await.unwrap().map(|u| u.id),
            Some(first.id),
            "ONE account for the e-mail"
        );
    }
}

/// N accepts of ONE invitation at once (two sign-ins of one person, many tabs): every call is served, exactly one membership, no
/// invitation left.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn many_accepts_of_one_invitation_leave_one_membership_and_no_invitation() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    for round in 0..8 {
        let email = format!("tabs{round}@sraw11.test");
        let person = fx.account(AccountSpec::live(&email)).await;
        let cluster = fx.cluster().await;
        fx.invite(cluster, &email, "Manager").await;
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (store, email) = (store.clone(), email.clone());
            tasks.push(tokio::spawn(async move {
                store.accept_invitations(person, &email).await
            }));
        }
        let mut granted = 0;
        for task in tasks {
            match task.await.expect("a task") {
                Ok(rows) => granted += rows.len(),
                Err(f) => panic!("a caller of the race failed: {f:?}"),
            }
        }
        assert!(granted >= 1, "one caller at least took the invitation");
        assert_eq!(
            fx.roles_of(person).await,
            vec![(cluster, "Manager".to_string())],
            "exactly one membership"
        );
        assert!(
            fx.pending_of(&email.to_lowercase()).await.is_empty(),
            "no invitation left"
        );
    }
}

/// `RepoError` is what the port answers for a read of an account whose pool has no connection: the class that says "nothing ran" (the
/// route answers 503), never an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pool_with_no_database_behind_it_is_unavailable_for_every_call() {
    let _ = NEEDS_DATABASE;
    let config = common::config("postgres://postgres@127.0.0.1:1/none?sslmode=disable", 1);
    let pool = vezha_adapter_postgres::PgPool::build(&config).expect("a lazy pool");
    let store = PgAccounts::new(pool.clone(), pool);
    assert!(matches!(
        store.by_email("a@b.test").await,
        Err(RepoError::Unavailable(_))
    ));
    assert!(matches!(
        store.by_id(Uuid::new_v4()).await,
        Err(RepoError::Unavailable(_))
    ));
    assert!(matches!(
        store.set_admin_flag(Uuid::new_v4(), true).await,
        Err(RepoError::Unavailable(_))
    ));
    let failed = store
        .provision(&user("a@b.test", "A"))
        .await
        .err()
        .expect("provision");
    assert!(matches!(failed.error, RepoError::Unavailable(_)));
    assert_eq!(
        store
            .accept_invitations(Uuid::new_v4(), "a@b.test")
            .await
            .expect_err("accept")
            .sqlstate,
        None,
        "no connection, no SQLSTATE"
    );
}
