//! VEZHA-29 S-RAW-7: the contract suites of the server registry and the agent runtime ports
//! (`vezha_application::testing::{port_contract_server_registry, port_contract_agent_runtime}`), the same text that runs against the
//! in-memory doubles in the application crate, run against the REAL adapters on a database of their own (the baseline schema,
//! `common::favorites_db`). A double and an adapter that disagree on one line are a bug in one of them. Database tier (`#[ignore]`d).
//!
//! Then the adapters' own facts that the ports do not express:
//!
//! * the DELETE of a server is atomic (the contract plants a refusing trigger at each of its four steps and checks the legacy row too),
//!   and it WAITS for a reconnect mint that holds the server row (`FOR KEY SHARE`), so the mint's unified code is swept with the server;
//! * the take of a bootstrap token is the one statement: forty concurrent takers over two pools, exactly one winner;
//! * the pin: forty concurrent hellos from forty addresses on a server that must stay put, one winner, and every answer is the winner's;
//! * FAIL CLOSED, the hammer: with the sessions of the runtime's pool killed under it, every answer of the reads that gate an agent
//!   (`policy_row` with the owner's mismatch policy, `licence_facts`, `geo_rules`, `cert_revoked`, `take_bootstrap_token`) is the true one or an error,
//!   never another answer; and a table a read depends on that is missing is an error of that read, never an empty answer.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use common::sraw7_db::{RealAgentFixture, RealRegistryFixture};
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::functions::current_setting;
use vezha_adapter_postgres::{PgAgentRuntime, PgPool, PgServerRegistry};
use vezha_application::agent_runtime::AgentRuntime;
use vezha_application::server_registry::{ServerRegistry, ServerUpdate};
use vezha_application::testing::{
    AccountMark, AgentFixture, RegistryFixture, port_contract_agent_runtime,
    port_contract_server_registry,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_server_registry_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let registry = PgServerRegistry::new(db.pool(4), db.pool(2));
    let fixture = RealRegistryFixture::connect(db.url()).await;
    port_contract_server_registry(&registry, &fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_agent_runtime_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtime = PgAgentRuntime::new(db.pool(4));
    let fixture = RealAgentFixture::connect(db.url()).await;
    port_contract_agent_runtime(&runtime, &fixture).await;
}

/// The delete takes the row lock FIRST: a reconnect mint that holds the server row (`FOR KEY SHARE`) and writes its unified code finishes
/// before the delete's first statement, so the code is swept with the server; the delete waits, it does not fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_delete_waits_for_a_mint_that_holds_the_row_and_sweeps_its_code() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let registry = Arc::new(PgServerRegistry::new(db.pool(4), db.pool(2)));
    let fixture = RealRegistryFixture::connect(db.url()).await;
    let cluster = fixture.cluster().await;
    let server = fixture.server(cluster, "minted-against").await;
    // the mint: its transaction holds the row FOR KEY SHARE and has written the unified code, not committed
    let mut mint = db.connection().await;
    mint.batch_execute(&format!(
        "BEGIN; SELECT 1 FROM servers WHERE id = '{server}' FOR KEY SHARE; \
         INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('server_reconnect', '{server}', '999999', now() + interval '1 hour');"
    ))
    .await
    .expect("the mint's transaction");
    let deleting = {
        let registry = registry.clone();
        tokio::spawn(async move { registry.delete(server).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !deleting.is_finished(),
        "the delete waits for the mint's lock"
    );
    mint.batch_execute("COMMIT")
        .await
        .expect("the mint commits");
    deleting
        .await
        .expect("the task")
        .expect("the delete finishes");
    let held = fixture.held(server).await;
    assert_eq!(
        (held.server, held.codes),
        (false, 0),
        "the code the mint wrote before the delete took the row is gone with the server"
    );
}

/// The take is ONE statement: of forty takers over two pools exactly one gets the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_takers_over_two_pools_get_one_token() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtimes = [
        Arc::new(PgAgentRuntime::new(db.pool(6))),
        Arc::new(PgAgentRuntime::new(db.pool(6))),
    ];
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, "Allow").await;
    let cluster = fixture.cluster(owner, None).await;
    let server = fixture.server(cluster).await;
    for round in 0..5u8 {
        let hash = vec![round; 32];
        runtimes[0]
            .issue_bootstrap_token(hash.clone(), server, 30)
            .await
            .expect("issue");
        let mut takers = Vec::new();
        for n in 0..40 {
            let (runtime, hash) = (runtimes[n % 2].clone(), hash.clone());
            takers.push(tokio::spawn(async move {
                runtime.take_bootstrap_token(hash, server).await
            }));
        }
        let mut winners = 0;
        for taker in takers {
            if taker.await.expect("the task").expect("a take").is_some() {
                winners += 1;
            }
        }
        assert_eq!(
            winners, 1,
            "round {round}: exactly one taker gets the token"
        );
        assert_eq!(fixture.bootstrap_rows(server).await, 0);
    }
}

/// Forty hellos from forty addresses race for the first pin of a server that must stay put: one address is stored, and every answer says it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_first_pins_of_a_server_that_must_stay_put_store_one_address_and_every_answer_is_that_one()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtime = Arc::new(PgAgentRuntime::new(db.pool(8)));
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, "Reject").await;
    let cluster = fixture.cluster(owner, None).await;
    let server = fixture.server(cluster).await;
    fixture
        .mark_server(server, false, "Active", None, false)
        .await;
    let mut pins = Vec::new();
    for n in 0..40 {
        let runtime = runtime.clone();
        pins.push(tokio::spawn(async move {
            runtime
                .pin_address(server, &format!("198.51.100.{n}"))
                .await
        }));
    }
    let mut answers = Vec::new();
    for pin in pins {
        answers.push(
            pin.await
                .expect("the task")
                .expect("a pin")
                .expect("the server is there"),
        );
    }
    let stored = fixture
        .marks(server)
        .await
        .pinned_ip
        .expect("one address was stored");
    for answer in &answers {
        assert_eq!(answer.pinned_ip, stored, "every answer is what stands");
        assert!(!answer.ip_stick_mode);
    }
}

/// FAIL CLOSED: the sessions of the runtime's pool are killed under the reads that gate an agent; every answer is the true one or an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_gate_read_is_an_error_and_never_an_answer() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, "Reject").await;
    let cluster = fixture.cluster(owner, Some(r#"["cpu"]"#)).await;
    let server = fixture.server(cluster).await;
    fixture
        .licence(server, "Total", -1, 30, -1, (true, false, false, false))
        .await;
    fixture.geo_block(Some(owner), "Country", "US", "").await;
    fixture.geo_block(None, "Country", "RU", "Ingress").await;
    let setup = PgAgentRuntime::new(db.pool(2));
    setup
        .revoke_cert("abc123", None, "hammer")
        .await
        .expect("revoke");
    let policy = setup.policy_row(server).await.unwrap().unwrap();
    let licence = setup.licence_facts(server).await.unwrap().unwrap();
    let geo = setup.geo_rules(owner).await.unwrap();
    assert_eq!(geo.len(), 2);

    let victim = Arc::new(PgAgentRuntime::new(db.pool(4)));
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
        let (victim, policy, licence, geo) =
            (victim.clone(), policy.clone(), licence.clone(), geo.clone());
        workers.push(tokio::spawn(async move {
            let (mut answers, mut errors) = (0u32, 0u32);
            for _ in 0..120 {
                match victim.policy_row(server).await {
                    Ok(Some(row)) => {
                        assert_eq!(row, policy, "an answer that is not the true one");
                        answers += 1;
                    }
                    Ok(None) => panic!("a failed policy read was read as no server"),
                    Err(_) => errors += 1,
                }
                match victim.licence_facts(server).await {
                    Ok(Some(facts)) => {
                        assert_eq!(facts.assignments.len(), licence.assignments.len());
                        assert_eq!(facts.assignments[0].level, "Total");
                        answers += 1;
                    }
                    Ok(None) => panic!("a failed licence read was read as no licence"),
                    Err(_) => errors += 1,
                }
                match victim.geo_rules(owner).await {
                    Ok(rules) => {
                        assert_eq!(
                            rules.len(),
                            geo.len(),
                            "a failed geo read was read as fewer rules"
                        );
                        answers += 1;
                    }
                    Err(_) => errors += 1,
                }
                // (the owner's mismatch policy is a column of the policy row since S-RAW-7b: `row == policy` above compares it, and a
                // failed read of it is the row's error, never "no account")
                match victim.cert_revoked("abc123").await {
                    Ok(true) => answers += 1,
                    Ok(false) => panic!("a failed revocation read was read as not revoked"),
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
    killer.await.expect("the killer");
    assert!(
        answers > 0,
        "nothing was ever answered: the hammer proved nothing"
    );
    assert!(
        errors > 0,
        "the sessions were never killed under a call ({answers} answers)"
    );
    eprintln!("agent runtime gate hammer: {answers} answers, {errors} errors, no wrong answer");
}

/// A bootstrap token taken while the sessions die is taken or still there: never lost to a failed statement that reported success.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_taken_under_killed_sessions_is_taken_or_still_there() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, "Allow").await;
    let cluster = fixture.cluster(owner, None).await;
    let server = fixture.server(cluster).await;
    // the QUIET pool: its sessions are named, and the killer below ends only the sessions that have no name (a plain pool would be
    // killed with the victim, and "the quiet pool can answer" would depend on where the next kill falls: it failed on a 2-vCPU runner)
    let setup = PgAgentRuntime::new(db.quiet_pool(2));
    let victim = PgAgentRuntime::new(db.pool(4));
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
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };
    let (mut taken, mut failed) = (0, 0);
    for n in 0..60u8 {
        let hash = vec![n; 32];
        // the quiet pool is not touched by the killer: the token is stored, and the victim's take is the only call that is attacked
        setup
            .issue_bootstrap_token(hash.clone(), server, 30)
            .await
            .expect("the quiet pool stores the token");
        match victim.take_bootstrap_token(hash.clone(), server).await {
            Ok(Some(_)) => {
                taken += 1;
                // a token that was reported taken is gone: the quiet pool finds nothing to take
                assert!(
                    matches!(setup.take_bootstrap_token(hash, server).await, Ok(None)),
                    "a token reported taken is still there"
                );
            }
            Ok(None) => panic!("a stored, live token was read as no token"),
            Err(_) => {
                failed += 1;
                // the answer was an error: the token is either spent (the statement ran) or untouched; never half of one
                let again = setup.take_bootstrap_token(hash, server).await;
                assert!(again.is_ok(), "the quiet pool can answer: {again:?}");
            }
        }
    }
    stop.store(true, Ordering::SeqCst);
    killer.await.expect("the killer");
    eprintln!("token take under killed sessions: {taken} taken, {failed} failed");
}

/// What the killer of the hammers spares: it ends the sessions that have NO name, so the pool that must answer while it runs reports one
/// (`FavoritesDb::quiet_pool`), and the pool under attack reports none (a quiet pool that lost its name is killed with the victim again).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_quiet_pool_of_a_hammer_has_a_name_and_the_pool_under_attack_has_none() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let name_of = |pool: PgPool| async move {
        let mut conn = pool.get().await.expect("a session");
        diesel::select(current_setting("application_name"))
            .get_result::<String>(&mut *conn)
            .await
            .expect("the name of the session")
    };
    assert_eq!(name_of(db.quiet_pool(1)).await, "quiet");
    assert_eq!(name_of(db.pool(1)).await, "");
}

/// A table a read depends on that is missing is an error of that read, never an empty answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_missing_table_is_an_error_of_every_read_and_never_an_empty_answer() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtime = PgAgentRuntime::new(db.pool(2));
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, "Allow").await;
    let cluster = fixture.cluster(owner, None).await;
    let server = fixture.server(cluster).await;
    let mut probe = db.connection().await;
    for table in [
        "geo_blocks",
        "global_geo_blocks",
        "licenses",
        "bootstrap_tokens",
        "ca_credentials",
        "revoked_agent_certs",
    ] {
        probe
            .batch_execute(&format!("ALTER TABLE {table} RENAME TO {table}_x"))
            .await
            .expect("rename");
        let failed = match table {
            "geo_blocks" | "global_geo_blocks" => runtime.geo_rules(owner).await.is_err(),
            "licenses" => runtime.licence_facts(server).await.is_err(),
            "bootstrap_tokens" => runtime
                .take_bootstrap_token(vec![1; 32], server)
                .await
                .is_err(),
            "ca_credentials" => runtime.load_ca().await.is_err(),
            _ => runtime.cert_revoked("abc").await.is_err(),
        };
        assert!(
            failed,
            "with `{table}` missing the read is an error, not an empty answer"
        );
        probe
            .batch_execute(&format!("ALTER TABLE {table}_x RENAME TO {table}"))
            .await
            .expect("rename back");
    }
}

/// The hello's write is an ERROR when it fails (the caller decides it is best effort; the port does not hide it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_write_that_fails_is_an_error_of_the_port() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtime = PgAgentRuntime::new(db.pool(2));
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, "Allow").await;
    let cluster = fixture.cluster(owner, None).await;
    let server = fixture.server(cluster).await;
    let mut probe = db.connection().await;
    probe
        .batch_execute(
            "CREATE FUNCTION sraw7_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'sraw7 refuses'; END $$; \
             CREATE TRIGGER sraw7_refuse_update BEFORE UPDATE ON servers FOR EACH ROW EXECUTE FUNCTION sraw7_refuse();",
        )
        .await
        .expect("plant");
    let hello = vezha_application::agent_runtime::HelloRecord {
        agent_version: Some("1".into()),
        arch: None,
        last_ip: None,
        has_gui: false,
    };
    assert!(runtime.record_hello(server, hello).await.is_err());
    assert!(runtime.touch_last_seen(server).await.is_err());
    assert!(runtime.pin_address(server, "198.51.100.1").await.is_err());
    let _ = ServerUpdate {
        name: None,
        ingest_mode: None,
        alias: vezha_application::server_registry::AliasChange::Keep,
    };
    let _ = Uuid::nil();
}

/// The calendar day a licence is judged by is the DATABASE's (VEZHA-180), not the UTC day the driver's session would give: in a database
/// whose zone is a day apart from UTC, the facts of a pool built with `with_database_time_zone` carry the database's date, and the facts
/// of an ordinary pool of this adapter carry the driver's UTC date (the property the agent runtime's pool exists to avoid).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_day_is_the_databases_in_a_zone_apart_from_utc() {
    let _ = NEEDS_DATABASE;
    let mut apart = 0;
    for (zone, offset_hours) in [("Etc/GMT+12", -12i64), ("Pacific/Kiritimati", 14)] {
        let db = FavoritesDb::create().await;
        db.connection()
            .await
            .batch_execute(&format!(
                "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET timezone TO %L', current_database(), '{zone}'); END $$"
            ))
            .await
            .expect("the database's zone");
        let fixture = RealAgentFixture::connect(db.url()).await;
        let owner = fixture.account(AccountMark::Active, "Allow").await;
        let cluster = fixture.cluster(owner, None).await;
        let server = fixture.server(cluster).await;
        fixture
            .licence(server, "Total", -1, 30, -1, (true, false, false, false))
            .await;
        let of_the_database = PgAgentRuntime::new(
            vezha_adapter_postgres::PgPool::build(&db.config(2).with_database_time_zone())
                .expect("a pool"),
        );
        let ordinary = PgAgentRuntime::new(db.pool(2));
        // the instant is read around the two reads: the day may turn between them, so the expectation is a set of two days
        let before = time::OffsetDateTime::now_utc();
        let facts = of_the_database
            .licence_facts(server)
            .await
            .expect("the read")
            .expect("facts");
        let plain = ordinary
            .licence_facts(server)
            .await
            .expect("the read")
            .expect("facts");
        let after = time::OffsetDateTime::now_utc();
        let day_in = |at: time::OffsetDateTime, hours: i64| {
            vezha_domain::datetime::Day::from_date((at + time::Duration::hours(hours)).date())
                .expect("a day")
        };
        let zone_days = [day_in(before, offset_hours), day_in(after, offset_hours)];
        let utc_days = [day_in(before, 0), day_in(after, 0)];
        assert!(
            zone_days.contains(&facts.judged_on),
            "{zone}: the database's day {zone_days:?}, judged on {:?}",
            facts.judged_on
        );
        assert!(
            utc_days.contains(&plain.judged_on),
            "{zone}: an ordinary pool of the adapter sees the driver's UTC day {utc_days:?}, judged on {:?}",
            plain.judged_on
        );
        if zone_days.iter().all(|day| !utc_days.contains(day)) {
            apart += 1;
        }
    }
    assert!(
        apart >= 1,
        "one of the two zones is a day apart from UTC at every hour of the day"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// S-RAW-7b (QF-3 of the S-RAW-7 QA: the plant "the pin rewrites an address that already stands" survived the developer's suites)

#[derive(diesel::QueryableByName)]
struct RowVersion {
    #[diesel(sql_type = diesel::sql_types::Text)]
    v: String,
}

/// The row's `xmin`: it moves when a row version is written, and it is the only thing a rewrite of the same value changes.
async fn row_version(conn: &mut diesel_async::AsyncPgConnection, server: Uuid) -> String {
    use diesel_async::RunQueryDsl;
    diesel::sql_query(format!(
        "SELECT xmin::text AS v FROM servers WHERE id = '{server}'"
    ))
    .get_result::<RowVersion>(conn)
    .await
    .expect("the row version")
    .v
}

/// `pin_address` writes ONLY when the row has to change (the port's rule): the 30 s refresh of a steady stream calls it with the address
/// that already stands, and a write there would be a row version and a row lock on `servers` per stream per 30 s (167 a second at 5,000
/// agents). Stick mode on and the same address: no version; another address: one. Stick mode off and an address stored: no version
/// whatever comes. Stick mode off and no address: the first one is written, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pin_that_already_stands_writes_no_row_version() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtime = PgAgentRuntime::new(db.pool(2));
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, "Allow").await;
    let cluster = fixture.cluster(owner, None).await;
    let server = fixture.server(cluster).await;
    let mut conn = db.connection().await;

    fixture
        .mark_server(server, false, "Active", Some("198.51.100.1"), true)
        .await;
    let before = row_version(&mut conn, server).await;
    for _ in 0..5 {
        let stands = runtime
            .pin_address(server, "198.51.100.1")
            .await
            .expect("the pin")
            .expect("the row");
        assert_eq!(stands.pinned_ip, "198.51.100.1");
    }
    assert_eq!(
        row_version(&mut conn, server).await,
        before,
        "stick mode on, the address that stands: no row version"
    );
    runtime
        .pin_address(server, "198.51.100.2")
        .await
        .expect("the pin");
    assert_ne!(
        row_version(&mut conn, server).await,
        before,
        "stick mode on, another address: written"
    );

    fixture
        .mark_server(server, false, "Active", Some("203.0.113.9"), false)
        .await;
    let before = row_version(&mut conn, server).await;
    for address in ["203.0.113.9", "198.51.100.77"] {
        let stands = runtime
            .pin_address(server, address)
            .await
            .expect("the pin")
            .expect("the row");
        assert_eq!(stands.pinned_ip, "203.0.113.9", "what stands is returned");
    }
    assert_eq!(
        row_version(&mut conn, server).await,
        before,
        "stick mode off, an address stored: nothing written whatever address comes"
    );

    fixture
        .mark_server(server, false, "Active", None, false)
        .await;
    let before = row_version(&mut conn, server).await;
    runtime
        .pin_address(server, "192.0.2.5")
        .await
        .expect("the pin");
    let written = row_version(&mut conn, server).await;
    assert_ne!(
        written, before,
        "stick mode off, no address: the first one is written"
    );
    runtime
        .pin_address(server, "192.0.2.6")
        .await
        .expect("the pin");
    assert_eq!(
        row_version(&mut conn, server).await,
        written,
        "and only once"
    );
}

/// FAIL CLOSED (S-RAW-7b): the owner's mismatch policy rides on the policy row now. A stored NULL (the column is NOT NULL in the schema;
/// a legacy database may differ) is a read that FAILED, an error of the row, never "no policy" (which the domain reads as Allow): the
/// hello is refused with the fixed database failure, as it was when the policy was a statement of its own. An owner with an account
/// and a text is read; the error does not poison the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_null_mismatch_policy_is_an_error_of_the_policy_row_and_never_no_policy() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtime = PgAgentRuntime::new(db.pool(2));
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, "Reject").await;
    let cluster = fixture.cluster(owner, None).await;
    let server = fixture.server(cluster).await;
    let other_owner = fixture.account(AccountMark::Active, "Ignore").await;
    let other_cluster = fixture.cluster(other_owner, None).await;
    let other_server = fixture.server(other_cluster).await;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "ALTER TABLE app_users ALTER COLUMN ip_mismatch_policy DROP NOT NULL;
         UPDATE app_users SET ip_mismatch_policy = NULL WHERE id = '{owner}'"
    ))
    .await
    .expect("a NULL policy");
    assert!(
        runtime.policy_row(server).await.is_err(),
        "a NULL policy is an error of the row, not an owner with no policy"
    );
    let row = runtime
        .policy_row(other_server)
        .await
        .expect("the other owner's row")
        .expect("a row");
    assert_eq!(row.ip_mismatch_policy.as_deref(), Some("Ignore"));
    assert!(
        runtime.policy_row(server).await.is_err(),
        "and it stays an error"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// S-RAW-7b (the S-RAW-12 QA): the writes of the two ports that answer from a RETURNING row in AUTOCOMMIT

/// A constraint trigger that raises at COMMIT (`DEFERRABLE INITIALLY DEFERRED`): the statement itself succeeds and returns its row, the
/// COMMIT of the autocommit statement fails. diesel-async's `get_result` takes the first row and DROPS the stream, so it answered `Ok` for a
/// row the server rolled back; `get_results` reads the whole stream and sees the error.
async fn refuse_at_commit(conn: &mut diesel_async::AsyncPgConnection, table: &str, event: &str) {
    conn.batch_execute(&format!(
        "CREATE OR REPLACE FUNCTION sraw7b_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused at commit'; END $$;
         CREATE CONSTRAINT TRIGGER sraw7b_refuse_t AFTER {event} ON {table} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sraw7b_refuse();"
    ))
    .await
    .expect("the deferred trigger");
}

async fn accept_again(conn: &mut diesel_async::AsyncPgConnection, table: &str) {
    conn.batch_execute(&format!("DROP TRIGGER sraw7b_refuse_t ON {table}"))
        .await
        .expect("drop the trigger");
}

/// Every write of the two ports that has a RETURNING and runs OUTSIDE an explicit transaction (the pin, the take of a bootstrap token, the
/// registry's update in its three shapes and the pause) is an ERROR when the COMMIT fails, and nothing of it stands afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_autocommit_write_with_a_returning_is_an_error_when_its_commit_fails() {
    use vezha_application::server_registry::AliasChange;
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtime = PgAgentRuntime::new(db.pool(2));
    let registry = PgServerRegistry::new(db.pool(2), db.pool(2));
    let agent_fixture = RealAgentFixture::connect(db.url()).await;
    let registry_fixture = RealRegistryFixture::connect(db.url()).await;
    let mut conn = db.connection().await;

    // the pin: stick mode off and no address stored, so the statement WRITES
    let owner = agent_fixture.account(AccountMark::Active, "Allow").await;
    let cluster = agent_fixture.cluster(owner, None).await;
    let server = agent_fixture.server(cluster).await;
    agent_fixture
        .mark_server(server, false, "Active", None, false)
        .await;
    refuse_at_commit(&mut conn, "servers", "UPDATE").await;
    assert!(
        runtime.pin_address(server, "192.0.2.5").await.is_err(),
        "pin_address: a pin whose COMMIT failed is an error, not the row it returned"
    );
    accept_again(&mut conn, "servers").await;
    assert_eq!(
        runtime
            .policy_row(server)
            .await
            .expect("the row")
            .expect("a row")
            .pinned_ip,
        "",
        "and nothing was stored"
    );

    // the registry: update (the alias kept, set, cleared) and the pause
    let cluster = registry_fixture.cluster().await;
    let target = registry_fixture.server(cluster, "before").await;
    let before = registry.get(target).await.expect("get").expect("a server");
    refuse_at_commit(&mut conn, "servers", "UPDATE").await;
    for alias in [
        AliasChange::Keep,
        AliasChange::Set("alias".to_string()),
        AliasChange::Clear,
    ] {
        let shape = format!("{alias:?}");
        assert!(
            registry
                .update(
                    target,
                    ServerUpdate {
                        name: Some("after".to_string()),
                        ingest_mode: None,
                        alias,
                    },
                )
                .await
                .is_err(),
            "update ({shape}): an update whose COMMIT failed is an error, not the row it returned"
        );
    }
    assert!(
        registry.set_platform_paused(target, true).await.is_err(),
        "set_platform_paused: the same"
    );
    accept_again(&mut conn, "servers").await;
    let stands = registry.get(target).await.expect("get").expect("a server");
    assert_eq!(
        (stands.name.as_str(), stands.platform_paused),
        (before.name.as_str(), before.platform_paused),
        "and nothing was stored"
    );

    // the take of a bootstrap token: a token whose DELETE was rolled back at COMMIT is NOT taken (it must still be there to take)
    runtime
        .issue_bootstrap_token(vec![9; 32], server, 30)
        .await
        .expect("issue");
    refuse_at_commit(&mut conn, "bootstrap_tokens", "DELETE").await;
    assert!(
        runtime
            .take_bootstrap_token(vec![9; 32], server)
            .await
            .is_err(),
        "take_bootstrap_token: a take whose COMMIT failed is an error, not a grant"
    );
    accept_again(&mut conn, "bootstrap_tokens").await;
    assert!(
        runtime
            .take_bootstrap_token(vec![9; 32], server)
            .await
            .expect("the take")
            .is_some(),
        "and the token is still there to be taken"
    );
}

/// The writes that answer from a COUNT (`execute`) or run in an explicit transaction are immune: `execute` reads to the end of the response
/// and the transaction's COMMIT is awaited. Proved, not assumed: with a trigger that raises at COMMIT on the table each one writes, every
/// one of them is an error too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_other_write_of_the_two_ports_is_an_error_when_its_commit_fails_too() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let runtime = PgAgentRuntime::new(db.pool(2));
    let registry = PgServerRegistry::new(db.pool(2), db.pool(2));
    let agent_fixture = RealAgentFixture::connect(db.url()).await;
    let registry_fixture = RealRegistryFixture::connect(db.url()).await;
    let mut conn = db.connection().await;
    let owner = agent_fixture.account(AccountMark::Active, "Allow").await;
    let cluster = agent_fixture.cluster(owner, None).await;
    let server = agent_fixture.server(cluster).await;
    let hello = || vezha_application::agent_runtime::HelloRecord {
        agent_version: Some("1".into()),
        arch: None,
        last_ip: None,
        has_gui: false,
    };

    refuse_at_commit(&mut conn, "servers", "UPDATE").await;
    assert!(
        runtime.record_hello(server, hello()).await.is_err(),
        "record_hello"
    );
    assert!(
        runtime.touch_last_seen(server).await.is_err(),
        "touch_last_seen"
    );
    accept_again(&mut conn, "servers").await;

    // issue: an explicit transaction (the cleanup and the insert)
    refuse_at_commit(&mut conn, "bootstrap_tokens", "INSERT").await;
    assert!(
        runtime
            .issue_bootstrap_token(vec![1; 32], server, 30)
            .await
            .is_err(),
        "issue_bootstrap_token"
    );
    let far = vezha_domain::datetime::end_of_day(
        vezha_domain::datetime::parse_day("2099-01-01").expect("a day"),
    );
    assert!(
        runtime
            .restore_bootstrap_token(vec![2; 32], server, far)
            .await
            .is_err(),
        "restore_bootstrap_token"
    );
    accept_again(&mut conn, "bootstrap_tokens").await;

    refuse_at_commit(&mut conn, "ca_credentials", "INSERT").await;
    assert!(runtime.insert_ca("cert", "key").await.is_err(), "insert_ca");
    accept_again(&mut conn, "ca_credentials").await;

    refuse_at_commit(&mut conn, "revoked_agent_certs", "INSERT").await;
    assert!(
        runtime.revoke_cert("abc", None, "test").await.is_err(),
        "revoke_cert"
    );
    accept_again(&mut conn, "revoked_agent_certs").await;
    assert!(
        !runtime.cert_revoked("abc").await.expect("a read"),
        "and nothing was stored"
    );

    // the registry's delete: ONE transaction
    let target = registry_fixture
        .server(registry_fixture.cluster().await, "doomed")
        .await;
    refuse_at_commit(&mut conn, "servers", "DELETE").await;
    assert!(registry.delete(target).await.is_err(), "delete");
    accept_again(&mut conn, "servers").await;
    assert!(
        registry.get(target).await.expect("get").is_some(),
        "and the server is still there"
    );
}
