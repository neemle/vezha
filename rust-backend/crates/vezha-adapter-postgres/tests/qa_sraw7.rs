//! VEZHA-29 S-RAW-7 QA (independent, adversarial): the agent runtime and the server registry on a REAL Postgres, attacked where the dev's
//! own suite is thin. Database tier (`#[ignore]`d). Nothing here asserts a wall clock except where the clock IS the subject (a bound, an
//! expiry), and then only as "within / not within" with a wide margin.
//!
//! * T1 every method that gates a decision answers an ERROR (never an answer) when the table it reads is locked and the statement bound
//!   fires, and gives the true answer again once the lock is gone (the pool is not poisoned);
//! * T2 the connection is KILLED exactly between the statements of a multi-statement call (a tap in front of the server relays nothing
//!   of the statement that follows and terminates every backend): `geo_rules`, `pin_address`, `restore_bootstrap_token`,
//!   `issue_bootstrap_token` and every step of the server delete (all or nothing);
//! * T3 the bootstrap token: 200 takers, killed sessions, and the clock at the expiry (a token is never taken at or after its expiry by the
//!   DATABASE's clock);
//! * T4 the server delete: a baseline database without the legacy table, one with it, one whose legacy table has no `server_id`; the
//!   census of EVERY table with a foreign key to `servers` (the bystander server keeps every row), concurrent frame updates;
//! * T5 the licence day in zones a day apart from UTC (+14, -12, +5:30, +12:45), and the zone reset on every connection of the agent pool.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::fault::FaultyPostgres;
use common::favorites_db::FavoritesDb;
use common::sraw7_db::{RealAgentFixture, RealRegistryFixture};
use diesel::QueryableByName;
use diesel::sql_types::{BigInt, Bool, Text};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{PgAgentRuntime, PgPool, PgServerRegistry, PlanCacheMode};
use vezha_application::agent_runtime::{AgentRuntime, HelloRecord};
use vezha_application::server_registry::ServerRegistry;
use vezha_application::testing::{AccountMark, AgentFixture, RegistryFixture};

const IGNORE: &str =
    "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)";

#[derive(QueryableByName)]
struct Text1 {
    #[diesel(sql_type = Text)]
    v: String,
}

#[derive(QueryableByName)]
struct Count1 {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

#[derive(QueryableByName)]
struct Flag1 {
    #[diesel(sql_type = Bool)]
    #[allow(dead_code)]
    t: bool,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    diesel::sql_query(sql)
        .get_result::<Text1>(conn)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .v
}

async fn count(conn: &mut AsyncPgConnection, sql: &str) -> i64 {
    diesel::sql_query(sql)
        .get_result::<Count1>(conn)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .n
}

/// A runtime over a pool configured like the production agent pool (custom plans, the database's zone), with the test's bounds.
fn runtime(url: &str, size: usize, statement: Option<Duration>) -> PgAgentRuntime {
    let mut config = common::config(url, size)
        .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
        .with_database_time_zone();
    if let Some(statement) = statement {
        config = config.with_statement_timeout(statement);
    }
    PgAgentRuntime::new(PgPool::build(&config).expect("the pool"))
}

/// Terminates every backend of the current database but the caller's own; the number of backends it ended.
async fn kill_everyone_else(url: &str) -> usize {
    let mut admin = AsyncPgConnection::establish(url).await.expect("admin");
    let rows: Vec<Flag1> = diesel::sql_query(
        "SELECT pg_terminate_backend(pid) AS t FROM pg_stat_activity \
         WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'",
    )
    .load(&mut admin)
    .await
    .expect("terminate");
    rows.len()
}

/// The same from a thread of its own (a tap's callback runs where the endpoint says "blocking, off the runtime").
fn kill_everyone_else_blocking(url: String) {
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(kill_everyone_else(&url));
    })
    .join()
    .expect("the killer");
}

struct World {
    db: FavoritesDb,
    fixture: RealAgentFixture,
    owner: Uuid,
    server: Uuid,
}

async fn world(policy: &str) -> World {
    let db = FavoritesDb::create().await;
    let fixture = RealAgentFixture::connect(db.url()).await;
    let owner = fixture.account(AccountMark::Active, policy).await;
    let cluster = fixture.cluster(owner, Some(r#"["cpu"]"#)).await;
    let server = fixture.server(cluster).await;
    World {
        db,
        fixture,
        owner,
        server,
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T1

/// Every call the port makes that gates something, as text of the answer (an `Err` is `ERR`).
async fn answer(rt: &PgAgentRuntime, call: &str, w: &World) -> String {
    fn show<T: std::fmt::Debug, E>(r: Result<T, E>) -> String {
        match r {
            Ok(v) => format!("{v:?}"),
            Err(_) => "ERR".to_string(),
        }
    }
    match call {
        "policy_row" => show(rt.policy_row(w.server).await),
        "licence_facts" => show(rt.licence_facts(w.server).await),
        "geo_rules" => show(rt.geo_rules(w.owner).await),
        "cert_revoked" => show(rt.cert_revoked("abc123").await),
        "load_ca" => show(rt.load_ca().await.map(|c| c.is_some())),
        "take" => show(rt.take_bootstrap_token(vec![7; 32], w.server).await),
        "pin" => show(rt.pin_address(w.server, "198.51.100.1").await),
        "hello" => show(
            rt.record_hello(
                w.server,
                HelloRecord {
                    agent_version: Some("1".into()),
                    arch: None,
                    last_ip: None,
                    has_gui: false,
                },
            )
            .await,
        ),
        "touch" => show(rt.touch_last_seen(w.server).await),
        other => panic!("{other}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t1_a_gate_read_that_cannot_run_is_an_error_and_the_pool_recovers() {
    let _ = IGNORE;
    let w = world("Reject").await;
    w.fixture
        .licence(w.server, "Total", -1, 30, -1, (true, false, false, false))
        .await;
    w.fixture
        .geo_block(Some(w.owner), "Country", "US", "")
        .await;
    w.fixture.geo_block(None, "Country", "RU", "Ingress").await;
    let setup = runtime(w.db.url(), 2, None);
    setup
        .revoke_cert("abc123", None, "qa")
        .await
        .expect("revoke");
    setup.insert_ca("cert", "key").await.expect("ca");
    setup
        .issue_bootstrap_token(vec![7; 32], w.server, 30)
        .await
        .expect("issue");
    // the true answers, on a healthy database (take is checked separately: it consumes)
    let calls = [
        ("policy_row", vec!["servers", "clusters", "app_users"]),
        (
            "licence_facts",
            vec!["server_license_assignments", "licenses"],
        ),
        ("geo_rules", vec!["geo_blocks", "global_geo_blocks"]),
        ("cert_revoked", vec!["revoked_agent_certs"]),
        ("load_ca", vec!["ca_credentials"]),
        ("pin", vec!["servers"]),
        ("hello", vec!["servers"]),
        ("touch", vec!["servers"]),
        ("take", vec!["bootstrap_tokens"]),
    ];
    let healthy = runtime(w.db.url(), 2, Some(Duration::from_millis(300)));
    let mut truth = BTreeMap::new();
    for (call, _) in &calls {
        if *call == "take" {
            continue;
        }
        let a = answer(&healthy, call, &w).await;
        assert_ne!(a, "ERR", "{call} answers on a healthy database");
        truth.insert(*call, a);
    }
    // (pin and hello have changed the row now: the "true answer" of those two is only "not an error")
    let mut holder = w.db.connection().await;
    for (call, tables) in &calls {
        for table in tables {
            holder
                .batch_execute(&format!(
                    "BEGIN; LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"
                ))
                .await
                .expect("lock");
            // a fresh runtime per lock: nothing from the previous one can help or hurt
            let rt = runtime(w.db.url(), 2, Some(Duration::from_millis(300)));
            let started = std::time::Instant::now();
            let got = answer(&rt, call, &w).await;
            let took = started.elapsed();
            holder.batch_execute("ROLLBACK").await.expect("unlock");
            assert_eq!(
                got, "ERR",
                "{call} with {table} locked must be an error, got {got}"
            );
            assert!(
                took < Duration::from_secs(5),
                "{call} with {table} locked took {took:?}: the statement bound is the bound"
            );
            // the same runtime, the lock gone: the call works again (the pool was not poisoned)
            let again = answer(&rt, call, &w).await;
            assert_ne!(again, "ERR", "{call} after {table} was unlocked");
            if !matches!(*call, "pin" | "hello" | "touch" | "take") {
                // the answer of an unlocked database, asked on another runtime AFTER the writes of the earlier calls
                let expected = answer(&healthy, call, &w).await;
                assert_eq!(again, expected, "{call} after {table} was unlocked");
                let _ = truth.get(call);
            }
            if *call == "take" {
                // the take that FAILED must not have consumed the token: it was there for the take after the unlock...
                assert!(
                    again.contains("Some"),
                    "the token survives a failed take: {again}"
                );
                // ...which consumed it: put it back for the next table
                setup
                    .issue_bootstrap_token(vec![7; 32], w.server, 30)
                    .await
                    .expect("re-issue");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T2

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t2a_geo_rules_killed_between_its_two_reads_is_an_error_never_the_owners_rules_alone()
 {
    let _ = IGNORE;
    let w = world("Reject").await;
    w.fixture
        .geo_block(Some(w.owner), "Country", "US", "")
        .await;
    w.fixture.geo_block(None, "Country", "RU", "Ingress").await;
    let fault = FaultyPostgres::forwarding(w.db.url()).await;
    // sanity: through the endpoint without a kill both reads are there
    let rt = runtime(fault.url(), 2, None);
    assert_eq!(rt.geo_rules(w.owner).await.expect("geo").len(), 2);
    drop(rt);
    kill_everyone_else(w.db.url()).await;
    let rt = runtime(fault.url(), 2, None);
    // warm the connection with a harmless statement so the kill below hits a connection that is in use
    rt.cert_revoked("warm").await.expect("warm");
    let url = w.db.url().to_string();
    fault.tap_statement(&["global_geo_blocks"], move || {
        kill_everyone_else_blocking(url.clone())
    });
    let outcome = rt.geo_rules(w.owner).await;
    assert!(
        outcome.is_err(),
        "the second read never reached the server: the call is an error, not the owner's rules alone ({outcome:?})"
    );
    let (_, fired) = fault.tapped();
    assert!(fired, "the tap fired between the two reads");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t2b_pin_killed_before_the_read_of_what_stands_is_an_error_never_no_server() {
    let _ = IGNORE;
    let w = world("Reject").await;
    // stick mode ON and the address already stored: the pin statement writes nothing and the read of what stands follows
    w.fixture
        .mark_server(w.server, false, "Active", Some("198.51.100.1"), true)
        .await;
    let fault = FaultyPostgres::forwarding(w.db.url()).await;
    let rt = runtime(fault.url(), 2, None);
    rt.cert_revoked("warm").await.expect("warm");
    let url = w.db.url().to_string();
    fault.tap_statement(&["SELECT coalesce"], move || {
        kill_everyone_else_blocking(url.clone())
    });
    let outcome = rt.pin_address(w.server, "198.51.100.1").await;
    let (_, fired) = fault.tapped();
    assert!(fired, "the tap fired on the read that follows the pin");
    assert!(
        outcome.is_err(),
        "a lost read of what stands is an error, never `None` (= no such server): {outcome:?}"
    );
    // and nothing else changed
    let mut c = w.db.connection().await;
    assert_eq!(
        text(
            &mut c,
            &format!(
                "SELECT pinned_ip AS v FROM servers WHERE id = '{}'",
                w.server
            )
        )
        .await,
        "198.51.100.1"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t2c_a_token_restore_or_issue_killed_between_statements_leaves_the_stated_rows() {
    let _ = IGNORE;
    let w = world("Allow").await;
    let direct = runtime(w.db.url(), 2, None);
    // ISSUE: an expired row of the server stands; the kill lands before the insert; the cleanup must be rolled back
    let mut c = w.db.connection().await;
    c.batch_execute(&format!(
        "INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) VALUES ('\\x01', '{}', now() - interval '1 hour')",
        w.server
    ))
    .await
    .expect("an expired row");
    let fault = FaultyPostgres::forwarding(w.db.url()).await;
    let rt = runtime(fault.url(), 2, None);
    rt.cert_revoked("warm").await.expect("warm");
    let url = w.db.url().to_string();
    fault.tap_statement(&["INSERT INTO \"bootstrap_tokens\""], move || {
        kill_everyone_else_blocking(url.clone())
    });
    let outcome = rt.issue_bootstrap_token(vec![2; 32], w.server, 30).await;
    assert!(
        outcome.is_err(),
        "issue killed before its insert: {outcome:?}"
    );
    let mut c = w.db.connection().await;
    assert_eq!(
        count(
            &mut c,
            &format!(
                "SELECT count(*) AS n FROM bootstrap_tokens WHERE server_id = '{}'",
                w.server
            )
        )
        .await,
        1,
        "the cleanup was rolled back with the insert (the old statement was all or nothing): the expired row stands, no new one"
    );
    // RESTORE: the read of the clock succeeds, the kill lands before the insert: nothing is put back, an error is the answer
    let fault = FaultyPostgres::forwarding(w.db.url()).await;
    let rt = runtime(fault.url(), 2, None);
    rt.cert_revoked("warm").await.expect("warm");
    let url = w.db.url().to_string();
    fault.tap_statement(&["INSERT INTO \"bootstrap_tokens\""], move || {
        kill_everyone_else_blocking(url.clone())
    });
    let at = vezha_domain::datetime::from_unix(
        time::OffsetDateTime::now_utc().unix_timestamp() + 600,
        0,
    )
    .expect("a timestamp");
    let outcome = rt.restore_bootstrap_token(vec![3; 32], w.server, at).await;
    assert!(
        outcome.is_err(),
        "restore killed before its insert: {outcome:?}"
    );
    let mut c = w.db.connection().await;
    assert_eq!(
        count(
            &mut c,
            "SELECT count(*) AS n FROM bootstrap_tokens WHERE token_hash = '\\x0303030303030303030303030303030303030303030303030303030303030303'"
        )
        .await,
        0,
        "a restore that failed put nothing back (fail closed: the agent asks for a new token)"
    );
    let _ = direct;
}

/// What the registry's delete must leave on a hostile kill at each of its statements: ALL of it (the rows of the server stand) or none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t2d_a_delete_killed_at_each_of_its_statements_leaves_everything() {
    let _ = IGNORE;
    for (needle, label) in [
        ("to_regclass", "the legacy probe"),
        ("DELETE FROM \"enrollment_otps\"", "the legacy delete"),
        ("FOR UPDATE", "the row lock"),
        ("DELETE FROM \"incident_events\"", "the events"),
        ("DELETE FROM \"incidents\"", "the incidents"),
        ("DELETE FROM \"otps\"", "the reconnect code"),
        ("DELETE FROM \"servers\"", "the server"),
        ("COMMIT", "the commit"),
    ] {
        let db = FavoritesDb::create().await;
        let fixture = RealRegistryFixture::connect(db.url()).await;
        let cluster = fixture.cluster().await;
        let server = fixture.server(cluster, "doomed").await;
        fixture.incident(server, 3).await;
        fixture.reconnect_code(server).await;
        fixture.legacy_row(server).await;
        let before = fixture.held(server).await;
        assert!(before.server && before.incidents == 1 && before.events == 3);
        assert_eq!(before.codes, 1);
        assert_eq!(before.legacy, 1);
        let fault = FaultyPostgres::forwarding(db.url()).await;
        let registry = PgServerRegistry::new(
            PgPool::build(&common::config(fault.url(), 2)).expect("pool"),
            PgPool::build(&common::config(fault.url(), 2)).expect("pool"),
        );
        // warm the writes pool: the first statements of a connection are its setup
        registry
            .set_platform_paused(server, false)
            .await
            .expect("warm");
        let url = db.url().to_string();
        fault.tap_statement(&[needle], move || kill_everyone_else_blocking(url.clone()));
        let outcome = registry.delete(server).await;
        let (_, fired) = fault.tapped();
        assert!(fired, "{label}: the tap fired");
        assert!(outcome.is_err(), "{label}: a killed delete is an error");
        let fixture = RealRegistryFixture::connect(db.url()).await;
        let after = fixture.held(server).await;
        assert_eq!(
            (
                after.server,
                after.incidents,
                after.events,
                after.codes,
                after.legacy
            ),
            (true, 1, 3, 1, 1),
            "{label}: the delete killed there leaves the server, its incident, its events, its code and the legacy row"
        );
        // and the delete still works afterwards on a healthy path
        let registry = PgServerRegistry::new(db.pool(2), db.pool(2));
        registry.delete(server).await.expect("the retry");
        let gone = fixture.held(server).await;
        assert_eq!(
            (
                gone.server,
                gone.incidents,
                gone.events,
                gone.codes,
                gone.legacy
            ),
            (false, 0, 0, 0, 0),
            "{label}: the retry removes all"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T3

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t3a_two_hundred_takers_one_winner_also_while_sessions_are_killed() {
    let _ = IGNORE;
    let w = world("Allow").await;
    let runtimes: Vec<Arc<PgAgentRuntime>> = (0..4)
        .map(|_| Arc::new(runtime(w.db.url(), 6, None)))
        .collect();
    for (killing, rounds) in [(false, 12u8), (true, 30u8)] {
        let mut winners_seen = 0;
        let mut lost_to_kill = 0;
        for round in 0..rounds {
            let hash = vec![round.wrapping_add(if killing { 100 } else { 0 }); 32];
            // issue (retry until it stands: a kill may land on the issue itself)
            let mut tries = 0;
            loop {
                tries += 1;
                match runtimes[0]
                    .issue_bootstrap_token(hash.clone(), w.server, 30)
                    .await
                {
                    Ok(()) => break,
                    Err(_) if tries < 20 => {}
                    Err(e) => panic!("issue: {e}"),
                }
            }
            let stop = Arc::new(AtomicBool::new(!killing));
            let killer = {
                let (stop, url) = (stop.clone(), w.db.url().to_string());
                tokio::spawn(async move {
                    // random-ish gaps of 1..6 ms
                    let mut n = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let _ = kill_everyone_else(&url).await;
                        n += 1;
                        tokio::time::sleep(Duration::from_millis(1 + (n * 7919) % 6)).await;
                    }
                })
            };
            let mut takers = Vec::new();
            for n in 0..200usize {
                let (rt, hash, server) = (runtimes[n % 4].clone(), hash.clone(), w.server);
                takers.push(tokio::spawn(async move {
                    rt.take_bootstrap_token(hash, server).await
                }));
            }
            let mut winners = 0;
            for taker in takers {
                if let Ok(Some(_)) = taker.await.expect("task") {
                    winners += 1;
                }
            }
            stop.store(true, Ordering::Relaxed);
            let _ = killer.await;
            // the rows left, on a connection opened after the killer stopped
            let mut c = w.db.connection().await;
            let rows = count(
                &mut c,
                &format!(
                    "SELECT count(*) AS n FROM bootstrap_tokens WHERE server_id = '{}'",
                    w.server
                ),
            )
            .await;
            assert!(
                winners <= 1,
                "round {round} killing={killing}: {winners} winners"
            );
            assert!(
                winners as i64 + rows <= 1,
                "round {round} killing={killing}: a winner AND a row ({winners}, {rows})"
            );
            if winners == 0 && rows == 0 {
                lost_to_kill += 1; // consumed, the answer lost with the connection: fail closed
            }
            winners_seen += winners;
            c.batch_execute("DELETE FROM bootstrap_tokens")
                .await
                .expect("clean");
        }
        if !killing {
            assert_eq!(
                winners_seen, rounds as usize,
                "without kills every round has exactly one winner"
            );
            assert_eq!(lost_to_kill, 0);
        }
        eprintln!(
            "T3a killing={killing}: rounds {rounds}, winners {winners_seen}, tokens consumed with the answer lost {lost_to_kill}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t3b_a_token_is_never_taken_at_or_after_its_expiry_by_the_database_clock() {
    let _ = IGNORE;
    let w = world("Allow").await;
    let rt = Arc::new(runtime(w.db.url(), 6, None));
    let mut c = w.db.connection().await;
    let (mut taken, mut refused_alive, mut violations) = (0usize, 0usize, 0usize);
    // calibration: how long an insert followed by a take takes on this host right now (a loaded host makes the window wider)
    let mut gaps = Vec::new();
    for n in 0..20u32 {
        let mut h = vec![1u8; 32];
        h[..4].copy_from_slice(&(10_000 + n).to_be_bytes());
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        let started = std::time::Instant::now();
        c.batch_execute(&format!(
            "INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) VALUES ('\\x{hex}', '{}', now() + interval '1 hour')",
            w.server
        ))
        .await
        .expect("calibration insert");
        rt.take_bootstrap_token(h, w.server)
            .await
            .expect("calibration take");
        gaps.push(started.elapsed().as_millis() as i64);
    }
    gaps.sort_unstable();
    let span = (gaps[gaps.len() / 2] * 2).clamp(12, 600);
    eprintln!(
        "T3b: the insert-to-take gap is about {} ms, the expiry window is -{span}..+{span} ms",
        gaps[gaps.len() / 2]
    );
    for n in 0..400u32 {
        // the expiry sits within -span..+span ms of the database's clock at the insert (the take follows within the calibrated gap)
        let offset_ms: i64 = (n as i64 * 37) % (2 * span + 1) - span;
        let hash = {
            let mut h = vec![0u8; 32];
            h[..4].copy_from_slice(&n.to_be_bytes());
            h
        };
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        c.batch_execute(&format!(
            "INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) VALUES ('\\x{hex}', '{}', clock_timestamp() + interval '{offset_ms} milliseconds')",
            w.server
        ))
        .await
        .expect("insert");
        let before = text(
            &mut c,
            "SELECT to_char(clock_timestamp(), 'YYYY-MM-DD HH24:MI:SS.US') AS v",
        )
        .await;
        let got = rt.take_bootstrap_token(hash.clone(), w.server).await;
        let after_ok = text(
            &mut c,
            "SELECT to_char(clock_timestamp(), 'YYYY-MM-DD HH24:MI:SS.US') AS v",
        )
        .await;
        let expires = text(
            &mut c,
            &format!(
                "SELECT to_char(COALESCE((SELECT expires_at FROM bootstrap_tokens WHERE token_hash = '\\x{hex}'), 'epoch'::timestamptz), 'YYYY-MM-DD HH24:MI:SS.US') AS v"
            ),
        )
        .await;
        match got.expect("a take") {
            Some(grant) => {
                taken += 1;
                // the DB clock read BEFORE the call is <= the statement's now(): a take with expires_at <= `before` is a violation
                let secs = vezha_domain::datetime::unix_secs(grant.expires_at);
                let nanos = vezha_domain::datetime::subsec_nanos(grant.expires_at);
                let granted = text(
                    &mut c,
                    &format!(
                        "SELECT to_char(to_timestamp({secs}) + interval '{} microseconds', 'YYYY-MM-DD HH24:MI:SS.US') AS v",
                        nanos / 1000
                    ),
                )
                .await;
                if granted.as_str() <= before.as_str() {
                    violations += 1;
                    eprintln!("VIOLATION n={n} expires {granted} <= before {before}");
                }
            }
            None => {
                // refused while it was still alive for the whole call is a false deny: counted, not a security problem
                if expires.as_str() > after_ok.as_str() {
                    refused_alive += 1;
                }
            }
        }
    }
    eprintln!(
        "T3b: taken {taken}, refused though alive the whole call {refused_alive}, violations {violations}"
    );
    assert_eq!(
        violations, 0,
        "a token was taken at or after its expiry by the database clock"
    );
    assert_eq!(
        refused_alive, 0,
        "a token that stayed alive the whole call was refused"
    );
    // (how many of the 400 straddled the clock depends on the load of the host: it is reported, not asserted)
    eprintln!(
        "T3b: {taken} of 400 tokens were taken, the rest were refused (expired or not yet taken)"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T4

type Census = BTreeMap<String, (i64, i64)>;

/// For every table that has a foreign key to `servers`, plus the polymorphic `otps` and the legacy table: (rows of `a`, rows of `b`).
async fn census(c: &mut AsyncPgConnection, a: Uuid, b: Uuid) -> Census {
    #[derive(QueryableByName)]
    struct Fk {
        #[diesel(sql_type = Text)]
        tbl: String,
        #[diesel(sql_type = Text)]
        col: String,
    }
    let fks: Vec<Fk> = diesel::sql_query(
        "SELECT c.conrelid::regclass::text AS tbl, a.attname::text AS col FROM pg_constraint c \
         JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1] \
         WHERE c.contype = 'f' AND c.confrelid = 'servers'::regclass ORDER BY 1, 2",
    )
    .load(c)
    .await
    .expect("the foreign keys");
    let mut out = Census::new();
    for fk in fks {
        let n = |id: Uuid| {
            format!(
                "SELECT count(*) AS n FROM {} WHERE {} = '{id}'",
                fk.tbl, fk.col
            )
        };
        let (x, y) = (count(c, &n(a)).await, count(c, &n(b)).await);
        out.insert(format!("{}.{}", fk.tbl, fk.col), (x, y));
    }
    for (label, sql) in [
        (
            "otps.server_reconnect",
            "SELECT count(*) AS n FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{}'",
        ),
        (
            "incident_events(of the server)",
            "SELECT count(*) AS n FROM incident_events WHERE incident_id IN (SELECT id FROM incidents WHERE server_id = '{}')",
        ),
    ] {
        let q = |id: Uuid| sql.replace("{}", &id.to_string());
        out.insert(
            label.to_string(),
            (count(c, &q(a)).await, count(c, &q(b)).await),
        );
    }
    out.insert(
        "servers".to_string(),
        (
            count(
                c,
                &format!("SELECT count(*) AS n FROM servers WHERE id = '{a}'"),
            )
            .await,
            count(
                c,
                &format!("SELECT count(*) AS n FROM servers WHERE id = '{b}'"),
            )
            .await,
        ),
    );
    out
}

async fn populate(w: &World, registry_fixture: &RealRegistryFixture, server: Uuid) {
    registry_fixture.incident(server, 2).await;
    registry_fixture.reconnect_code(server).await;
    w.fixture
        .licence(server, "360", -1, 30, -1, (true, false, false, false))
        .await;
    let rt = runtime(w.db.url(), 2, None);
    // S-RAW-12c (S-RAW-7b QA QF-5): BOTH keys are derived from the WHOLE uuid. The first byte of a random uuid as the token hash made the
    // `bootstrap_tokens_pkey` of two servers collide once in 256 pairs (about 1.5% of the full runs of this test: 4 pairs a run), and the
    // low 32 bits of it as the certificate serial collided once in 2^32 pairs, so the second server's row was silently not written.
    rt.issue_bootstrap_token(server.as_bytes().repeat(2), server, 30)
        .await
        .expect("a token");
    rt.revoke_cert(&format!("{:032x}", server.as_u128()), Some(server), "qa")
        .await
        .expect("a revoked cert");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t4a_the_delete_leaves_no_orphan_and_no_collateral_in_any_table_with_a_server_key()
{
    let _ = IGNORE;
    // variants of the database: baseline only (no legacy table), with the legacy table, with a legacy table WITHOUT `server_id`
    for variant in [
        "baseline-only",
        "legacy-table",
        "legacy-table-without-server_id",
        "legacy-in-another-schema",
    ] {
        let w = world("Allow").await;
        let mut c = w.db.connection().await;
        match variant {
            "legacy-table" => c
                .batch_execute("CREATE TABLE enrollment_otps (id UUID PRIMARY KEY, server_id UUID REFERENCES servers(id))")
                .await
                .expect("legacy"),
            "legacy-table-without-server_id" => c
                .batch_execute("CREATE TABLE enrollment_otps (id UUID PRIMARY KEY)")
                .await
                .expect("legacy"),
            "legacy-in-another-schema" => c
                .batch_execute("CREATE SCHEMA legacy; CREATE TABLE legacy.enrollment_otps (id UUID PRIMARY KEY, server_id UUID REFERENCES servers(id))")
                .await
                .expect("legacy"),
            _ => {}
        }
        let rf = RealRegistryFixture::connect(w.db.url()).await;
        let cluster2 = w.fixture.cluster(w.owner, None).await;
        let bystander = w.fixture.server(cluster2).await;
        populate(&w, &rf, w.server).await;
        populate(&w, &rf, bystander).await;
        if variant == "legacy-table" {
            for s in [w.server, bystander] {
                c.batch_execute(&format!(
                    "INSERT INTO enrollment_otps (id, server_id) VALUES (gen_random_uuid(), '{s}')"
                ))
                .await
                .expect("legacy row");
            }
        }
        let before = census(&mut c, w.server, bystander).await;
        for (key, (a, b)) in &before {
            assert_eq!(a, b, "{variant}: the two servers start alike: {key}");
        }
        let registry = PgServerRegistry::new(w.db.pool(2), w.db.pool(2));
        registry
            .delete(w.server)
            .await
            .unwrap_or_else(|e| panic!("{variant}: {e}"));
        let mut c = w.db.connection().await;
        let after = census(&mut c, w.server, bystander).await;
        for (key, (a, b)) in &after {
            assert_eq!(
                *a, 0,
                "{variant}: an orphan row of the deleted server in {key}"
            );
            let (_, b_before) = before[key];
            assert_eq!(*b, b_before, "{variant}: the bystander lost rows in {key}");
        }
        if variant == "legacy-table" {
            assert_eq!(
                count(&mut c, "SELECT count(*) AS n FROM enrollment_otps").await,
                1,
                "only the bystander's legacy row stands"
            );
        }
        eprintln!(
            "T4a {variant}: {} tables censused, no orphan, no collateral",
            after.len()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t4b_frame_updates_racing_the_delete_of_their_server_never_fail_and_never_resurrect_it()
 {
    let _ = IGNORE;
    for round in 0..8 {
        let w = world("Allow").await;
        let rf = RealRegistryFixture::connect(w.db.url()).await;
        populate(&w, &rf, w.server).await;
        let rt = Arc::new(runtime(w.db.url(), 4, None));
        let registry = Arc::new(PgServerRegistry::new(w.db.pool(2), w.db.pool(2)));
        let go = Arc::new(AtomicBool::new(true));
        let errors = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut loops = Vec::new();
        for kind in 0..6u8 {
            let (rt, go, errors, calls, server) = (
                rt.clone(),
                go.clone(),
                errors.clone(),
                calls.clone(),
                w.server,
            );
            loops.push(tokio::spawn(async move {
                let mut n = 0u32;
                while go.load(Ordering::Relaxed) {
                    n += 1;
                    let r = match kind {
                        0 | 1 => rt.touch_last_seen(server).await.map(|_| ()),
                        2 => {
                            rt.record_hello(
                                server,
                                HelloRecord {
                                    agent_version: Some(format!("v{n}")),
                                    arch: Some("x86_64".into()),
                                    last_ip: Some("198.51.100.7".into()),
                                    has_gui: n.is_multiple_of(2),
                                },
                            )
                            .await
                        }
                        3 => rt
                            .pin_address(server, &format!("198.51.100.{}", n % 200))
                            .await
                            .map(|_| ()),
                        4 => rt
                            .issue_bootstrap_token(
                                {
                                    let mut h = vec![9u8; 32];
                                    h[..4].copy_from_slice(&n.to_be_bytes());
                                    h
                                },
                                server,
                                30,
                            )
                            .await
                            .or_else(|e| {
                                // after the delete the FK refuses a new token: the one allowed error, and ONLY then
                                if matches!(e, vezha_application::RepoError::Reference { .. }) {
                                    Ok(())
                                } else {
                                    Err(e)
                                }
                            }),
                        _ => rt.policy_row(server).await.map(|_| ()),
                    };
                    calls.fetch_add(1, Ordering::Relaxed);
                    if let Err(e) = r {
                        errors.fetch_add(1, Ordering::Relaxed);
                        eprintln!("T4b kind {kind}: {e}");
                    }
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(150 + round * 30)).await;
        registry.delete(w.server).await.expect("the delete");
        tokio::time::sleep(Duration::from_millis(150)).await;
        go.store(false, Ordering::Relaxed);
        for l in loops {
            l.await.expect("loop");
        }
        let mut c = w.db.connection().await;
        let gone = rf.held(w.server).await;
        assert!(
            !gone.server,
            "round {round}: the server is gone and stayed gone"
        );
        assert_eq!(
            count(
                &mut c,
                &format!(
                    "SELECT count(*) AS n FROM bootstrap_tokens WHERE server_id = '{}'",
                    w.server
                )
            )
            .await,
            0,
            "round {round}: no orphan token"
        );
        assert_eq!(
            errors.load(Ordering::Relaxed),
            0,
            "round {round}: {} frame calls failed out of {} while the delete ran",
            errors.load(Ordering::Relaxed),
            calls.load(Ordering::Relaxed)
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T5

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t5_the_licence_day_is_the_databases_in_zones_a_day_from_utc_and_the_reset_survives_kills()
 {
    let _ = IGNORE;
    for zone in [
        "Pacific/Kiritimati",
        "Etc/GMT+12",
        "Asia/Kolkata",
        "Pacific/Chatham",
        "UTC",
    ] {
        let w = world("Allow").await;
        let mut c = w.db.connection().await;
        let name = text(&mut c, "SELECT current_database()::text AS v").await;
        c.batch_execute(&format!("ALTER DATABASE {name} SET timezone = '{zone}'"))
            .await
            .expect("set the zone");
        // the database's day and UTC's, as a fresh session of the database sees them
        let mut fresh = w.db.connection().await;
        fresh.batch_execute("RESET TIME ZONE").await.expect("reset");
        let db_day = text(&mut fresh, "SELECT CURRENT_DATE::text AS v").await;
        let utc_day = text(
            &mut fresh,
            "SELECT (now() AT TIME ZONE 'UTC')::date::text AS v",
        )
        .await;
        assert_eq!(
            text(&mut fresh, "SELECT current_setting('TimeZone') AS v").await,
            zone
        );
        // a licence that ends on the DATABASE's yesterday: not a licence today; and one that ends on the database's today: a licence
        let offset = |end_day: &str| -> i64 {
            let d = |s: &str| {
                let p: Vec<i64> = s.split('-').map(|x| x.parse().unwrap()).collect();
                // days from civil, enough for a difference of a few days
                time::Date::from_calendar_date(
                    p[0] as i32,
                    time::Month::try_from(p[1] as u8).unwrap(),
                    p[2] as u8,
                )
                .unwrap()
                .to_julian_day() as i64
            };
            d(end_day) - d(&utc_day)
        };
        let db_today_vs_utc = offset(&db_day);
        // licence A ends on the database's today, licence B (another server) on its yesterday; both are measured against UTC's today
        let cluster = w.fixture.cluster(w.owner, None).await;
        let server_b = w.fixture.server(cluster).await;
        w.fixture
            .licence(
                w.server,
                "360",
                -5,
                db_today_vs_utc,
                -5,
                (true, false, false, false),
            )
            .await;
        w.fixture
            .licence(
                server_b,
                "360",
                -5,
                db_today_vs_utc - 1,
                -5,
                (true, false, false, false),
            )
            .await;
        let rt = runtime(w.db.url(), 3, None);
        let a = rt
            .licence_facts(w.server)
            .await
            .expect("facts")
            .expect("some");
        let b = rt
            .licence_facts(server_b)
            .await
            .expect("facts")
            .expect("some");
        let rendered = format!("{:?}", a.judged_on);
        let a_decided = vezha_domain::policy::decide_licence(Some(&a));
        let b_decided = vezha_domain::policy::decide_licence(Some(&b));
        assert!(
            a_decided.licence.is_some(),
            "{zone}: a licence that ends on the database's today ({db_day}, UTC {utc_day}) counts; judged on {rendered}"
        );
        assert!(
            b_decided.licence.is_none(),
            "{zone}: a licence that ended on the database's yesterday does not count; judged on {rendered}"
        );
        // the pool's every connection is in the database's zone: after kills, after a failed statement, across many checkouts
        let pool = rt.pool().clone();
        for round in 0..25 {
            if round % 3 == 0 {
                kill_everyone_else(w.db.url()).await;
            }
            if round % 5 == 0 {
                // a call that fails on the connection (a lock and a bound), then the zone of the connection that served it
                let mut holder = w.db.connection().await;
                holder
                    .batch_execute("BEGIN; LOCK TABLE geo_blocks IN ACCESS EXCLUSIVE MODE")
                    .await
                    .expect("lock");
                let short = runtime(w.db.url(), 1, Some(Duration::from_millis(100)));
                assert!(short.geo_rules(w.owner).await.is_err());
                let zone_after = short.pool().setting("TimeZone").await;
                holder.batch_execute("ROLLBACK").await.expect("unlock");
                assert_eq!(
                    zone_after.as_deref().ok(),
                    Some(zone),
                    "{zone}: after a failed statement"
                );
            }
            let seen = pool
                .setting("TimeZone")
                .await
                .expect("the zone of a pooled connection");
            assert_eq!(seen, zone, "{zone}: round {round}");
        }
        // control: a pool WITHOUT the reset sits in UTC (the test would not see a missing reset otherwise)
        let bare = PgPool::build(&common::config(w.db.url(), 1)).expect("pool");
        assert_eq!(bare.setting("TimeZone").await.expect("zone"), "UTC");
        eprintln!(
            "T5 {zone}: database day {db_day}, UTC day {utc_day}: the agent pool judges by the database's"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T6 (found by a plant of the QA that the developer's suites did not kill: the pin that rewrites what already stands)

/// The 30 s refresh of a steady stream calls `pin_address` with the address that is already stored: it must WRITE NOTHING (a rewrite would be
/// a row version and a row lock on `servers` per stream per 30 s: 167 a second at 5,000 agents). The row's `xmin` says whether a version was written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_t6_a_pin_that_is_already_there_writes_no_row_version() {
    let _ = IGNORE;
    let w = world("Reject").await;
    let rt = runtime(w.db.url(), 2, None);
    let mut c = w.db.connection().await;
    let xmin = |server: Uuid| format!("SELECT xmin::text AS v FROM servers WHERE id = '{server}'");
    // stick mode ON, the address stored: the same address again writes nothing; another address is written
    w.fixture
        .mark_server(w.server, false, "Active", Some("198.51.100.1"), true)
        .await;
    let before = text(&mut c, &xmin(w.server)).await;
    for _ in 0..5 {
        let state = rt
            .pin_address(w.server, "198.51.100.1")
            .await
            .expect("pin")
            .expect("row");
        assert_eq!(state.pinned_ip, "198.51.100.1");
    }
    assert_eq!(
        text(&mut c, &xmin(w.server)).await,
        before,
        "stick on, the same address: no row version was written"
    );
    let moved = rt
        .pin_address(w.server, "198.51.100.2")
        .await
        .expect("pin")
        .expect("row");
    assert_eq!(moved.pinned_ip, "198.51.100.2");
    assert_ne!(
        text(&mut c, &xmin(w.server)).await,
        before,
        "stick on, another address: written"
    );
    // stick mode OFF, an address stored: nothing is written whatever address comes (the pin must stay put)
    w.fixture
        .mark_server(w.server, false, "Active", Some("203.0.113.9"), false)
        .await;
    let before = text(&mut c, &xmin(w.server)).await;
    for address in ["203.0.113.9", "198.51.100.77"] {
        let state = rt
            .pin_address(w.server, address)
            .await
            .expect("pin")
            .expect("row");
        assert_eq!(
            state.pinned_ip, "203.0.113.9",
            "stick off: what stands is the stored address"
        );
    }
    assert_eq!(
        text(&mut c, &xmin(w.server)).await,
        before,
        "stick off, an address stored: nothing written"
    );
    // stick mode OFF and NO address (NULL, then the empty text): the first address is taken, once
    for empty in [None, Some("")] {
        w.fixture
            .mark_server(w.server, false, "Active", empty, false)
            .await;
        let first = rt
            .pin_address(w.server, "192.0.2.5")
            .await
            .expect("pin")
            .expect("row");
        assert_eq!(
            first.pinned_ip, "192.0.2.5",
            "stick off, empty pin {empty:?}: the first address is taken"
        );
        let again = rt
            .pin_address(w.server, "192.0.2.6")
            .await
            .expect("pin")
            .expect("row");
        assert_eq!(again.pinned_ip, "192.0.2.5", "...and stays");
    }
}
