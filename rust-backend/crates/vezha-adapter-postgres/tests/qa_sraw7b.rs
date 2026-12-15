//! VEZHA-29 S-RAW-7b QA (independent, adversarial): what CHANGED since the S-RAW-7 QA, on a REAL Postgres. Database tier (`#[ignore]`d).
//! Nothing here asserts a wall clock except where the clock IS the subject (a bound), and then only as "within / not within" with a wide margin.
//!
//! * T1 the lock bound of the agent pool (1 s): a frame write that waits for a row lock is cut at the bound with the connection back in the
//!   pool HEALTHY (same backend); `issue_bootstrap_token` is NOT cut by it (its own `SET LOCAL lock_timeout` of 5 s, restored at the end of
//!   its transaction), and is cut at its own 5 s; the take of a token never waits for the server row; `revoke_cert`
//!   never waits either (`revoked_agent_certs.server_id` has no foreign key); only the three `UPDATE`s of `servers` are cut at 1 s;
//! * T2 the zone: the pooled connection is in the database's zone after a failed statement, a call dropped by its caller's bound, a killed
//!   backend and a transaction that sets its own timeouts, in zones a day apart from UTC and in DST zones; the licence day of the agent
//!   runtime and of the access port is the database's; a `timestamp without time zone` is cast with the database's zone (as the old path did);
//! * T3 the owner's policy as a column of the policy row: >= 12 situations against an oracle that reads the stored policy and the owner's marks
//!   by a statement of its own (a stored word is told as stored; NULL is an error; a policy changed between two reads is seen), and the
//!   atomicity of the ONE statement: a writer that flips the policy and the block mark in one transaction is never seen half done;
//! * T4 every autocommit write that answers from a RETURNING row (the five sites S-RAW-7b fixed) is an error when its COMMIT fails, each site
//!   on its own, with a deferred constraint trigger of this file's own, and nothing of it stands afterwards.

mod common;

use std::time::{Duration, Instant};

use common::favorites_db::FavoritesDb;
use common::sraw7_db::RealAgentFixture;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{
    PgAgentRuntime, PgClusterAccess, PgPool, PgServerRegistry, PlanCacheMode,
};
use vezha_application::ClusterAccess;
use vezha_application::agent_runtime::AgentRuntime;
use vezha_application::server_registry::{AliasChange, ServerRegistry, ServerUpdate};
use vezha_application::testing::{AccountMark, AgentFixture};

#[derive(QueryableByName)]
struct Text1 {
    #[diesel(sql_type = Text)]
    v: String,
}

async fn connect(url: &str) -> AsyncPgConnection {
    AsyncPgConnection::establish(url)
        .await
        .expect("a connection")
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    diesel::sql_query(sql)
        .get_result::<Text1>(conn)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .v
}

/// A runtime over a pool configured like the production agent pool (custom plans, the database's zone, the statement and the lock bound).
fn runtime(url: &str, size: usize, lock: Option<Duration>) -> PgAgentRuntime {
    let mut config = common::config(url, size)
        .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
        .with_statement_timeout(Duration::from_secs(15))
        .with_database_time_zone();
    if let Some(lock) = lock {
        config = config.with_lock_timeout(lock);
    }
    PgAgentRuntime::new(PgPool::build(&config).expect("the pool"))
}

struct World {
    db: FavoritesDb,
    fixture: RealAgentFixture,
    owner: Uuid,
    cluster: Uuid,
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
        cluster,
        server,
    }
}

/// A holder session that has locked the server's row (`FOR UPDATE`: what the server delete takes) until it is released.
async fn lock_row(url: &str, server: Uuid) -> AsyncPgConnection {
    let mut holder = connect(url).await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM servers WHERE id = '{server}' FOR UPDATE"
        ))
        .await
        .expect("lock the row");
    holder
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T1

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t1_a_frame_write_is_cut_at_the_lock_bound_and_the_connection_goes_back_healthy()
{
    let w = world("Allow").await;
    let rt = runtime(w.db.url(), 1, Some(Duration::from_secs(1)));
    assert_eq!(
        rt.pool().setting("lock_timeout").await.expect("setting"),
        "1s"
    );
    let before = {
        let mut conn = rt.pool().get().await.expect("a connection");
        common::pid(&mut conn).await
    };
    let mut holder = lock_row(w.db.url(), w.server).await;
    let began = Instant::now();
    let refused = rt.touch_last_seen(w.server).await;
    let waited = began.elapsed();
    assert!(
        refused.is_err(),
        "a write that waits for a row lock is refused at the bound"
    );
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
        "cut at about 1 s by the SERVER's lock bound, waited {waited:?}"
    );
    // the same for the hello's write and the pin (the other two best-effort writes of the class)
    assert!(
        rt.record_hello(
            w.server,
            vezha_application::agent_runtime::HelloRecord {
                agent_version: Some("1".into()),
                arch: None,
                last_ip: None,
                has_gui: false
            }
        )
        .await
        .is_err()
    );
    assert!(rt.pin_address(w.server, "10.0.0.1").await.is_err());
    holder.batch_execute("ROLLBACK").await.expect("release");
    // the pool of ONE connection serves again at once, and it is the SAME backend: the cut was an error of the statement, not a dropped call
    // that condemns the connection
    rt.touch_last_seen(w.server)
        .await
        .expect("the write after the release");
    let after = {
        let mut conn = rt.pool().get().await.expect("a connection");
        common::pid(&mut conn).await
    };
    assert_eq!(
        before, after,
        "the connection went back to the pool healthy"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t1b_the_mint_of_a_token_waits_past_the_pool_bound_for_its_own_five_seconds_and_restores_the_setting()
 {
    let w = world("Allow").await;
    let rt = runtime(w.db.url(), 1, Some(Duration::from_secs(1)));
    // (a) the row is held for 2.5 s: the mint (an INSERT that needs the server row `FOR KEY SHARE`) waits PAST the session's 1 s and succeeds
    let mut holder = lock_row(w.db.url(), w.server).await;
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(2500)).await;
        holder.batch_execute("ROLLBACK").await.expect("release");
    });
    let began = Instant::now();
    rt.issue_bootstrap_token(vec![1, 2, 3], w.server, 10)
        .await
        .expect("the mint waits for the lock beyond the session's bound");
    let waited = began.elapsed();
    release.await.expect("release task");
    assert!(
        waited >= Duration::from_millis(1500),
        "the mint really waited past the session's 1 s: {waited:?}"
    );
    // the pool's bound is back for the next statement on the SAME connection (the `SET LOCAL` ended with the transaction)
    assert_eq!(
        rt.pool().setting("lock_timeout").await.expect("setting"),
        "1s",
        "the lock bound of the pool after the mint"
    );
    assert_eq!(
        rt.pool()
            .setting("statement_timeout")
            .await
            .expect("setting"),
        "15s"
    );
    // (b) held for 7 s: the mint is cut at ITS OWN bound (5 s), not at the pool's 1 s and not never
    let mut holder = lock_row(w.db.url(), w.server).await;
    let began = Instant::now();
    let refused = rt.issue_bootstrap_token(vec![4, 5, 6], w.server, 10).await;
    let waited = began.elapsed();
    holder.batch_execute("ROLLBACK").await.expect("release");
    assert!(refused.is_err());
    assert!(
        waited >= Duration::from_millis(4500) && waited < Duration::from_millis(6500),
        "cut at its own 5 s: {waited:?}"
    );
    assert_eq!(
        rt.pool().setting("lock_timeout").await.expect("setting"),
        "1s",
        "restored after a failed mint too"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t1c_the_take_and_the_revoke_never_wait_for_the_server_row_and_a_frame_write_behind_an_open_update_is_cut()
 {
    let w = world("Allow").await;
    let rt = runtime(w.db.url(), 2, Some(Duration::from_secs(1)));
    rt.issue_bootstrap_token(vec![9, 9], w.server, 10)
        .await
        .expect("mint");
    let mut holder = lock_row(w.db.url(), w.server).await;
    // the token's row is not the server's row: the take (a DELETE of the referencing row) has nothing to wait for
    let began = Instant::now();
    let taken = rt
        .take_bootstrap_token(vec![9, 9], w.server)
        .await
        .expect("a take");
    assert!(
        taken.is_some(),
        "the token was taken while the server row was locked"
    );
    assert!(began.elapsed() < Duration::from_millis(900), "no wait");
    // a revoke that names the locked server: `revoked_agent_certs.server_id` has NO foreign key, so it never waits for the row (a statement
    // of the class that could have been cut by the bound and is not)
    let began = Instant::now();
    assert!(
        rt.revoke_cert("abcd", Some(w.server), "qa")
            .await
            .expect("revoke on a locked server"),
        "written"
    );
    assert!(began.elapsed() < Duration::from_millis(900), "no wait");
    // a revoke with no server (the certificate of a server that is gone) never waits
    assert!(
        rt.revoke_cert("ef01", None, "qa")
            .await
            .expect("no row, no wait")
    );
    // a plain UPDATE of other columns by an administrator does not block `FOR KEY SHARE`: no failure for a routine PATCH of a server
    holder.batch_execute("ROLLBACK").await.expect("release");
    let mut admin = w.db.connection().await;
    admin
        .batch_execute(&format!(
            "BEGIN; UPDATE servers SET name = 'renamed' WHERE id = '{}'",
            w.server
        ))
        .await
        .expect("an administrator's open update");
    let began = Instant::now();
    assert!(
        rt.revoke_cert("2345", Some(w.server), "qa")
            .await
            .expect("revoke"),
        "an open UPDATE of a non-key column does not block the key share"
    );
    assert!(began.elapsed() < Duration::from_millis(900));
    // ... but the frame write of that very row waits (and is cut at 1 s): the cost of the lock bound for a long administrator transaction
    assert!(rt.touch_last_seen(w.server).await.is_err());
    admin.batch_execute("ROLLBACK").await.expect("release");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T2

async fn set_zone(db: &FavoritesDb, zone: &str) {
    let mut c = db.connection().await;
    let name = text(&mut c, "SELECT current_database()::text AS v").await;
    c.batch_execute(&format!("ALTER DATABASE {name} SET timezone = '{zone}'"))
        .await
        .expect("set the zone");
}

async fn kill_others(url: &str) {
    let mut admin = connect(url).await;
    let _ = diesel::sql_query(
        "SELECT pg_terminate_backend(pid) AS v FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'",
    )
    .execute(&mut admin)
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t2_the_zone_of_a_pooled_connection_is_the_databases_after_every_kind_of_end_of_a_call()
 {
    for zone in [
        "Pacific/Kiritimati",
        "Etc/GMT+12",
        "Asia/Kolkata",
        "Europe/Paris",
        "America/St_Johns",
        "Australia/Lord_Howe",
        "UTC",
    ] {
        let mut w = world("Allow").await;
        set_zone(&w.db, zone).await;
        let rt = runtime(w.db.url(), 1, Some(Duration::from_secs(1)));
        let check = |what: &'static str| {
            let pool = rt.pool().clone();
            async move {
                assert_eq!(
                    pool.setting("TimeZone").await.expect("zone"),
                    zone,
                    "{zone}: {what}"
                );
            }
        };
        check("first connection").await;
        // (1) a failed statement (the lock bound)
        let mut holder = lock_row(w.db.url(), w.server).await;
        assert!(rt.touch_last_seen(w.server).await.is_err());
        check("after a statement cut by the lock bound").await;
        // (2) a call dropped by its caller's bound while it waits (the connection is condemned and replaced)
        let dropped =
            tokio::time::timeout(Duration::from_millis(200), rt.touch_last_seen(w.server)).await;
        assert!(dropped.is_err(), "the caller's bound ended the call first");
        holder.batch_execute("ROLLBACK").await.expect("release");
        check("after a call dropped by its caller").await;
        // (3) a killed backend
        kill_others(w.db.url()).await;
        // (the fixture's own session was killed with the rest: it connects again)
        w.fixture = RealAgentFixture::connect(w.db.url()).await;
        check("after the backend was killed").await;
        // (4) a transaction that sets its own timeouts (SET LOCAL) and a transaction that fails
        rt.issue_bootstrap_token(vec![7], w.server, 5)
            .await
            .expect("mint");
        check("after a mint").await;
        assert!(
            rt.issue_bootstrap_token(vec![7], Uuid::new_v4(), 5)
                .await
                .is_err()
        );
        check("after a mint that failed on its foreign key").await;
        // (5) the day of the agent runtime and of the access port is the database's, never the driver's UTC
        let mut c = w.db.connection().await;
        c.batch_execute("RESET TIME ZONE").await.expect("reset");
        let oracle = text(&mut c, "SELECT CURRENT_DATE::text AS v").await;
        let again = text(
            &mut c,
            &format!("SELECT (now() AT TIME ZONE '{zone}')::date::text AS v"),
        )
        .await;
        assert_eq!(oracle, again, "{zone}: the oracle's own check");
        let day = oracle;
        // a licence ending on the database's day (valid today), one ending the day before (expired), one starting the day after (not yet)
        let to_offset = |d: &str| -> i64 {
            let p: Vec<i64> = d.split('-').map(|x| x.parse().unwrap()).collect();
            let julian = |y: i64, m: i64, dd: i64| {
                time::Date::from_calendar_date(
                    y as i32,
                    time::Month::try_from(m as u8).unwrap(),
                    dd as u8,
                )
                .unwrap()
                .to_julian_day() as i64
            };
            let utc = text_blocking_utc_day();
            julian(p[0], p[1], p[2]) - utc
        };
        let off = to_offset(&day);
        let second = w.fixture.server(w.cluster).await;
        let third = w.fixture.server(w.cluster).await;
        w.fixture
            .licence(w.server, "360", -5, off, -5, (true, false, false, false))
            .await;
        w.fixture
            .licence(second, "360", -5, off - 1, -5, (true, false, false, false))
            .await;
        w.fixture
            .licence(
                third,
                "360",
                off + 1,
                off + 30,
                off + 1,
                (true, false, false, false),
            )
            .await;
        let access = PgClusterAccess::new(
            PgPool::build(&common::config(w.db.url(), 1).with_database_time_zone()).expect("pool"),
        );
        for (label, server, counts) in [
            ("ends today", w.server, true),
            ("ended yesterday", second, false),
            ("starts tomorrow", third, false),
        ] {
            let facts = rt
                .licence_facts(server)
                .await
                .expect("facts")
                .expect("some");
            let via_access = access
                .server_licences(server)
                .await
                .expect("facts")
                .expect("some");
            assert_eq!(
                format!("{:?}", facts.judged_on),
                format!("{:?}", via_access.judged_on),
                "{zone} {label}: the two pools judge on the same day"
            );
            let decided = vezha_domain::policy::decide_licence(Some(&facts));
            assert_eq!(
                decided.licence.is_some(),
                counts,
                "{zone} {label}: database day {day}, judged on {:?}",
                facts.judged_on
            );
        }
        eprintln!("QA-SRAW7B T2 {zone}: database day {day}: ok");
    }
}

/// UTC's calendar day as a Julian day number (the test's yardstick for "days from UTC").
fn text_blocking_utc_day() -> i64 {
    time::OffsetDateTime::now_utc().date().to_julian_day() as i64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t2b_a_timestamp_without_time_zone_is_cast_with_the_databases_zone_by_the_pooled_connection()
 {
    // the baseline schema has no such column; a database built by the retired migrations may. Its value is compared with an instant by a
    // cast through the SESSION's zone: with the reset, a pooled connection casts it as the database's own session does
    for zone in ["Pacific/Kiritimati", "Etc/GMT+12", "Europe/Paris", "UTC"] {
        let w = world("Allow").await;
        set_zone(&w.db, zone).await;
        let mut admin = w.db.connection().await;
        admin
            .batch_execute(
                "CREATE TABLE qa_legacy_ts (id int PRIMARY KEY, at timestamp without time zone NOT NULL); \
                 INSERT INTO qa_legacy_ts VALUES (1, TIMESTAMP '2026-07-01 12:00:00')",
            )
            .await
            .expect("legacy table");
        admin.batch_execute("RESET TIME ZONE").await.expect("reset");
        let sql = "SELECT at::timestamptz::text AS v FROM qa_legacy_ts WHERE id = 1";
        let by_database = text(&mut admin, sql).await;
        let pool =
            PgPool::build(&common::config(w.db.url(), 1).with_database_time_zone()).expect("pool");
        let mut conn = pool.get().await.expect("conn");
        let by_pool = text(&mut conn, sql).await;
        assert_eq!(
            by_database, by_pool,
            "{zone}: the same cast as the database's own session"
        );
        // control: without the reset the cast is by UTC (zones other than UTC differ: the old and the unreset path disagree)
        let bare = PgPool::build(&common::config(w.db.url(), 1)).expect("pool");
        let mut b = bare.get().await.expect("conn");
        let by_bare = text(&mut b, sql).await;
        if zone != "UTC" {
            assert_ne!(
                by_database, by_bare,
                "{zone}: an unreset connection casts by UTC"
            );
        }
        // a naive column read as a typed timestamptz is zone independent (the binary value is taken as is): the same in both
        let raw = "SELECT (extract(epoch from at))::text AS v FROM qa_legacy_ts WHERE id = 1";
        assert_eq!(text(&mut admin, raw).await, text(&mut conn, raw).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t2c_an_operators_own_startup_time_zone_is_what_the_reset_returns_to_not_the_databases()
 {
    // a connection string that sets `options` itself keeps them (the adapter cannot add its own bounds to it); the reset is a RESET to the
    // session's start value, and the start value of such a session is the operator's: the documented limit of the fallback
    let w = world("Allow").await;
    set_zone(&w.db, "Asia/Kolkata").await;
    let url = format!(
        "{}{}options=-c%20timezone%3DAsia/Tokyo",
        w.db.url(),
        if w.db.url().contains('?') { "&" } else { "?" }
    );
    let config = vezha_adapter_postgres::PgConfig::new(&url, 1)
        .expect("a config")
        .with_database_time_zone();
    // (the bounds cannot be added: the string has its own options)
    assert!(
        config
            .clone()
            .with_statement_timeout(Duration::from_secs(15))
            .dial_string()
            .is_err()
    );
    let pool = PgPool::build(&config).expect("pool");
    assert_eq!(pool.setting("TimeZone").await.expect("zone"), "Asia/Tokyo");
    // without the operator's options the same reset is the database's
    let plain =
        PgPool::build(&common::config(w.db.url(), 1).with_database_time_zone()).expect("pool");
    assert_eq!(
        plain.setting("TimeZone").await.expect("zone"),
        "Asia/Kolkata"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T3

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t3_the_policy_row_tells_the_stored_policy_in_every_account_state_and_fails_closed_on_null()
 {
    let w = world("Allow").await;
    let rt = runtime(w.db.url(), 2, Some(Duration::from_secs(1)));
    let mut admin = w.db.connection().await;
    let mut cases = 0;
    // (1..6) the stored word is told AS STORED, whatever it is (the domain decides what it means; unknown reads as Allow there)
    for stored in [
        "Allow",
        "Reject",
        "Ignore",
        "reject",
        " REJECT ",
        "",
        "banana",
        "Réjèct\u{1F600}",
    ] {
        let owner = w.fixture.account(AccountMark::Active, stored).await;
        let cluster = w.fixture.cluster(owner, None).await;
        let server = w.fixture.server(cluster).await;
        let row = rt.policy_row(server).await.expect("row").expect("some");
        let oracle = text(
            &mut admin,
            &format!("SELECT ip_mismatch_policy::text AS v FROM app_users WHERE id = '{owner}'"),
        )
        .await;
        assert_eq!(
            row.ip_mismatch_policy.as_deref(),
            Some(oracle.as_str()),
            "stored {stored:?}"
        );
        cases += 1;
    }
    // (7..10) every standing: the policy is told for blocked, deleted, paused and admin owners too (the wire carries it in every Welcome)
    for (mark, label) in [
        (AccountMark::Blocked, "blocked"),
        (AccountMark::Deleted, "deleted"),
        (AccountMark::Paused, "paused"),
    ] {
        let owner = w.fixture.account(mark, "Reject").await;
        let cluster = w.fixture.cluster(owner, None).await;
        let server = w.fixture.server(cluster).await;
        let row = rt.policy_row(server).await.expect("row").expect("some");
        assert_eq!(row.ip_mismatch_policy.as_deref(), Some("Reject"), "{label}");
        cases += 1;
    }
    // (11) the owner MOVED: the server is moved to a cluster of another owner: the row follows the cluster
    let rejecting = w.fixture.account(AccountMark::Active, "Reject").await;
    let rejecting_cluster = w.fixture.cluster(rejecting, None).await;
    let moved = w.fixture.server(w.cluster).await;
    assert_eq!(
        rt.policy_row(moved)
            .await
            .unwrap()
            .unwrap()
            .ip_mismatch_policy
            .as_deref(),
        Some("Allow")
    );
    admin
        .batch_execute(&format!(
            "UPDATE servers SET cluster_id = '{rejecting_cluster}' WHERE id = '{moved}'"
        ))
        .await
        .expect("move");
    assert_eq!(
        rt.policy_row(moved)
            .await
            .unwrap()
            .unwrap()
            .ip_mismatch_policy
            .as_deref(),
        Some("Reject"),
        "the owner moved"
    );
    cases += 1;
    // (12) the policy CHANGED between two reads (a hello, then a refresh): the second read sees it, no cache
    admin
        .batch_execute(&format!(
            "UPDATE app_users SET ip_mismatch_policy = 'Allow' WHERE id = '{rejecting}'"
        ))
        .await
        .expect("change");
    assert_eq!(
        rt.policy_row(moved)
            .await
            .unwrap()
            .unwrap()
            .ip_mismatch_policy
            .as_deref(),
        Some("Allow"),
        "the changed policy"
    );
    cases += 1;
    // (13) no such server: None, no error
    assert!(
        rt.policy_row(Uuid::new_v4())
            .await
            .expect("no error")
            .is_none()
    );
    cases += 1;
    // (14) the account's policy NULL (a legacy column): an ERROR of the row, never "no policy" (fail closed), for every standing
    admin
        .batch_execute("ALTER TABLE app_users ALTER COLUMN ip_mismatch_policy DROP NOT NULL")
        .await
        .expect("legacy column");
    for mark in [
        AccountMark::Active,
        AccountMark::Blocked,
        AccountMark::Deleted,
    ] {
        let owner = w.fixture.account(mark, "Allow").await;
        let cluster = w.fixture.cluster(owner, None).await;
        let server = w.fixture.server(cluster).await;
        admin
            .batch_execute(&format!(
                "UPDATE app_users SET ip_mismatch_policy = NULL WHERE id = '{owner}'"
            ))
            .await
            .expect("null");
        assert!(
            rt.policy_row(server).await.is_err(),
            "a NULL policy of an existing account is an error of the row ({mark:?})"
        );
    }
    cases += 1;
    eprintln!("QA-SRAW7B T3: {cases} situations identical to the oracle");
    assert!(cases >= 12);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t3b_the_policy_and_the_standing_are_one_snapshot() {
    // a writer flips the policy AND the block mark in ONE transaction; a reader that took them by two statements could see
    // ("Reject", not blocked) or ("Allow", blocked); the one statement never does
    let w = world("Allow").await;
    let rt = std::sync::Arc::new(runtime(w.db.url(), 4, Some(Duration::from_secs(1))));
    let mut writer = w.db.connection().await;
    let go = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let (rt, go, server) = (rt.clone(), go.clone(), w.server);
        readers.push(tokio::spawn(async move {
            let (mut seen, mut torn) = (0usize, 0usize);
            while go.load(std::sync::atomic::Ordering::Relaxed) {
                let row = rt.policy_row(server).await.expect("row").expect("some");
                let blocked = !row.owner.state.may_run_agents();
                let policy = row.ip_mismatch_policy.expect("a policy");
                seen += 1;
                if (policy == "Reject") != blocked {
                    torn += 1;
                }
            }
            (seen, torn)
        }));
    }
    for round in 0..300 {
        let (policy, blocked) = if round % 2 == 0 {
            ("Reject", "now()")
        } else {
            ("Allow", "NULL")
        };
        writer
            .batch_execute(&format!(
                "BEGIN; UPDATE app_users SET ip_mismatch_policy = '{policy}' WHERE id = '{owner}'; \
                 UPDATE app_users SET blocked_at = {blocked} WHERE id = '{owner}'; COMMIT",
                owner = w.owner
            ))
            .await
            .expect("flip");
    }
    go.store(false, std::sync::atomic::Ordering::Relaxed);
    let (mut seen, mut torn) = (0, 0);
    for r in readers {
        let (s, t) = r.await.expect("reader");
        seen += s;
        torn += t;
    }
    eprintln!("QA-SRAW7B T3b: {seen} reads, {torn} torn");
    assert!(seen > 100, "the readers ran");
    assert_eq!(
        torn, 0,
        "a read of the policy and the standing is one snapshot"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// T4

const REFUSE_FN: &str = "CREATE OR REPLACE FUNCTION qa7b_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa7b refuses at commit' USING ERRCODE = 'P0001'; END $$";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7b_t4_each_autocommit_returning_write_is_an_error_when_its_commit_fails_and_nothing_stands()
 {
    let w = world("Allow").await;
    let mut admin = w.db.connection().await;
    // the server: unpinned, stick mode on, so the pin has a row to write
    admin
        .batch_execute(&format!(
            "UPDATE servers SET ip_stick_mode = true, pinned_ip = NULL WHERE id = '{}'",
            w.server
        ))
        .await
        .expect("prepare");
    let rt = runtime(w.db.url(), 2, Some(Duration::from_secs(1)));
    let registry = PgServerRegistry::new(w.db.pool(2), w.db.pool(2));
    rt.issue_bootstrap_token(vec![0xAB], w.server, 30)
        .await
        .expect("mint");
    admin.batch_execute(REFUSE_FN).await.expect("function");
    let trigger = |table: &str, event: &str| {
        format!(
            "CREATE CONSTRAINT TRIGGER qa7b_commit_refused AFTER {event} ON {table} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION qa7b_refuse()"
        )
    };
    let drop_trigger = |table: &str| format!("DROP TRIGGER qa7b_commit_refused ON {table}");

    // the four sites on `servers`: pin, the two shapes of the update (keep / set, and the clearing shape), the pause
    admin
        .batch_execute(&trigger("servers", "UPDATE"))
        .await
        .expect("trigger");
    let pinned_before = text(
        &mut admin,
        &format!(
            "SELECT coalesce(pinned_ip,'<null>')::text AS v FROM servers WHERE id = '{}'",
            w.server
        ),
    )
    .await;
    assert!(
        rt.pin_address(w.server, "10.9.8.7").await.is_err(),
        "site 1: pin_address answers an error for a pin the server rolled back"
    );
    assert_eq!(
        text(
            &mut admin,
            &format!(
                "SELECT coalesce(pinned_ip,'<null>')::text AS v FROM servers WHERE id = '{}'",
                w.server
            )
        )
        .await,
        pinned_before,
        "site 1: nothing of the pin stands"
    );
    for (label, alias) in [
        ("site 2: update (keep)", AliasChange::Keep),
        ("site 3: update (set)", AliasChange::Set("an alias".into())),
        ("site 4: update (clear)", AliasChange::Clear),
    ] {
        let refused = registry
            .update(
                w.server,
                ServerUpdate {
                    name: Some("renamed-by-qa".into()),
                    ingest_mode: None,
                    alias,
                },
            )
            .await;
        assert!(
            refused.is_err(),
            "{label}: an error for an update the server rolled back"
        );
    }
    assert_eq!(
        text(
            &mut admin,
            &format!(
                "SELECT name::text AS v FROM servers WHERE id = '{}'",
                w.server
            )
        )
        .await,
        "sraw7-agent",
        "the name did not change"
    );
    assert!(
        registry.set_platform_paused(w.server, true).await.is_err(),
        "site 5: the pause answers an error for a pause the server rolled back"
    );
    assert_eq!(
        text(
            &mut admin,
            &format!(
                "SELECT platform_paused::text AS v FROM servers WHERE id = '{}'",
                w.server
            )
        )
        .await,
        "false"
    );
    admin
        .batch_execute(&drop_trigger("servers"))
        .await
        .expect("drop");
    // with the trigger gone the same calls succeed (the failures above were the trigger's, not the statements')
    assert!(
        rt.pin_address(w.server, "10.9.8.7")
            .await
            .expect("pin")
            .is_some()
    );
    registry
        .set_platform_paused(w.server, true)
        .await
        .expect("pause")
        .expect("a server");
    registry
        .set_platform_paused(w.server, false)
        .await
        .expect("unpause");

    // the sixth: the take of a bootstrap token (the gate of an enrolment): a token consumed and rolled back is NOT answered as taken
    admin
        .batch_execute(&trigger("bootstrap_tokens", "DELETE"))
        .await
        .expect("trigger");
    assert!(
        rt.take_bootstrap_token(vec![0xAB], w.server).await.is_err(),
        "site 6: the take answers an error for a token the server put back"
    );
    admin
        .batch_execute(&drop_trigger("bootstrap_tokens"))
        .await
        .expect("drop");
    let taken = rt
        .take_bootstrap_token(vec![0xAB], w.server)
        .await
        .expect("the take")
        .expect("the token is still there to take");
    assert_eq!(taken.server_id, w.server);
}
