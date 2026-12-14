//! VEZHA-33 F2, backend integration 9 (TL review finding 6): the business pool opens a few
//! connections at start instead of one (`PgPool::warm`, called at the end of `open_business_pool`).
//!
//! * plain tier: a warm-up over a pool that cannot connect is not an error and opens nothing; the
//!   start function calls it as a statement that cannot fail the start (a source pin);
//! * database tier: the pool is warm after the start (and no larger than its size, and no place of
//!   a caller is taken); a warm-up that cannot connect does not stop the start; the cold burst of
//!   2000 gate calls at the production pool size (10, 5 s acquire bound) over connects that take
//!   400 ms each, measured with a cold and with a warm pool.

use crate::db_fault_harness::FaultyPostgres;
use crate::http_harness::TestApp;
use crate::oidc_stub::*;
use crate::pg_pool::PoolConfig;
use crate::*;
use futures_util::future::join_all;
use std::time::Duration as StdDur;

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

/// A pool that cannot connect (no database behind it) is warmed to nothing, at once, without an
/// error, and is the same pool afterwards: it still answers its own 503.
#[tokio::test]
async fn warming_a_pool_that_cannot_connect_opens_nothing_and_is_not_an_error() {
    let pool = PgPool::unconnected();
    let started = Instant::now();
    assert_eq!(pool.warm(4).await, 0);
    assert_eq!(pool.warm(0).await, 0);
    assert!(
        started.elapsed() < StdDur::from_secs(5),
        "a failing warm-up does not wait: {:?}",
        started.elapsed()
    );
    let stats = pool.stats();
    assert_eq!((stats.idle, stats.in_use, stats.waiters), (0, 0, 0));
    match pool.get().await {
        Ok(_) => panic!("a pool with no database handed out a connection"),
        Err(refused) => assert_eq!(refused.code, 0x00090001),
    }
}

/// The start function warms the pool as a statement: nothing that goes wrong in the warm-up can
/// end the start (no `?`, no `unwrap`), and it comes after the schema preparation and before the
/// pool is returned. The size is the one this change decided (4, and never more than the pool).
#[test]
fn the_start_warms_the_business_pool_after_the_preparation_and_never_fails_on_it() {
    // VEZHA-37: the start function left main.rs for `bootstrap/config.rs`: read the source corpus
    let main = crate::source_corpus::MAIN;
    let at = main
        .find("async fn open_business_pool(")
        .expect("open_business_pool");
    let body = &main[at..];
    let body = &body[..body.find("\n}\n").expect("the end of the function")];
    let prepared = body
        .find("prepare_business_database(")
        .expect("the preparation");
    let warmed = body
        .find("    pool.warm(BUSINESS_POOL_WARM).await;\n")
        .expect("a warm-up statement with no `?` and no unwrap");
    let returned = body.find("    Ok(pool)").expect("the pool is returned");
    assert!(prepared < warmed && warmed < returned, "{body}");
    assert_eq!(
        main.matches("const BUSINESS_POOL_WARM: usize = 4;").count(),
        1
    );
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

/// After the start the pool holds `min(its size, 4)` connections, all idle: the first crowd does
/// not meet a pool of one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_business_pool_is_warm_after_the_start() {
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    let pool = open_business_pool(db.url()).await.unwrap();
    let stats = pool.stats();
    assert_eq!(stats.max_size, 4, "the pool of a test");
    assert_eq!(
        (stats.idle, stats.in_use, stats.waiters),
        (stats.max_size.min(BUSINESS_POOL_WARM), 0, 0),
        "{stats:?}"
    );
    assert_eq!(pool.open_connections(), 4);
    // and they are connections that work: four callers at once, each with one of them
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(pool.get().await.unwrap());
    }
    for conn in &held {
        let row = conn.query_one("SELECT 1::int", &[]).await.unwrap();
        assert_eq!(row.get::<_, i32>(0), 1);
    }
    assert_eq!(pool.open_connections(), 4, "no fifth connection was opened");
}

/// `warm(n)` brings the pool to `min(n, size)` connections, never more, and a second call changes
/// nothing; the pool it was called on works as before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_warm_opens_up_to_the_wanted_number_and_never_beyond_the_size_of_the_pool() {
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    for (size, wanted, expected) in [(10, 4, 4), (10, 100, 10), (2, 4, 2), (10, 1, 1), (3, 0, 1)] {
        let pool = PgPool::with_config(db.url(), "business", PoolConfig::new(size))
            .await
            .unwrap();
        assert_eq!(
            pool.warm(wanted).await,
            expected,
            "size {size} wanted {wanted}"
        );
        assert_eq!(
            pool.warm(wanted).await,
            expected,
            "a second call is a no-op"
        );
        assert_eq!(pool.open_connections(), expected);
        assert_eq!(pool.stats().idle, expected);
    }
}

/// The warm-up opens connections for the idle list and takes no place from a caller: with every
/// place held it opens nothing and returns at once; with one held it opens the rest around it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_warm_takes_no_place_from_a_caller_that_holds_one() {
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    let pool = PgPool::with_config(db.url(), "business", PoolConfig::new(3))
        .await
        .unwrap();
    let first = pool.get().await.unwrap();
    assert_eq!(
        pool.warm(3).await,
        3,
        "the held one counts, two more are opened"
    );
    let stats = pool.stats();
    assert_eq!((stats.idle, stats.in_use), (2, 1), "{stats:?}");
    // all three places are held now: a warm-up has nothing to open and does not wait
    let second = pool.get().await.unwrap();
    let third = pool.get().await.unwrap();
    let started = Instant::now();
    assert_eq!(pool.warm(10).await, 3);
    assert!(started.elapsed() < StdDur::from_secs(2));
    drop((first, second, third));
    let stats = pool.stats();
    assert_eq!((stats.idle, stats.in_use), (3, 0), "{stats:?}");
}

/// A warm-up that cannot connect does not stop the start: the server takes the first connection
/// (the preparation runs on it) and then closes every new one, which is what the warm-up meets.
/// The start returns the pool with the one connection it has, which works; once the server takes
/// connections again the pool opens more, as a cold pool always did.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_failing_warm_up_does_not_stop_the_start() {
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    // VEZHA-29 S-RAW-1: the migrator takes the first connection of the start (its own, before the pool opens), the pool's first connection is
    // the second one, and the warm-up meets the closed ones from the third on.
    // VEZHA-29 S-RAW-1c: the migrator opens a SECOND connection for a moment to prove the first one direct (the probe, QB-2), so the start
    // takes TWO connections before the pool opens: the pool's first connection is the third, and the warm-up meets the closed ones from the fourth
    endpoint.serve_only(3);
    let pool = open_business_pool(endpoint.url())
        .await
        .expect("the start goes on without the warm-up");
    assert!(
        endpoint.accepted() >= 4,
        "the warm-up did try a second connection: {}",
        endpoint.accepted()
    );
    assert_eq!(
        pool.open_connections(),
        1,
        "only the first connection exists"
    );
    {
        let conn = pool.get().await.unwrap();
        let row = conn.query_one("SELECT 1::int", &[]).await.unwrap();
        assert_eq!(row.get::<_, i32>(0), 1);
    }
    endpoint.restore();
    let (a, b) = (pool.get().await.unwrap(), pool.get().await.unwrap());
    assert_eq!(pool.open_connections(), 2, "the pool grows on demand again");
    drop((a, b));
}

#[derive(Debug, Default, Clone, Copy)]
struct Burst {
    right: usize,
    refused_503: usize,
    refused_deny: usize,
    /// an answer that is not the right one (a false positive or negative)
    wrong: usize,
    /// an error that is neither of the two refusals above, with the status and code of the last one
    other_error: usize,
    other_seen: (u16, u64),
    took: StdDur,
    /// connections the pool held when the crowd arrived (the connections the start left it)
    open_before: usize,
    /// connections it held when every call had been answered
    open_after: usize,
}

/// 2000 gate calls at once at the production pool size (10) and acquire bound (5 s), on a pool
/// that has `warmed` connections (1 = the pool a start opened before the warm-up) and a database
/// that takes `connect_delay` to establish a NEW connection (a loaded host).
async fn burst(warmed: usize, connect_delay: StdDur) -> Burst {
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    let fixture = AuthFixture::seed(&db).await;
    let sql = connect_postgres(db.url(), "warm-probe").await.unwrap();
    let server = Uuid::new_v4();
    sql.execute(
        "INSERT INTO servers (id, cluster_id, name) VALUES ($1, $2, 'web-01')",
        &[&server, &fixture.cluster_id],
    )
    .await
    .unwrap();
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let pool = PgPool::with_config(endpoint.url(), "business", PoolConfig::new(10))
        .await
        .unwrap()
        .with_acquire_limit(StdDur::from_secs(5));
    if warmed > 1 {
        assert_eq!(pool.warm(warmed).await, warmed);
    }
    // the host gets loaded after the start
    endpoint.delay_new_connections(connect_delay);
    let app = TestApp::builder()
        .database(db)
        .business_pool(pool)
        .build()
        .await;
    let state = &*app.state;
    let (cluster, f) = (fixture.cluster_id, &fixture);
    let open_before = state.business_db.open_connections();
    let started = Instant::now();
    // VEZHA-35 PG2c-3: the workload is a read that takes its connection from the IN-TREE pool, which is what this burst is about (the
    // pool's size, bound and warm-up). It used to be the gate calls (`has_cluster_membership`, ...) and then the account standing of
    // the caller (`reject_if_blocked_or_deleted`); every one of them reads through the access port's own pool now (PG2c-1, PG2c-3), so a
    // burst of them no longer warms or fills the in-tree pool. What the in-tree pool still serves is every other read of a request
    // (the identity lookup, the handlers' own queries): the same row the standing read, read here on an in-tree connection, answers
    // "is this account blocked or deleted" and the answer is checked against the fixture's. `cluster`, `server` stay for the fixture's sake.
    let _ = (server, cluster);
    async fn blocked_or_deleted(state: &AppState, id: &Uuid) -> Result<bool, ApiError> {
        let conn = state.business_db.get().await?;
        let row = conn
            .query_one(
                "SELECT (blocked_at IS NOT NULL OR deleted_at IS NOT NULL) FROM app_users WHERE id = $1",
                &[id],
            )
            .await
            .map_err(|e| crate::http::support::db_error("in-tree read of the burst", e))?;
        Ok(row.get::<_, bool>(0))
    }
    let answers = join_all((0..2000usize).map(|n| async move {
        let (id, expect_blocked) = match n % 5 {
            0 => (&f.manager.id, false),
            1 => (&f.outsider.id, false),
            2 => (&f.blocked.id, true),
            3 => (&f.viewer.id, false),
            _ => (&f.owner.id, false),
        };
        let answer = blocked_or_deleted(state, id)
            .await
            .map(|blocked| blocked == expect_blocked);
        (n % 5, answer)
    }))
    .await;
    let mut result = Burst {
        took: started.elapsed(),
        open_before,
        open_after: state.business_db.open_connections(),
        ..Burst::default()
    };
    for (_kind, answer) in answers {
        match answer {
            Ok(true) => result.right += 1,
            Err(e) if e.code == 0x00090001 => result.refused_503 += 1,
            Err(e) if e.code == 0x00030022 => result.refused_deny += 1,
            Ok(false) => result.wrong += 1,
            Err(e) => {
                result.other_error += 1;
                result.other_seen = (e.status.as_u16(), e.code);
            }
        }
    }
    assert_eq!(app.state.business_db.stats().in_use, 0, "{result:?}");
    result
}

/// What ten callers that ALL hold a connection at the same time cost a pool of ten with `warmed` connections open: counted, not timed
/// (VEZHA-35 PG2c-8). The callers meet at a barrier of ten after each has its connection, so the pool must have ten open at that moment
/// whatever the host's speed or load, and the number of connections it had to OPEN for them is exactly what the server accepted from it
/// during the crowd (the forwarding endpoint counts every accepted socket).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Crowd {
    /// Connections the pool held when the crowd arrived (what the start left it).
    open_before: usize,
    /// Connections the server accepted from the pool while the crowd was served: what the pool had to open for it.
    opened_for_the_crowd: usize,
    /// Connections the pool held when every caller had been answered.
    open_after: usize,
    /// Callers that got a connection that answered `SELECT 1`.
    answered: usize,
}

async fn crowd(warmed: usize) -> Crowd {
    const CALLERS: usize = 10;
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    // the acquire bound is far above anything a loaded host needs: no caller is refused, whatever the load (the claim is about counts)
    let pool = PgPool::with_config(endpoint.url(), "business", PoolConfig::new(CALLERS))
        .await
        .unwrap()
        .with_acquire_limit(StdDur::from_secs(120));
    if warmed > 1 {
        assert_eq!(pool.warm(warmed).await, warmed);
    }
    let open_before = pool.open_connections();
    let accepted_before = endpoint.accepted();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(CALLERS));
    let pool = &pool;
    let answers = join_all((0..CALLERS).map(|_| {
        let barrier = barrier.clone();
        async move {
            let conn = pool.get().await.unwrap();
            // nobody lets go before all ten hold one: ten places, ten connections, at once
            barrier.wait().await;
            let row = conn.query_one("SELECT 1::int", &[]).await.unwrap();
            row.get::<_, i32>(0)
        }
    }))
    .await;
    Crowd {
        open_before,
        opened_for_the_crowd: endpoint.accepted() - accepted_before,
        open_after: pool.open_connections(),
        answered: answers.iter().filter(|one| **one == 1).count(),
    }
}

/// The cold burst, before and after the warm-up, on the same tree: 2000 gate calls at once at pool
/// 10 and the 5 s bound, every new connection taking 400 ms (a loaded host). The numbers are
/// printed (`R8_COLD_BURST`); the assertions are that no answer is WRONG (a refusal is the pool's
/// 503 or the gate's fail-closed 403, never a wrong positive), that every call is accounted for, and
/// that the pool the crowd met held the connections the start left it (4 against 1).
///
/// What this test used to assert, and why it does not any more: (1) that the warm pool refused no more
/// than the cold one plus 200 of the 2000 (a coin that fell the wrong way whenever the host was busy, PG2c-3);
/// (2) PG2c-8, rulebook 701.1: that the burst itself took the pool to its size of 10 and that the warm pool then had fewer
/// connections to open than the cold one (`open_after == 10`, `to_open(warm) < to_open(cold)`). That was a TIMING comparison: whether
/// 2000 calls over connections that take 400 ms to open get as far as the tenth connection before the answers are in depends on the host
/// (the PG2c-7 QA's one full database run on a loaded host ended with 8 open where 10 were expected, 5 of 5 green alone). The claim is
/// kept and made exact: [`crowd`] serves ten callers that all hold a connection at once (a barrier, not a clock) and counts the connections
/// the server accepted for them, cold and warm; the burst above keeps the claims that hold at any speed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_warm_pool_meets_the_cold_burst_no_worse_than_a_cold_one() {
    let delay = StdDur::from_millis(400);
    let cold = burst(1, delay).await;
    let warm = burst(BUSINESS_POOL_WARM, delay).await;
    eprintln!(
        "R8_COLD_BURST pool=10 acquire=5s connect_delay=400ms cold[{cold:?}] warm[{warm:?}] wall_cold_ms={} wall_warm_ms={}",
        cold.took.as_millis(),
        warm.took.as_millis()
    );
    for (label, run, held_at_the_start) in [("cold", cold, 1), ("warm", warm, BUSINESS_POOL_WARM)] {
        assert_eq!(run.wrong, 0, "{label}: {run:?}");
        assert_eq!(
            run.right + run.refused_503 + run.refused_deny + run.wrong + run.other_error,
            2000,
            "{label}: {run:?}"
        );
        assert_eq!(
            run.open_before, held_at_the_start,
            "{label}: the pool the crowd met: {run:?}"
        );
        assert!(
            (run.open_before..=10).contains(&run.open_after),
            "{label}: the pool never shrinks under a crowd and never passes its size: {run:?}"
        );
    }
    // the comparison, counted: ten callers hold a connection each at the same time
    let cold = crowd(1).await;
    let warm = crowd(BUSINESS_POOL_WARM).await;
    eprintln!("R8_COLD_BURST crowd cold[{cold:?}] warm[{warm:?}]");
    assert_eq!(
        cold,
        Crowd {
            open_before: 1,
            opened_for_the_crowd: 9,
            open_after: 10,
            answered: 10,
        },
        "the cold pool held 1 and opened the other 9"
    );
    assert_eq!(
        warm,
        Crowd {
            open_before: BUSINESS_POOL_WARM,
            opened_for_the_crowd: 10 - BUSINESS_POOL_WARM,
            open_after: 10,
            answered: 10,
        },
        "the warm pool held {BUSINESS_POOL_WARM} and opened the rest"
    );
    assert!(
        warm.opened_for_the_crowd < cold.opened_for_the_crowd,
        "the warm pool had as many connections to open as the cold one: warm {warm:?} cold {cold:?}"
    );
}

/// QA (VEZHA-35 PG2c-8): the crowd, again and again, in one process. `QAPG8_CROWDS` repetitions (default 5) of the cold and of the warm
/// crowd: every one must equal the committed numbers (cold 1 held + 9 opened, warm 4 held + 6 opened, ten answers). Prints the
/// distribution so that a run under load shows whether any wall-clock dependence is left.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c8_the_crowd_is_the_same_every_time() {
    let rounds: usize = std::env::var("QAPG8_CROWDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let mut seen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for _ in 0..rounds {
        let cold = crowd(1).await;
        let warm = crowd(BUSINESS_POOL_WARM).await;
        *seen.entry(format!("cold {cold:?}")).or_default() += 1;
        *seen.entry(format!("warm {warm:?}")).or_default() += 1;
    }
    for (shape, times) in &seen {
        eprintln!("QAPG8_CROWD {times:>4} x {shape}");
    }
    assert_eq!(
        seen.len(),
        2,
        "the crowd was not the same every time: {seen:#?}"
    );
}
