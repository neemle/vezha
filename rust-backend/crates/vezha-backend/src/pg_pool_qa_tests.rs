//! Independent QA of the pool and the transaction API (VEZHA-33 S1, branch `run8-s1g`): a seeded stress
//! test of the pool's accounting under cancellation and panics (plain tier, on the fake server of
//! `db_fault_harness`), the order in which waiters are served, and, on a real Postgres (database tier,
//! `#[ignore]`d), what happens to a connection when `PgConn::begin()` itself is cancelled while the
//! BEGIN is in flight.

use super::db_fault_harness::FaultyPostgres;
use super::*;
use crate::pg_pool::{PoolConfig, PoolStats};
use std::collections::HashSet;
use std::sync::Mutex as StdMutex;

const SIZE: usize = 5;
const TASKS: usize = 2000;
const SEED: u64 = 0x5EED_0033_0000_0001;

/// xorshift64*: a fixed seed gives the same plan on every run (the interleaving still varies).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The ids of the connections some task holds now. Inserting an id that is in there is a double
/// hand-out.
#[derive(Clone, Default)]
struct Held(Arc<StdMutex<HashSet<u64>>>);

/// Removes its id from the set when dropped, BEFORE the connection that follows it in a [`Lease`] goes back
/// to the pool (fields drop in order), so a later holder of the same id is never mistaken for a double.
struct Tracked {
    id: u64,
    held: Held,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.held.0.lock().unwrap().remove(&self.id);
    }
}

struct Lease {
    _tracked: Tracked,
    conn: PgConn,
}

impl Held {
    fn lease(&self, conn: PgConn) -> Lease {
        let id = conn.id();
        assert!(
            self.0.lock().unwrap().insert(id),
            "connection {id} was handed out twice"
        );
        Lease {
            _tracked: Tracked {
                id,
                held: self.clone(),
            },
            conn,
        }
    }
}

async fn pool_of(fake: &FaultyPostgres, size: usize, limit: StdDuration) -> PgPool {
    PgPool::with_config(fake.url(), "qa-stress", PoolConfig::new(size))
        .await
        .expect("the fake accepts the first connection")
        .with_acquire_limit(limit)
}

async fn work(pool: PgPool, held: Held, seed: u64, condemn: bool, done: Arc<StdMutex<[u64; 8]>>) {
    let mut rng = Rng(seed | 1);
    let action = rng.below(if condemn { 9 } else { 8 });
    let pause = StdDuration::from_micros(rng.below(2500));
    match action {
        // a plain acquire, a short hold, a release
        0 | 1 => {
            if let Ok(conn) = pool.get().await {
                let lease = held.lease(conn);
                tokio::time::sleep(pause).await;
                drop(lease);
                done.lock().unwrap()[0] += 1;
            }
        }
        // cancelled while waiting for a place or for the connect
        2 => {
            let bound = StdDuration::from_micros(rng.below(3000));
            if let Ok(Ok(conn)) = tokio::time::timeout(bound, pool.get()).await {
                drop(held.lease(conn));
            }
            done.lock().unwrap()[1] += 1;
        }
        // cancelled while holding
        3 => {
            let bound = StdDuration::from_micros(rng.below(3000));
            let _ = tokio::time::timeout(bound, async {
                if let Ok(conn) = pool.get().await {
                    let _lease = held.lease(conn);
                    tokio::time::sleep(StdDuration::from_millis(20)).await;
                }
            })
            .await;
            done.lock().unwrap()[2] += 1;
        }
        // a panic while holding
        4 => {
            let pool = pool.clone();
            let held = held.clone();
            let joined = tokio::spawn(async move {
                if let Ok(conn) = pool.get().await {
                    let _lease = held.lease(conn);
                    tokio::time::sleep(pause).await;
                    panic!("qa: a holder panics");
                }
            })
            .await;
            let _ = joined;
            done.lock().unwrap()[3] += 1;
        }
        // the class with the short bound
        5 => {
            if let Ok(conn) = pool.get_as(CallerClass::Unauthenticated).await {
                let lease = held.lease(conn);
                tokio::time::sleep(pause).await;
                drop(lease);
            }
            done.lock().unwrap()[4] += 1;
        }
        // the best-effort path
        6 => {
            if let Some(conn) = pool
                .usable_connection_within(StdDuration::from_millis(2))
                .await
            {
                let lease = held.lease(conn);
                tokio::time::sleep(pause).await;
                drop(lease);
            }
            done.lock().unwrap()[5] += 1;
        }
        // discarded by its holder
        7 => {
            if let Ok(conn) = pool.get().await {
                let mut lease = held.lease(conn);
                tokio::time::sleep(pause).await;
                lease.conn.discard();
            }
            done.lock().unwrap()[6] += 1;
        }
        // reported stalled while held (a place is given back at once, the holder closes it later)
        _ => {
            if let Ok(conn) = pool.get().await {
                let lease = held.lease(conn);
                pool.mark_stalled(lease.conn.id());
                tokio::time::sleep(pause).await;
                drop(lease);
            }
            done.lock().unwrap()[7] += 1;
        }
    }
}

/// After any storm: nothing is held, nobody waits, and the pool still has EXACTLY its size in places:
/// `SIZE` callers are served at once and the next one is turned away (no place was lost, none was made up).
async fn assert_pool_is_whole(pool: &PgPool, what: &str) {
    let stats = pool.stats();
    assert_eq!(
        stats.in_use, 0,
        "{what}: a connection is still counted as held: {stats:?}"
    );
    assert_eq!(
        stats.waiters, 0,
        "{what}: a waiter is still counted: {stats:?}"
    );
    assert!(
        stats.idle <= SIZE,
        "{what}: more idle connections than places: {stats:?}"
    );
    let mut leases = Vec::new();
    for n in 0..SIZE {
        leases.push(
            tokio::time::timeout(StdDuration::from_secs(10), pool.get())
                .await
                .unwrap_or_else(|_| panic!("{what}: place {n} was never served (a permit leaked)"))
                .unwrap_or_else(|e| panic!("{what}: place {n} refused: {}", e.code)),
        );
    }
    assert_eq!(pool.stats().in_use, SIZE, "{what}");
    let refused = pool.get().await.err().unwrap_or_else(|| {
        panic!("{what}: the pool has MORE places than its size (a permit was made up)")
    });
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
    drop(leases);
    assert_eq!(
        pool.stats(),
        PoolStats {
            max_size: SIZE,
            idle: pool.stats().idle,
            in_use: 0,
            waiters: 0
        },
        "{what}"
    );
}

async fn storm(condemn: bool) -> [u64; 8] {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, SIZE, StdDuration::from_millis(400)).await;
    let held = Held::default();
    let done = Arc::new(StdMutex::new([0_u64; 8]));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // the monitor: while no connection is reported stalled, the pool never holds more than its size
    let monitor = {
        let (pool, stop) = (pool.clone(), stop.clone());
        tokio::spawn(async move {
            let mut samples = 0_u64;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let stats = pool.stats();
                if !condemn {
                    assert!(
                        stats.idle + stats.in_use <= stats.max_size,
                        "more connections than places: {stats:?}"
                    );
                    assert!(pool.open_connections() <= SIZE);
                }
                samples += 1;
                tokio::time::sleep(StdDuration::from_micros(500)).await;
            }
            samples
        })
    };

    let mut seeds = Rng(SEED);
    let mut tasks = Vec::new();
    for _ in 0..TASKS {
        let seed = seeds.next();
        tasks.push(tokio::spawn(work(
            pool.clone(),
            held.clone(),
            seed,
            condemn,
            done.clone(),
        )));
    }
    let all = async {
        for task in tasks {
            task.await
                .expect("a task of the storm panicked outside its own panic action");
        }
    };
    tokio::time::timeout(StdDuration::from_secs(120), all)
        .await
        .expect("a deadlock: the storm did not finish in 120 s");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let samples = monitor.await.expect("the monitor saw an invariant broken");
    assert!(samples > 10, "the monitor ran ({samples} samples)");

    assert!(
        held.0.lock().unwrap().is_empty(),
        "a lease was never released"
    );
    assert_pool_is_whole(
        &pool,
        if condemn {
            "with stalls"
        } else {
            "without stalls"
        },
    )
    .await;
    // the guard is consumed inside the closure: no temporary outlives `done`
    done.lock().map(|counts| *counts).unwrap()
}

/// 2000 tasks, a seeded plan of acquire / release / cancel while waiting / cancel while holding /
/// panic while holding / discard / the short-bound class / the best-effort path: no connection is
/// ever held by two tasks, the pool never holds more than its size, nothing deadlocks, and when the storm
/// is over the pool has exactly its size in places.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_a_seeded_storm_of_cancelled_panicking_and_discarded_acquisitions_leaks_nothing() {
    let counts = storm(false).await;
    // every kind of action ran (the plan is fixed by the seed)
    assert!(
        counts[..7].iter().all(|n| *n > 50),
        "plan coverage: {counts:?}"
    );
}

/// The same storm with connections reported stalled while they are held (the condemnation hands the
/// place back at once and the holder's release forgets its permit): the places still add up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_the_storm_with_condemned_connections_still_ends_with_exactly_the_pools_size() {
    let counts = storm(true).await;
    assert!(counts.iter().all(|n| *n > 50), "plan coverage: {counts:?}");
}

/// Waiters are served in the order they arrived (the semaphore is fair): nobody starves behind later
/// arrivals.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_waiters_are_served_in_arrival_order() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 1, StdDuration::from_secs(30)).await;
    let first = pool.get().await.unwrap();
    let order = Arc::new(StdMutex::new(Vec::new()));
    let mut waiters = Vec::new();
    for n in 0..8_usize {
        let (pool_for_waiter, order) = (pool.clone(), order.clone());
        waiters.push(tokio::spawn(async move {
            let conn = pool_for_waiter.get().await.expect("served");
            order.lock().unwrap().push(n);
            tokio::time::sleep(StdDuration::from_millis(3)).await;
            drop(conn);
        }));
        // the next waiter is started only when this one is queued
        for _ in 0..400 {
            if pool.stats().waiters == n + 1 {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
        assert_eq!(pool.stats().waiters, n + 1, "waiter {n} queued");
    }
    drop(first);
    for waiter in waiters {
        waiter.await.unwrap();
    }
    assert_eq!(*order.lock().unwrap(), (0..8).collect::<Vec<_>>());
}

/// A waiter that is cancelled (its future dropped, its task aborted) takes nothing with it: the place that
/// is freed goes to the next waiter at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_an_aborted_waiter_does_not_swallow_the_place_that_is_freed() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 1, StdDuration::from_secs(30)).await;
    let first = pool.get().await.unwrap();
    let doomed = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.get().await.map(|_| ()) })
    };
    while pool.stats().waiters < 1 {
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
    let next = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.get().await.map(|conn| conn.id()) })
    };
    while pool.stats().waiters < 2 {
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
    doomed.abort();
    let _ = doomed.await;
    drop(first);
    let served = tokio::time::timeout(StdDuration::from_secs(5), next)
        .await
        .expect("the place went to the live waiter")
        .unwrap();
    assert!(served.is_ok());
    assert_eq!(pool.stats().waiters, 0);
}

/// The lifetime (30 minutes in production; here 150 ms): a connection older than it is not handed out
/// again (closed when found idle), one that grows old while a caller holds it is closed when released (never
/// in the middle of use), and a younger one is kept. The dev's tests pin the constant only.
#[tokio::test]
async fn qa_a_connection_older_than_the_lifetime_is_closed_never_recycled() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let mut config = PoolConfig::new(2);
    config.max_lifetime = StdDuration::from_millis(150);
    let pool = PgPool::with_config(fake.url(), "qa-lifetime", config)
        .await
        .expect("the fake accepts the first connection");
    // young: kept and reused
    let first = pool.get().await.unwrap().id();
    assert_eq!(
        pool.get().await.unwrap().id(),
        first,
        "a young connection is reused"
    );
    assert_eq!(pool.stats().idle, 1);
    // old and idle: not handed out, replaced
    tokio::time::sleep(StdDuration::from_millis(250)).await;
    let second = pool.get().await.unwrap();
    assert_ne!(
        second.id(),
        first,
        "an idle connection past its lifetime is not handed out"
    );
    assert_eq!(fake.accepted(), 2);
    // growing old in the hands of a caller: used to the end, closed on release
    tokio::time::sleep(StdDuration::from_millis(250)).await;
    assert!(!second.is_closed(), "never closed in the middle of use");
    drop(second);
    assert_eq!(
        pool.stats().idle,
        0,
        "released after its lifetime: closed, not put back"
    );
    let fresh = pool.get().await.unwrap();
    assert_eq!(pool.stats().in_use, 1);
    drop(fresh);
    assert_eq!(pool.stats().idle, 1);
}

/// `DB_POOL_MAX_SIZE` accepts any number of at least 1 (`resolve_max_size`), and `PoolConfig::new` hands it to
/// tokio's `Semaphore::new`, which panics above `usize::MAX >> 3` permits: an operator's absurd value
/// (`18446744073709551615`) crashes the process at startup instead of falling back to the mode's default
/// like every other unusable value does.
///
/// PINNED DEFECT (QA, low severity: an operator typo, a clear panic message, no data at risk): this test
/// asserts the panic; when the size is clamped, flip it to expect a working pool.
#[tokio::test]
async fn qa_pinned_defect_a_pool_size_past_the_semaphores_limit_panics_at_startup() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let size = PoolConfig::resolve_max_size(10, Some("18446744073709551615"));
    assert_eq!(size, usize::MAX, "the value is accepted as it is");
    let url = fake.url().to_string();
    let joined = tokio::spawn(async move {
        PgPool::with_config(&url, "qa-huge", PoolConfig::new(size))
            .await
            .map(|_| ())
    })
    .await;
    assert!(
        joined.as_ref().is_err_and(|e| e.is_panic()),
        "a pool of usize::MAX places panics in the semaphore: {joined:?}"
    );
}

// ---------------------------------------------------------------------------
// the database tier: a cancelled BEGIN
// ---------------------------------------------------------------------------

use super::pg_test_harness::TestDb;
use futures_util::FutureExt;

/// Is the session of this connection inside a transaction that an earlier statement began? In the simple
/// protocol `now()` is the start of the transaction and `statement_timestamp()` that of this statement: equal
/// only in autocommit.
async fn inside_an_earlier_transaction(conn: &PgConn) -> (i32, bool) {
    let pid: i32 = conn
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("the probe")
        .get(0);
    let simple = conn
        .simple_query("SELECT (now() = statement_timestamp())::text")
        .await
        .expect("the simple probe");
    let autocommit = simple
        .iter()
        .find_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(row) => row.get(0).map(|v| v == "true"),
            _ => None,
        })
        .expect("the probe answers");
    (pid, !autocommit)
}

/// Polls `conn.begin()` in a spin loop for at most `bound` on the calling thread (the connection's driver
/// runs on a worker of the multi-thread runtime) and drops it when it is still pending: a cancellation at a
/// precise instant, which a tokio timer cannot give (its tick is 1 ms). Returns whether it completed and how
/// long it ran; a completed call drops its `Tx` (the driver rolls it back).
fn spin_begin(conn: &mut PgConn, bound: StdDuration) -> (bool, StdDuration) {
    let start = std::time::Instant::now();
    let mut call = Box::pin(conn.begin());
    loop {
        if let Some(outcome) = call.as_mut().now_or_never() {
            drop(outcome);
            return (true, start.elapsed());
        }
        if start.elapsed() >= bound {
            return (false, start.elapsed());
        }
        std::hint::spin_loop();
    }
}

/// `PgConn::begin()` cancelled while its BEGIN is in flight (a request whose client went away: axum drops
/// the handler's future). The BEGIN has been sent, no `Tx` exists yet, and the `PgConn` of the same future
/// is dropped with `dirty == false`: the pool relies on the driver to roll that BEGIN back
/// (`tokio_postgres::TransactionBuilder::start` queues a ROLLBACK when it is dropped after the send; found by
/// reading the driver after a first, wrong, QA hypothesis that this was a defect). This test pins that
/// reliance, so a driver change that loses it turns this test red instead of leaving a recycled connection
/// inside an open transaction: with a positive control (a BEGIN sent by hand IS seen by the probe), one
/// deterministic cancellation (`begin()` polled once and dropped) and 300 cancellations at bounds from 0 to
/// 1.5 ms (inside the BEGIN, inside the `SET LOCAL` batch, after both).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_begin_cancelled_in_flight_never_recycles_a_connection_inside_a_transaction() {
    let db = TestDb::create_empty().await.expect("a test database");
    let pool = PgPool::with_config(db.url(), "qa-begin", PoolConfig::new(1))
        .await
        .expect("a pool of one");
    // positive control of the probe
    {
        let conn = pool.get().await.unwrap();
        conn.batch_execute("BEGIN").await.unwrap();
    }
    let mut control = pool.get().await.unwrap();
    let (control_pid, control_open) = inside_an_earlier_transaction(&control).await;
    assert!(
        control_open,
        "the probe sees a transaction a hand-sent BEGIN left open (pid {control_pid})"
    );
    control.discard();
    drop(control);
    // the cancelled BEGIN, deterministically
    {
        let mut conn = pool.get().await.unwrap();
        let first_poll = conn.begin().now_or_never();
        assert!(first_poll.is_none(), "begin() needs the server's answer");
    }
    let mut polled = pool.get().await.unwrap();
    let (_, polled_open) = inside_an_earlier_transaction(&polled).await;
    assert!(
        !polled_open,
        "begin() polled once and dropped left its connection inside a transaction"
    );
    polled.discard();
    drop(polled);
    // and at many points of the exchange. The bounds scale with the latency of a whole begin() on THIS
    // host (integration fix: fixed bounds of 0 to 1.5 ms plus a tokio timer, which rounds every bound up
    // to its 1 ms tick, cancelled only 4 to 12 of 300 calls on a quiet host, so the "the plan cancels"
    // precondition failed 3 of 3 alone there and passed only on a loaded one)
    let mut latencies = Vec::new();
    for _ in 0..9 {
        let mut conn = pool.get().await.unwrap();
        let (completed, took) = spin_begin(&mut conn, StdDuration::from_secs(10));
        assert!(completed, "an uncancelled begin() completes");
        latencies.push(took);
    }
    latencies.sort();
    let latency = latencies[latencies.len() / 2].max(StdDuration::from_micros(50));
    let mut violations = 0;
    let mut cancelled = 0;
    for round in 0..300_u64 {
        {
            let mut conn = pool.get().await.unwrap();
            let bound = latency.mul_f64(1.5 * round as f64 / 300.0);
            if !spin_begin(&mut conn, bound).0 {
                cancelled += 1;
            }
        }
        let mut conn = pool.get().await.unwrap();
        let (_, open) = inside_an_earlier_transaction(&conn).await;
        if open {
            violations += 1;
            conn.discard();
        }
    }
    assert!(
        cancelled > 20,
        "the plan cancels begin() calls ({cancelled})"
    );
    assert_eq!(
        violations, 0,
        "{violations} of {cancelled} cancelled begin() calls recycled a connection inside an open transaction"
    );
}

/// A commit that FAILS (a deferred foreign key checked at COMMIT) leaves the state of the connection
/// unknown to the pool, which closes it on release instead of recycling it (the contract of `Tx::commit`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_commit_that_fails_closes_its_connection() {
    let db = TestDb::create_empty().await.expect("a test database");
    let admin = connect_postgres(db.url(), "qa-commit-admin").await.unwrap();
    admin
        .batch_execute(
            "CREATE TABLE qa_parent (id int PRIMARY KEY); \
             CREATE TABLE qa_child (id int PRIMARY KEY, \
               parent int REFERENCES qa_parent (id) DEFERRABLE INITIALLY DEFERRED);",
        )
        .await
        .unwrap();
    let pool = PgPool::with_config(db.url(), "qa-commit", PoolConfig::new(1))
        .await
        .expect("a pool of one");
    let mut conn = pool.get().await.unwrap();
    let tx = conn.begin().await.unwrap();
    tx.execute("INSERT INTO qa_child (id, parent) VALUES (1, 99)", &[])
        .await
        .expect("the deferred key is not checked yet");
    let error = tx.commit().await.expect_err("the key fails at COMMIT");
    assert_eq!(
        error.code(),
        Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
    );
    drop(conn);
    assert_eq!(
        pool.stats().idle,
        0,
        "a connection whose commit failed is closed, not put back"
    );
    let rows: i64 = admin
        .query_one("SELECT count(*) FROM qa_child", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows, 0, "nothing was committed");
}
