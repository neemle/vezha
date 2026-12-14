//! VEZHA-29 S-RAW-13 QA: the retention batch under adversity, on production-sized tables (`QA13_ROWS`, default 60,000; the QA run uses
//! 1,200,000). Database tier (`#[ignore]`d). Assertions are about ROWS (equivalence, exactly-once, atomicity), never about time; the
//! numbers go to stderr as `QA13-RET ...`.
//!
//! * `qa13_the_typed_batch_deletes_exactly_what_the_old_cte_deletes`: two databases with the SAME deterministic table (ties in `created_at`,
//!   names that merely contain `Mcp`, rows far from both cutoffs); the old CTE (kept here as test code) runs to exhaustion on one, the
//!   port's batches on the other; the count of every batch and the remaining multiset of `(created_at, class)` agree.
//! * `qa13_concurrent_workers_delete_every_due_row_once_oldest_first`: four workers and eight inserting writers on one table: the rows
//!   deleted add up exactly, no worker fails (no deadlock), and at every checkpoint no due row older than the oldest `window` rows remains.
//! * `qa13_a_cancelled_or_killed_batch_is_all_or_nothing`: the batch future dropped after its n-th poll, and the backend killed at random
//!   instants: the table changed by 0 or by a whole batch, never part of one, and no lock is left.
//! * `qa13_the_ordinary_batch_with_many_retained_mcp_rows_under_each_plan_mode`: F1 on the shape that made the owner add the partial
//!   index (1.0 million retained `Mcp` rows older than the ordinary cutoff): custom, generic and automatic plan modes, with and without
//!   the partial index, old text against the typed batch.
mod common;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::sql_types::{BigInt, Integer, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgAuditRetention};
use vezha_application::audit_log::{AuditEntry, AuditLog};
use vezha_application::audit_retention::{AuditRetention, RowClass, RunBounds};

const OLD_ORDINARY: &str = "WITH doomed AS ( SELECT id FROM audit_log WHERE created_at < NOW() - make_interval(days => $1::INT) \
    AND left(action, 3) <> 'Mcp' ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED ) \
    DELETE FROM audit_log a USING doomed d WHERE a.id = d.id";
const OLD_MCP: &str = "WITH doomed AS ( SELECT id FROM audit_log WHERE created_at < NOW() - make_interval(days => GREATEST($1::INT, 180)) \
    AND left(action, 3) = 'Mcp' ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED ) \
    DELETE FROM audit_log a USING doomed d WHERE a.id = d.id";

fn env_number(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn bounds() -> RunBounds {
    RunBounds {
        statement_timeout: Duration::from_secs(120),
        lock_timeout: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
    }
}

async fn store_of(db: &FavoritesDb) -> PgAuditRetention {
    PgAuditRetention::new(&db.config(1)).expect("the store")
}

async fn seed_cluster(conn: &mut AsyncPgConnection) -> (Uuid, Uuid) {
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@qa.test', 'x', 'u', false); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
    ))
    .await
    .expect("seed");
    (owner, cluster)
}

/// The deterministic table: ids are `md5(g)`, ages spread over 500 days by a permutation, a quarter of the rows have their instant cut to
/// the hour (thousands of ties), the actions include names that CONTAIN `Mcp` without starting with it, and no row is within an hour of
/// either cutoff (the two runs are minutes apart, the boundary itself is pinned by the dev's contract suite and T-16).
async fn populate(
    conn: &mut AsyncPgConnection,
    owner: Uuid,
    cluster: Uuid,
    rows: i64,
    anchor: &str,
) {
    conn.batch_execute(&format!(
        "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
         SELECT md5(g::text)::uuid, '{cluster}', 'User', '{owner}', \
                (ARRAY['ServiceRestart','TerminalCommand','McpCall','Mcp','xMcp','mcpCall','McpToken','Mc','ContainerLogs'])[1 + (g % 9)::int], \
                'Server', '{{\"n\":1}}'::jsonb, '10.0.0.1', \
                CASE WHEN g % 4 = 0 THEN date_trunc('hour', t.at) ELSE t.at END \
         FROM (SELECT g, '{anchor}'::timestamptz - make_interval(secs => \
                 (CASE WHEN abs(a - 30) < 0.05 OR abs(a - 180) < 0.05 THEN a + 0.2 ELSE a END) * 86400) AS at \
               FROM (SELECT g, (((g::bigint * 7919) % {rows})::numeric / {rows}) * 500 AS a FROM generate_series(1, {rows}) g) x) t"
    ))
    .await
    .expect("populate");
    conn.batch_execute("ANALYZE audit_log")
        .await
        .expect("analyze");
}

#[derive(QueryableByName, Debug, PartialEq)]
struct State {
    #[diesel(sql_type = BigInt)]
    n: i64,
    #[diesel(sql_type = Text)]
    digest: String,
}

/// count and a digest of the multiset of `(created_at, class)` (ids are not compared: ties make the choice among equal instants free)
async fn state(conn: &mut AsyncPgConnection) -> State {
    sql_query(
        "SELECT count(*)::BIGINT AS n, md5(string_agg(created_at::text || (left(action, 3) = 'Mcp')::text, ',' ORDER BY created_at, (left(action, 3) = 'Mcp'))) AS digest FROM audit_log",
    )
    .get_result(conn)
    .await
    .expect("state")
}

async fn old_batch(conn: &mut AsyncPgConnection, mcp: bool, days: i32, limit: i64) -> usize {
    sql_query(if mcp { OLD_MCP } else { OLD_ORDINARY })
        .bind::<Integer, _>(days)
        .bind::<BigInt, _>(limit)
        .execute(conn)
        .await
        .expect("the old batch")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_the_typed_batch_deletes_exactly_what_the_old_cte_deletes() {
    let _ = NEEDS_DATABASE;
    let rows = env_number("QA13_ROWS", 60_000);
    let limit = env_number("QA13_BATCH", 500);
    let (a, b) = (FavoritesDb::create().await, FavoritesDb::create().await);
    let mut ca = a.connection().await;
    let mut cb = b.connection().await;
    let anchor: String = {
        #[derive(QueryableByName)]
        struct T {
            #[diesel(sql_type = Text)]
            t: String,
        }
        sql_query("SELECT now()::text AS t")
            .get_result::<T>(&mut ca)
            .await
            .unwrap()
            .t
    };
    for conn in [&mut ca, &mut cb] {
        let (owner, cluster) = seed_cluster(conn).await;
        populate(conn, owner, cluster, rows, &anchor).await;
    }
    assert_eq!(
        state(&mut ca).await,
        state(&mut cb).await,
        "the two tables start equal"
    );
    let store = store_of(&b).await;
    let mut run = store.open_run(bounds()).await.expect("open");
    let (mut old_counts, mut new_counts) = (Vec::new(), Vec::new());
    let started = Instant::now();
    for (class, mcp) in [(RowClass::Ordinary, false), (RowClass::Mcp, true)] {
        let mut batch = 0;
        loop {
            let o = old_batch(&mut ca, mcp, 30, limit).await as u64;
            let n = run
                .delete_batch(class, 30, limit)
                .await
                .expect("typed batch");
            old_counts.push(o);
            new_counts.push(n);
            assert_eq!(
                o, n,
                "batch {batch} of {class:?}: the old statement deleted {o}, the typed batch {n}"
            );
            batch += 1;
            if batch % 100 == 0 {
                assert_eq!(
                    state(&mut ca).await,
                    state(&mut cb).await,
                    "after {batch} batches of {class:?}"
                );
                // what autovacuum does in production: an index scan from the oldest end otherwise walks every dead entry of the batches
                // before it (the queue-table pattern), and the exhaustive run turns quadratic for BOTH statements alike
                for conn in [&mut ca, &mut cb] {
                    conn.batch_execute("VACUUM audit_log")
                        .await
                        .expect("vacuum");
                }
            }
            if (o as i64) < limit || batch >= env_number("QA13_R1_BATCHES", i64::MAX) {
                // (a class ends at its short batch; `QA13_R1_BATCHES` bounds a class on a table too big to exhaust: the scan from the oldest
                // end steps over every retained row of the other class, so the exhaustive run of 1.2 million rows is quadratic for BOTH
                // statements alike)
                break;
            }
        }
        assert_eq!(
            state(&mut ca).await,
            state(&mut cb).await,
            "after the class {class:?}"
        );
    }
    let total: u64 = new_counts.iter().sum();
    eprintln!(
        "QA13-RET equivalence rows={rows} limit={limit}: {} batches each, {total} rows deleted by both, identical counts and remaining multisets, {:.1}s",
        new_counts.len(),
        started.elapsed().as_secs_f64()
    );
    assert!(total > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_concurrent_workers_delete_every_due_row_once_oldest_first() {
    let _ = NEEDS_DATABASE;
    let rows = env_number("QA13_ROWS", 60_000);
    let limit = 500i64;
    let workers = env_number("QA13_WORKERS", 4) as usize;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (owner, cluster) = seed_cluster(&mut conn).await;
    populate(&mut conn, owner, cluster, rows, "2026-12-13 00:00:00+00").await;
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let due_sql = "SELECT count(*)::BIGINT AS n FROM audit_log WHERE created_at < now() - interval '30 days' AND left(action, 3) <> 'Mcp'";
    let due_mcp_sql = "SELECT count(*)::BIGINT AS n FROM audit_log WHERE created_at < now() - interval '180 days' AND left(action, 3) = 'Mcp'";
    // the table was populated relative to a fixed anchor in the past, so the ages relative to NOW are larger: everything older than the
    // cutoffs is due; what matters is the exact count measured before the run
    let due: i64 = sql_query(due_sql)
        .get_result::<N>(&mut conn)
        .await
        .unwrap()
        .n;
    let due_mcp: i64 = sql_query(due_mcp_sql)
        .get_result::<N>(&mut conn)
        .await
        .unwrap()
        .n;
    let total_before: i64 = sql_query("SELECT count(*)::BIGINT AS n FROM audit_log")
        .get_result::<N>(&mut conn)
        .await
        .unwrap()
        .n;
    // the writers insert rows stamped NOW (never due) while the workers run
    let stop = Arc::new(AtomicBool::new(false));
    let inserted = Arc::new(AtomicUsize::new(0));
    let port = Arc::new(PgAuditLog::new(db.pool(4)));
    let writers: Vec<_> = (0..8)
        .map(|_| {
            let (port, stop, inserted) = (port.clone(), stop.clone(), inserted.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    port.append(&AuditEntry {
                        cluster_id: cluster,
                        actor_id: owner,
                        action: "QaLive".to_string(),
                        resource_type: "Server".to_string(),
                        resource_id: None,
                        metadata_json: None,
                        ip: None,
                    })
                    .await
                    .expect("a writer");
                    inserted.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(3)).await;
                }
            })
        })
        .collect();
    let store = Arc::new(store_of(&db).await);
    let deleted_total = Arc::new(AtomicUsize::new(0));
    let ordinary_deleted = Arc::new(AtomicUsize::new(0));
    #[derive(QueryableByName)]
    struct Mark {
        #[diesel(sql_type = Text)]
        t: String,
    }
    let marks: Arc<Vec<String>> = Arc::new(
        sql_query("SELECT created_at::text AS t FROM (SELECT created_at, row_number() OVER (ORDER BY created_at) AS rn FROM audit_log WHERE created_at < now() - interval '30 days' AND left(action, 3) <> 'Mcp') x WHERE rn % 500 = 1 ORDER BY rn")
            .load::<Mark>(&mut conn)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.t)
            .collect(),
    );
    let monitor_stop = Arc::new(AtomicBool::new(false));
    let monitor = {
        let (monitor_stop, db_url, ordinary_deleted) = (
            monitor_stop.clone(),
            db.url().to_string(),
            ordinary_deleted.clone(),
        );
        let marks = marks.clone();
        tokio::spawn(async move {
            use diesel_async::AsyncConnection;
            let mut c = AsyncPgConnection::establish(&db_url).await.unwrap();
            let (mut checks, mut worst) = (0u64, 0i64);
            while !monitor_stop.load(Ordering::Relaxed) {
                // `marks[i]` is the instant of the (500*i+1)-th oldest due ordinary row of the ORIGINAL table. When D rows have been
                // deleted, every due row older than marks[(D - slack) / 500] must be gone (the workers hold at most `workers` batches
                // in flight): none may be left behind the head.
                let deleted = ordinary_deleted.load(Ordering::SeqCst) as i64;
                let slack = (workers as i64 + 1) * limit;
                if deleted > slack {
                    let i = ((deleted - slack) / limit) as usize;
                    if let Some(mark) = marks.get(i) {
                        let behind: i64 = sql_query(format!(
                            "SELECT count(*)::BIGINT AS n FROM audit_log WHERE created_at < now() - interval '30 days' AND left(action, 3) <> 'Mcp' AND created_at < '{mark}'::timestamptz"
                        ))
                        .get_result::<N>(&mut c)
                        .await
                        .map(|g| g.n)
                        .unwrap_or(0);
                        worst = worst.max(behind);
                    }
                }
                checks += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            (checks, worst)
        })
    };
    let started = Instant::now();
    let mut tasks = Vec::new();
    for w in 0..workers {
        let (store, deleted_total, ordinary_deleted) = (
            store.clone(),
            deleted_total.clone(),
            ordinary_deleted.clone(),
        );
        tasks.push(tokio::spawn(async move {
            let mut run = store.open_run(bounds()).await.expect("open");
            let mut mine = [0u64; 2];
            for (i, class) in [RowClass::Ordinary, RowClass::Mcp].into_iter().enumerate() {
                loop {
                    let n = run
                        .delete_batch(class, 30, limit)
                        .await
                        .unwrap_or_else(|e| panic!("worker {w}: {e}"));
                    mine[i] += n;
                    deleted_total.fetch_add(n as usize, Ordering::SeqCst);
                    if i == 0 {
                        ordinary_deleted.fetch_add(n as usize, Ordering::SeqCst);
                    }
                    if (n as i64) < limit {
                        break;
                    }
                }
            }
            mine
        }));
    }
    let mut shares = Vec::new();
    for t in tasks {
        shares.push(t.await.expect("a worker"));
    }
    stop.store(true, Ordering::Relaxed);
    for w in writers {
        w.await.unwrap();
    }
    monitor_stop.store(true, Ordering::Relaxed);
    let (checks, worst_behind) = monitor.await.unwrap();
    let ordinary: u64 = shares.iter().map(|s| s[0]).sum();
    let mcp: u64 = shares.iter().map(|s| s[1]).sum();
    let live = inserted.load(Ordering::SeqCst) as i64;
    let total_after: i64 = sql_query("SELECT count(*)::BIGINT AS n FROM audit_log")
        .get_result::<N>(&mut conn)
        .await
        .unwrap()
        .n;
    let due_left: i64 = sql_query(due_sql)
        .get_result::<N>(&mut conn)
        .await
        .unwrap()
        .n
        + sql_query(due_mcp_sql)
            .get_result::<N>(&mut conn)
            .await
            .unwrap()
            .n;
    eprintln!(
        "QA13-RET concurrency rows={rows} workers={workers}: due ordinary {due} deleted {ordinary}; due mcp {due_mcp} deleted {mcp}; shares {shares:?}; \
         live inserts {live}; table {total_before} -> {total_after}; due left {due_left}; {checks} monitor checks, worst count of due rows left behind the head: {worst_behind}; {:.1}s",
        started.elapsed().as_secs_f64()
    );
    // VEZHA-29 S-RAW-13c (QF-8a of the S-RAW-13b QA): the premise "rows only become due through the run" holds for a run of seconds and
    // FAILS for a long one: at QA13_ROWS=1200000 the run took 336 s and 31 rows aged past the cutoffs meanwhile (they are rows of the
    // table, due by the time a batch reached them, and deleted like the others). `due` / `due_mcp` are therefore what was due at the START,
    // a LOWER bound of what the run had to delete; "exactly once" is the accounting identity (a row deleted twice or a row that went
    // without being counted breaks it: the table lost exactly what the workers say they deleted), and `due_left == 0` is "nothing left".
    assert!(
        ordinary as i64 >= due,
        "every ordinary row due at the start was deleted: {ordinary} against {due}"
    );
    assert!(
        mcp as i64 >= due_mcp,
        "every Mcp row due at the start was deleted: {mcp} against {due_mcp}"
    );
    assert_eq!(
        total_after,
        total_before + live - ordinary as i64 - mcp as i64,
        "each row deleted exactly once, nothing else went"
    );
    assert_eq!(due_left, 0);
    assert_eq!(
        worst_behind, 0,
        "a due row older than the head of the deletion was left behind (starvation of the oldest rows)"
    );
    assert!(
        shares.iter().all(|s| s[0] > 0),
        "every worker got a share (no starvation): {shares:?}"
    );
}

/// Drops the future after its n-th poll.
async fn cancelled_after<F: Future>(fut: F, n: usize) -> Option<F::Output> {
    let mut fut = Box::pin(fut);
    let mut polls = 0usize;
    std::future::poll_fn(move |cx| {
        polls += 1;
        match fut.as_mut().poll(cx) {
            std::task::Poll::Ready(v) => std::task::Poll::Ready(Some(v)),
            std::task::Poll::Pending if polls >= n => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_a_cancelled_or_killed_batch_is_all_or_nothing() {
    let _ = NEEDS_DATABASE;
    // 100 batches of 100 must always find 100 due rows: about 62 % of the rows are due ordinary rows
    let rows = env_number("QA13_ROWS", 40_000).max(40_000);
    let limit = 100i64;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (owner, cluster) = seed_cluster(&mut conn).await;
    populate(&mut conn, owner, cluster, rows, "2026-12-13 00:00:00+00").await;
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    async fn count(conn: &mut AsyncPgConnection) -> i64 {
        sql_query("SELECT count(*)::BIGINT AS n FROM audit_log")
            .get_result::<N>(conn)
            .await
            .unwrap()
            .n
    }
    let store = store_of(&db).await;
    let mut outcomes: HashMap<String, usize> = HashMap::new();
    // (1) cancelled after the n-th poll, then the run is DROPPED (what the backend does: the connection of the run ends with the cycle)
    for n in 1..60usize {
        let before = count(&mut conn).await;
        let mut run = store.open_run(bounds()).await.expect("open");
        let out = cancelled_after(run.delete_batch(RowClass::Ordinary, 30, limit), n).await;
        drop(run);
        tokio::time::sleep(Duration::from_millis(40)).await;
        let delta = before - count(&mut conn).await;
        let key = match (&out, delta) {
            (None, 0) => "cancelled/untouched".to_string(),
            (None, d) if d == limit => "cancelled/but committed whole".to_string(),
            (Some(Ok(d)), delta) if *d as i64 == delta && delta == limit => {
                "completed/whole".to_string()
            }
            other => panic!("poll {n}: a PARTIAL or inconsistent batch: {other:?} delta {delta}"),
        };
        *outcomes.entry(key).or_default() += 1;
    }
    // (2) the backend killed at random instants during a batch
    for round in 0..40u64 {
        let before = count(&mut conn).await;
        let mut run = store.open_run(bounds()).await.expect("open");
        let killer_url = db.url().to_string();
        let delay = Duration::from_micros(200 + (round * 531) % 6000);
        let killer = tokio::spawn(async move {
            use diesel_async::AsyncConnection;
            let mut c = AsyncPgConnection::establish(&killer_url).await.unwrap();
            tokio::time::sleep(delay).await;
            c.batch_execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() \
                 AND query LIKE '%audit_log%' AND query NOT LIKE '%pg_terminate_backend%' AND state <> 'idle'",
            )
            .await
            .unwrap();
        });
        let res = run.delete_batch(RowClass::Ordinary, 30, limit).await;
        killer.await.unwrap();
        drop(run);
        tokio::time::sleep(Duration::from_millis(40)).await;
        let delta = before - count(&mut conn).await;
        let key = match (&res, delta) {
            (Err(_), 0) => "killed/Err, nothing deleted".to_string(),
            (Err(_), d) if d == limit => {
                "killed/Err but COMMITTED whole (the answer was lost)".to_string()
            }
            (Ok(d), delta) if *d as i64 == delta && delta == limit => "survived/whole".to_string(),
            other => panic!(
                "round {round}: a PARTIAL or inconsistent batch under a kill: {other:?} delta {delta}"
            ),
        };
        *outcomes.entry(key).or_default() += 1;
    }
    // no lock is left: every row can be locked at once by a NOWAIT select (no other session holds one)
    conn.batch_execute("BEGIN; SELECT 1 FROM audit_log FOR UPDATE NOWAIT; ROLLBACK")
        .await
        .expect("no row stays locked after the cancelled and killed batches");
    let mut keys: Vec<_> = outcomes.into_iter().collect();
    keys.sort();
    eprintln!("QA13-RET cancel/kill: {keys:?}");

    // (3) the footgun: a run REUSED after a batch future was dropped half way. The backend never does (the run ends with the cycle).
    // VEZHA-29 S-RAW-13b (QF-5), FLIPPED from the recording of what the port answered (it answered `Ok(100)` for a batch that deleted
    // nothing: the abandoned transaction was still open and the next call became a savepoint inside it): the run is now UNUSABLE after a
    // dropped call. Every later call of every kind is an `Err` that says so, and the rows really gone after the run ended are what the
    // dropped batch left, never what a false `Ok` claimed.
    for method in 0..4 {
        let mut run = store.open_run(bounds()).await.expect("open");
        let before = count(&mut conn).await;
        let dropped = cancelled_after(run.delete_batch(RowClass::Ordinary, 30, limit), 3).await;
        assert!(
            dropped.is_none(),
            "the batch was cut off after its third poll"
        );
        let next = match method {
            0 => run
                .delete_batch(RowClass::Ordinary, 30, limit)
                .await
                .map(|n| format!("batch {n}")),
            1 => run
                .delete_batch(RowClass::Mcp, 30, limit)
                .await
                .map(|n| format!("batch {n}")),
            2 => run.count_due(30).await.map(|d| format!("count {}", d.rows)),
            _ => run.bounds().await.map(|b| format!("bounds {b:?}")),
        };
        let error = next.expect_err(
            "a run whose call was dropped half way is not reused: every later call is an error",
        );
        assert!(
            error.contains("unusable") && error.contains("open a new run"),
            "the cause says what to do: {error}"
        );
        drop(run);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let delta = before - count(&mut conn).await;
        assert!(
            delta == 0 || delta == limit,
            "the dropped batch left nothing or a whole batch, never a part of one, and the refused calls deleted nothing: {delta}"
        );
    }
    // a run that FINISHED its calls (with a value or an error) is reusable: the poison is the drop, not the use
    let mut run = store.open_run(bounds()).await.expect("open");
    assert_eq!(
        run.delete_batch(RowClass::Ordinary, 30, 10).await,
        Ok(10),
        "an ordinary run serves call after call"
    );
    assert!(run.count_due(30).await.is_ok());
    assert!(run.bounds().await.is_ok());
    assert_eq!(
        run.delete_batch(RowClass::Mcp, 30, 10).await,
        Ok(10),
        "and the other class"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_the_ordinary_batch_with_many_retained_mcp_rows_under_each_plan_mode() {
    let _ = NEEDS_DATABASE;
    let mcp_rows = env_number("QA13_MCP_ROWS", 100_000);
    let ordinary_due = env_number("QA13_DUE_ROWS", 40_000);
    let batches = env_number("QA13_BATCHES", 30) as usize;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (owner, cluster) = seed_cluster(&mut conn).await;
    // the shape of TL-V25-01: the OLDEST rows are Mcp rows that are retained (between 31 and 179 days old), the due ordinary rows are
    // OLDER than the youngest retained Mcp ones but interleaved with them, so an index scan on created_at alone has to step over them
    conn.batch_execute(&format!(
        "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
         SELECT gen_random_uuid(), '{cluster}', 'McpToken', '{owner}', 'McpCall', 'Server', '{{}}'::jsonb, NULL, \
                now() - make_interval(secs => (31 + 148 * (g::numeric / {mcp_rows})) * 86400) FROM generate_series(1, {mcp_rows}) g; \
         INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
         SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL, \
                now() - make_interval(secs => (179.5 - 148 * (g::numeric / {ordinary_due})) * 86400) FROM generate_series(1, {ordinary_due}) g; \
         ANALYZE audit_log"
    ))
    .await
    .expect("populate");
    let store = store_of(&db).await;
    let mut timings: Vec<(String, f64, f64, f64)> = Vec::new();
    // each variant on a COPY of the situation: the table is rebuilt for each by re-inserting what the batches removed
    async fn refill(conn: &mut AsyncPgConnection, cluster: Uuid, owner: Uuid, n: i64) {
        conn.batch_execute(&format!(
            "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
             SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL, \
                    now() - make_interval(secs => (179.5 - 148 * (g::numeric / {n})) * 86400) FROM generate_series(1, {n}) g; ANALYZE audit_log"
        ))
        .await
        .expect("refill");
    }
    fn summarize(mut v: Vec<f64>) -> (f64, f64, f64) {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let at = |p: f64| v[(((v.len() - 1) as f64) * p).round() as usize];
        (at(0.5), at(0.95), *v.last().unwrap())
    }
    for index in [false, true] {
        if index {
            conn.batch_execute("CREATE INDEX idx_audit_log_created_at_not_mcp ON audit_log (created_at) WHERE left(action, 3) <> 'Mcp'; ANALYZE audit_log")
                .await
                .expect("the optional partial index");
        }
        for mode in ["auto", "force_custom_plan", "force_generic_plan"] {
            // typed batch under this plan mode (the setting is the database's default, so the run's own connection gets it)
            let name = db_name(&mut conn).await;
            conn.batch_execute(&format!(
                "ALTER DATABASE \"{name}\" SET plan_cache_mode = {mode}"
            ))
            .await
            .expect("mode");
            let mut run = store.open_run(bounds()).await.expect("open");
            // VEZHA-29 S-RAW-13b (QF-4), FLIPPED from the recording of how the batch behaved under each mode: the run PINS its own
            // `plan_cache_mode` on its session, so whatever the database's default is (`auto`, `force_generic_plan`) the batches are
            // planned with their values, and with the owner's partial index built EVERY batch of the run reads it (the index's
            // `idx_scan` rises by at least one per batch: a generic plan, which cannot prove the predicate, would leave it at 5)
            assert_eq!(
                run.plan_cache_mode().await.as_deref(),
                Ok("force_custom_plan"),
                "the database default is {mode}: the run's session plans with its values anyway"
            );
            let scans_before = partial_index_scans(&mut conn).await;
            let mut taken = Vec::new();
            for _ in 0..batches {
                let at = Instant::now();
                let n = run
                    .delete_batch(RowClass::Ordinary, 30, 500)
                    .await
                    .expect("typed batch");
                taken.push(at.elapsed().as_secs_f64() * 1000.0);
                assert_eq!(n, 500);
            }
            drop(run);
            if index {
                let mut gained = 0;
                for _ in 0..100 {
                    // (the session's counters reach the shared statistics when it ends, within a moment)
                    gained = partial_index_scans(&mut conn).await - scans_before;
                    if gained >= batches as i64 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                assert!(
                    gained >= batches as i64,
                    "database default {mode}: {batches} batches read the owner's partial index {gained} times (a batch on a generic plan scans the whole created_at index)"
                );
            }
            let (p50, p95, max) = summarize(taken);
            timings.push((format!("typed  index={index} mode={mode}"), p50, p95, max));
            refill(&mut conn, cluster, owner, 500 * batches as i64).await;
            // the old text on one connection that RE-PREPARES for every call, as the old code did (`client.execute(sql, ..)`)
            conn.batch_execute("SET plan_cache_mode = auto").await.ok();
            let mut taken = Vec::new();
            for _ in 0..batches {
                let at = Instant::now();
                let n = sql_query(
                    "WITH doomed AS ( SELECT id FROM audit_log WHERE created_at < NOW() - make_interval(days => 30) AND left(action, 3) <> 'Mcp' \
                     ORDER BY created_at LIMIT 500 FOR UPDATE SKIP LOCKED ) DELETE FROM audit_log a USING doomed d WHERE a.id = d.id",
                )
                .execute(&mut conn)
                .await
                .expect("old");
                taken.push(at.elapsed().as_secs_f64() * 1000.0);
                assert_eq!(n, 500);
            }
            let (p50, p95, max) = summarize(taken);
            timings.push((
                format!("old    index={index} (literal text, planned per call)"),
                p50,
                p95,
                max,
            ));
            refill(&mut conn, cluster, owner, 500 * batches as i64).await;
        }
    }
    for (label, p50, p95, max) in &timings {
        eprintln!("QA13-RET F1 {label}: p50 {p50:.1} ms  p95 {p95:.1} ms  max {max:.1} ms");
    }
}

/// How many scans the cumulative statistics hold for the owner's partial index, after this session's own pending counters are flushed.
async fn partial_index_scans(conn: &mut AsyncPgConnection) -> i64 {
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    conn.batch_execute("SELECT pg_stat_force_next_flush()")
        .await
        .expect("flush");
    conn.batch_execute("SELECT 1").await.expect("flush");
    sql_query(
        "SELECT coalesce(max(idx_scan), 0)::BIGINT AS n FROM pg_stat_user_indexes WHERE indexrelname = 'idx_audit_log_created_at_not_mcp'",
    )
    .get_result::<N>(conn)
    .await
    .expect("idx_scan")
    .n
}

async fn db_name(conn: &mut AsyncPgConnection) -> String {
    #[derive(QueryableByName)]
    struct D {
        #[diesel(sql_type = Text)]
        d: String,
    }
    sql_query("SELECT current_database()::text AS d")
        .get_result::<D>(conn)
        .await
        .unwrap()
        .d
}

/// The batch is ONE unit: the rows its selection locks stay locked until its delete is done. Removing the transaction (two autocommit
/// statements) survived every other test of the slice, because the sum of what concurrent workers delete is the same either way (a worker
/// whose rows were taken meets a short batch and stops early, the others finish). What differs is observable: while worker A is INSIDE its
/// delete (a planted trigger makes each deleted row take 250 ms), worker B's batch must skip all of A's rows and take the next ones, a whole
/// batch; without the lock held across the two statements B selects rows A has not reached yet and gets a short batch or none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_a_batch_keeps_its_rows_locked_from_the_selection_to_the_delete() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (owner, cluster) = seed_cluster(&mut conn).await;
    conn.batch_execute(&format!(
        "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, created_at) \
         SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'Due', 'Server', now() - make_interval(days => 100, secs => g) FROM generate_series(1, 20) g; \
         CREATE FUNCTION qa_slow_del() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN PERFORM pg_sleep(0.25); RETURN OLD; END $f$; \
         CREATE TRIGGER qa_slow_del BEFORE DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_slow_del();"
    ))
    .await
    .expect("seed");
    let store = Arc::new(store_of(&db).await);
    let a = {
        let store = store.clone();
        tokio::spawn(async move {
            let mut run = store.open_run(bounds()).await.expect("open");
            run.delete_batch(RowClass::Ordinary, 30, 10).await
        })
    };
    // A is inside its delete: the statement is active on the server (not a guess by time)
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let started = Instant::now();
    loop {
        let n = sql_query("SELECT count(*)::BIGINT AS n FROM pg_stat_activity WHERE state = 'active' AND query LIKE 'DELETE FROM \"audit_log\"%'")
            .get_result::<N>(&mut conn)
            .await
            .unwrap()
            .n;
        if n > 0 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "worker A never reached its delete"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut run_b = store.open_run(bounds()).await.expect("open");
    let b = run_b.delete_batch(RowClass::Ordinary, 30, 10).await;
    let a = a.await.expect("worker A");
    let left: i64 = sql_query("SELECT count(*)::BIGINT AS n FROM audit_log")
        .get_result::<N>(&mut conn)
        .await
        .unwrap()
        .n;
    eprintln!("QA13-RET lock held across the two statements: A {a:?}, B {b:?}, rows left {left}");
    assert_eq!(a, Ok(10), "worker A deletes its batch");
    assert_eq!(
        b,
        Ok(10),
        "worker B, started while A is inside its delete, takes the OTHER ten rows, not rows A holds"
    );
    assert_eq!(left, 0);
}
