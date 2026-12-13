//! VEZHA-208 E-INC-8 QA (qaei8): the incident reads under attack, on a real server.
//!
//! * SNAPSHOT (the developer said "by construction, not pinned"): the two statements of the legacy lookup are one snapshot. A writer
//!   that COMMITS between them (the statement text of step 2 is caught by diesel's instrumentation, the commit is made on a
//!   connection of its own, and only then does step 2 go to the server) must not be seen by step 2: with the `REPEATABLE READ`
//!   removed (a plant) the answer changes. The same pause is used to ask the server whether the session of the reads still holds a
//!   snapshot (`backend_xmin`, `idle in transaction`).
//! * FAULTS: the pool exhausted, a connect that is black-holed, a statement that the server cuts at the `statement_timeout`, a call
//!   that is dropped while it waits for a lock (cancellation in the middle of the snapshot): every one is an `Err` (never `Ok(None)`:
//!   the evaluator keeps the incident quiet on an `Err` and would open a duplicate on `Ok(None)`), nothing stays `idle in transaction`
//!   and the pool serves the next call.
//!
//! Database tier (`#[ignore]`d).
mod common;

use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::fault::FaultyPostgres;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::connection::{Instrumentation, InstrumentationEvent, set_default_instrumentation};
use diesel::sql_types::{Bool, Text};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{PgConfig, PgIncidentReads, PgPool};
use vezha_application::{IncidentReads, RepoError};

const CLUSTER: &str = "00000000-0000-0000-0000-0000000000e1";
const OWNER: &str = "00000000-0000-0000-0000-0000000000a9";
const SERVER: &str = "00000000-0000-0000-0000-0000000000f1";
const RULE: &str = "3b3b3b3b-1b1b-4c1c-8d1d-000000000001";
const INCIDENT: &str = "e8e80000-0000-4000-8000-000000000001";

/// What the global instrumentation does when it meets the statement of step 2: run `sql` on the writer's connection, wait for its ack.
struct Armed {
    on_judge: mpsc::Sender<String>,
    acked: Option<mpsc::Receiver<Result<String, String>>>,
    texts: Vec<String>,
    fired: bool,
    report: Option<Result<String, String>>,
}

static HOOK: Mutex<Option<Armed>> = Mutex::new(None);

fn instrumentation() -> Option<Box<dyn Instrumentation>> {
    Some(Box::new(|event: InstrumentationEvent<'_>| {
        let (InstrumentationEvent::StartQuery { query, .. }
        | InstrumentationEvent::FinishQuery { query, .. }) = &event
        else {
            return;
        };
        let text = query.to_string();
        let wait = {
            let mut guard = HOOK.lock().unwrap_or_else(|e| e.into_inner());
            let Some(armed) = guard.as_mut() else { return };
            if !matches!(event, InstrumentationEvent::StartQuery { .. }) {
                return;
            }
            armed.texts.push(text.clone());
            // step 2 is the one select of `incidents` that asks for the severity
            if !armed.fired
                && text.contains("FROM \"incidents\"")
                && text.contains("\"incidents\".\"severity\"")
                && text.contains("ANY(")
            {
                armed.fired = true;
                armed
                    .on_judge
                    .send("go".to_string())
                    .expect("the writer is there");
                armed.acked.take()
            } else {
                None
            }
        };
        // the lock is NOT held while the writer works (its own connection carries this hook too)
        if let Some(acked) = wait {
            let report = acked.recv().expect("the writer answers");
            let mut guard = HOOK.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(armed) = guard.as_mut() {
                armed.report = Some(report);
            }
        }
    }))
}

#[derive(QueryableByName)]
struct Held {
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = Bool)]
    has_snapshot: bool,
}

/// The writer: a thread of its own with a runtime of its own and ONE connection; when it is told to go it asks the server what the
/// paused session of the reads holds, commits the write it was given and answers what it saw.
struct Writer {
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Writer {
    /// Starts the writer, returns it with the channels the hook uses.
    fn start(
        url: String,
        write: String,
    ) -> (
        Self,
        mpsc::Sender<String>,
        mpsc::Receiver<Result<String, String>>,
    ) {
        let (go_tx, go_rx) = mpsc::channel::<String>();
        let (ack_tx, ack_rx) = mpsc::channel::<Result<String, String>>();
        let (ready_tx, ready_rx) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the writer's runtime");
            runtime.block_on(async move {
                let mut conn = AsyncPgConnection::establish(&url).await.expect("the writer's connection");
                ready_tx.send(()).unwrap();
                let Ok(_) = go_rx.recv() else { return };
                // what the server says of the session that is paused between the two statements
                let probe: Result<Vec<Held>, _> = diesel::sql_query(
                    "SELECT state, backend_xmin IS NOT NULL AS has_snapshot FROM pg_stat_activity \
                     WHERE datname = current_database() AND pid <> pg_backend_pid() AND state LIKE 'idle in transaction%'",
                )
                .load(&mut conn)
                .await;
                let seen = match probe {
                    Ok(rows) => rows
                        .iter()
                        .map(|r| format!("{}:snapshot={}", r.state, r.has_snapshot))
                        .collect::<Vec<_>>()
                        .join(","),
                    Err(e) => format!("probe failed: {e}"),
                };
                let done = conn.batch_execute(&write).await.map(|()| seen).map_err(|e| e.to_string());
                let _ = ack_tx.send(done);
            });
        });
        ready_rx.recv().expect("the writer is connected");
        (
            Self {
                thread: Some(thread),
            },
            go_tx,
            ack_rx,
        )
    }

    fn finish(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

async fn lab(db: &FavoritesDb) -> AsyncPgConnection {
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'q8@x.test', 'x', 'q8');
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);
         INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json)
           VALUES ('{INCIDENT}', '{CLUSTER}', '{SERVER}', 't', 'MetricAlert', 'Warning', false, now() - interval '1 hour',
                   '{{\"rule_id\":\"{RULE}\",\"dim_hash\":\"default\"}}');"
    ))
    .await
    .expect("the lab");
    conn
}

fn key() -> String {
    format!("rule:{RULE}:default")
}

/// One round: a writer commits `write` between the two statements of the lookup; what does the lookup answer, and what did the server
/// say of the session of the reads while it was paused?
async fn round(write: &str) -> (Option<Uuid>, String, Vec<String>) {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let _conn = lab(&db).await;
    let (writer, go, acked) = Writer::start(db.url().to_string(), write.to_string());
    *HOOK.lock().unwrap() = Some(Armed {
        on_judge: go,
        acked: Some(acked),
        texts: Vec::new(),
        fired: false,
        report: None,
    });
    set_default_instrumentation(instrumentation).expect("the default instrumentation");
    // a pool built AFTER the hook is set: its connection carries it
    let reads = PgIncidentReads::new(db.pool(2));
    let cluster: Uuid = CLUSTER.parse().unwrap();
    let server: Uuid = SERVER.parse().unwrap();
    let got = reads
        .legacy_open(cluster, server, &key(), 500)
        .await
        .expect("the lookup");
    let armed = HOOK.lock().unwrap().take().expect("armed");
    assert!(
        armed.fired,
        "the statement of step 2 was never seen: {:#?}",
        armed.texts
    );
    writer.finish();
    let report = armed
        .report
        .expect("the writer reported")
        .expect("the write committed");
    (got.map(|g| g.id), report, armed.texts)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_e_inc_8_a_writer_that_commits_between_the_two_statements_is_not_seen_by_the_second() {
    // closed between the statements: a snapshot still sees it open (a READ COMMITTED second statement would find nothing)
    let (found, report, texts) = round(&format!(
        "UPDATE incidents SET ended_at = now() WHERE id = '{INCIDENT}'"
    ))
    .await;
    println!(
        "qaei8 snapshot: closed in between -> {found:?}; the paused session: {report}; statements: {texts:#?}"
    );
    assert_eq!(
        found,
        Some(INCIDENT.parse().unwrap()),
        "step 2 saw a commit that was made after step 1 took its snapshot"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("REPEATABLE READ") && t.contains("READ ONLY")),
        "the BEGIN of the lookup is not `REPEATABLE READ .. READ ONLY`: {texts:#?}"
    );
    assert!(
        report.contains("idle in transaction:snapshot=true"),
        "between the statements the session of the reads holds a transaction and its snapshot: {report}"
    );
    // keyed in between (what another evaluator's adoption does): the same
    let (found, _, _) = round(&format!(
        "UPDATE incidents SET alert_key = 'rule:{RULE}:default' WHERE id = '{INCIDENT}'"
    ))
    .await;
    assert_eq!(
        found,
        Some(INCIDENT.parse().unwrap()),
        "a keyed-in-between row is still the snapshot's answer"
    );
    // the rule id changed in between: the judge of the snapshot still judges the old text
    let (found, _, _) = round(&format!(
        "UPDATE incidents SET metadata_json = '{{\"rule_id\":\"other\"}}' WHERE id = '{INCIDENT}'"
    ))
    .await;
    assert_eq!(
        found,
        Some(INCIDENT.parse().unwrap()),
        "a changed text is not seen by step 2"
    );
}

async fn locked_table(db: &FavoritesDb) -> AsyncPgConnection {
    let mut holder = db.connection().await;
    holder
        .batch_execute("BEGIN; LOCK TABLE incidents IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the lock");
    holder
}

async fn sessions_in_transaction(db: &FavoritesDb) -> i64 {
    let mut probe = db.connection().await;
    #[derive(QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        n: i64,
    }
    diesel::sql_query(
        "SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() \
         AND state LIKE 'idle in transaction%'",
    )
    .get_result::<Count>(&mut probe)
    .await
    .expect("the probe")
    .n
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_e_inc_8_a_pool_with_no_free_place_is_an_error_within_its_bound_and_never_none() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let _conn = lab(&db).await;
    let mut config = db.config(2);
    config.acquire_timeout = Duration::from_millis(800);
    let pool = PgPool::build(&config).expect("a pool");
    let reads = PgIncidentReads::new(pool.clone());
    let (a, b) = (
        pool.get().await.expect("one"),
        pool.get().await.expect("two"),
    );
    let (cluster, server): (Uuid, Uuid) = (CLUSTER.parse().unwrap(), SERVER.parse().unwrap());
    let started = Instant::now();
    let refused = reads.legacy_open(cluster, server, &key(), 500).await;
    let waited = started.elapsed();
    assert!(
        matches!(refused, Err(RepoError::Unavailable(_))),
        "no place is Unavailable, never Ok(None): {refused:?}"
    );
    assert!(
        waited < Duration::from_secs(3),
        "waited {waited:?} for a place"
    );
    let clock = reads.database_time().await;
    assert!(
        matches!(clock, Err(RepoError::Unavailable(_))),
        "the clock too: {clock:?}"
    );
    drop((a, b));
    let found = reads
        .legacy_open(cluster, server, &key(), 500)
        .await
        .expect("the pool serves again");
    assert!(found.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_e_inc_8_a_black_holed_connect_is_an_error_within_the_connect_bound() {
    let _ = NEEDS_DATABASE;
    let fake = FaultyPostgres::forwarding(&common::database_url()).await;
    fake.blackhole();
    let mut config = PgConfig::new(fake.url(), 2).expect("a string");
    config.acquire_timeout = Duration::from_secs(2);
    config.connect_timeout = Duration::from_secs(2);
    let reads = PgIncidentReads::lazy(&config).expect("lazy");
    let (cluster, server): (Uuid, Uuid) = (CLUSTER.parse().unwrap(), SERVER.parse().unwrap());
    let started = Instant::now();
    let refused = reads.legacy_open(cluster, server, &key(), 500).await;
    let waited = started.elapsed();
    assert!(
        matches!(refused, Err(RepoError::Unavailable(_))),
        "{refused:?}"
    );
    assert!(
        waited < Duration::from_secs(6),
        "a black hole took {waited:?}"
    );
    // the clock reads through the same pool: the same refusal, and at once inside the hold-off
    let started = Instant::now();
    let clock = reads.database_time().await;
    assert!(clock.is_err(), "{clock:?}");
    assert!(started.elapsed() < Duration::from_secs(6));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_e_inc_8_a_lookup_behind_a_table_lock_is_cut_at_the_statement_timeout_and_the_pool_serves_the_next()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let _conn = lab(&db).await;
    let config = db
        .config(2)
        .with_statement_timeout(Duration::from_millis(1_200));
    let reads = PgIncidentReads::lazy(&config).expect("lazy");
    let (cluster, server): (Uuid, Uuid) = (CLUSTER.parse().unwrap(), SERVER.parse().unwrap());
    let mut holder = locked_table(&db).await;
    let started = Instant::now();
    let cut = reads.legacy_open(cluster, server, &key(), 500).await;
    let waited = started.elapsed();
    assert!(
        cut.is_err(),
        "a lookup behind an ACCESS EXCLUSIVE lock must be an error, never Ok(None): {cut:?}"
    );
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
        "cut after {waited:?}"
    );
    // nothing of the reads stays in a transaction
    assert_eq!(
        sessions_in_transaction(&db).await - 1,
        0,
        "the lock holder's own session is the only one"
    );
    holder.batch_execute("COMMIT").await.expect("release");
    let found = reads
        .legacy_open(cluster, server, &key(), 500)
        .await
        .expect("served again");
    assert!(found.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_e_inc_8_a_call_dropped_in_the_middle_of_the_snapshot_leaves_no_transaction_and_no_connection_behind()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let _conn = lab(&db).await;
    let pool = db.pool(2);
    let reads = PgIncidentReads::new(pool.clone());
    let (cluster, server): (Uuid, Uuid) = (CLUSTER.parse().unwrap(), SERVER.parse().unwrap());
    // warm the pool: one idle connection
    assert!(
        reads
            .legacy_open(cluster, server, &key(), 500)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(pool.stats().size, 1);
    let mut holder = locked_table(&db).await;
    // the call waits for the lock inside its BEGIN .. step 1; the caller gives up (the evaluator's own bound, a cancelled task)
    let abandoned = tokio::time::timeout(
        Duration::from_millis(600),
        reads.legacy_open(cluster, server, &key(), 500),
    )
    .await;
    assert!(
        abandoned.is_err(),
        "the call must still be waiting for the lock"
    );
    // the dropped call's connection is condemned: the pool is empty again, and no place is lost
    assert_eq!(
        pool.stats().size,
        0,
        "a connection dropped in a transaction must not go back into the pool"
    );
    holder.batch_execute("COMMIT").await.expect("release");
    // the backend that was waiting for the lock ends with its connection: no session is left in a transaction
    let mut left = i64::MAX;
    for _ in 0..40 {
        left = sessions_in_transaction(&db).await;
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        left, 0,
        "a session of the reads is still in a transaction after the lock was released"
    );
    // and the pool serves the next call on a fresh connection
    let found = reads
        .legacy_open(cluster, server, &key(), 500)
        .await
        .expect("served");
    assert!(found.is_some());
}
