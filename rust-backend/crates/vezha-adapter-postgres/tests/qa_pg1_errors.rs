//! VEZHA-35 PG1: the acceptance items F4 and F6 of the PG0b QA, on a real server.
//!
//! * F4: the SQLSTATEs that came out as `Internal` (40001 serialization failure, 40P01 deadlock, 25P02 aborted transaction) and
//!   the one that came out as a `Timeout` although it is not one (55P03 from `NOWAIT`) are RAISED BY THE SERVER here, by the
//!   statements that really cause them, and mapped (the table of `src/error.rs` is pinned unit by unit there and on RAISE in
//!   `qa_pg0b.rs`).
//! * F6: no raw driver error in a public signature of the crate, and nothing that logs inside the repository (a log line is the
//!   other way a bound value could leave): both are source scans in the plain tier.
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::schema::clusters;
use vezha_adapter_postgres::{RepoError, Retryable};
use vezha_application::testing::FavoritesFixture;

async fn two_clusters(db: &FavoritesDb) -> (Uuid, Uuid, Uuid) {
    let fixture = db.fixture().await;
    let owner = fixture.user().await;
    let a = fixture.cluster(owner).await;
    let b = fixture.cluster(owner).await;
    (owner, a, b)
}

/// 55P03: `lock_timeout` AND `NOWAIT` raise the same code. The adapter says `LockNotAvailable` for both, not `Timeout`
/// (57014, `statement_timeout`), and `is_timeout` is the one question that treats them alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_nowait_statement_and_a_lock_timeout_are_a_lock_that_could_not_be_taken() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (_owner, a, _b) = two_clusters(&db).await;
    let mut holder = db.connection().await;
    holder.batch_execute("BEGIN").await.unwrap();
    clusters::table
        .find(a)
        .for_update()
        .select(clusters::id)
        .first::<Uuid>(&mut holder)
        .await
        .unwrap();

    let mut other = db.connection().await;
    let nowait = clusters::table
        .find(a)
        .for_update()
        .no_wait()
        .select(clusters::id)
        .first::<Uuid>(&mut other)
        .await
        .unwrap_err();
    let nowait = RepoError::from(nowait);
    assert_eq!(nowait, RepoError::LockNotAvailable, "NOWAIT");

    other
        .batch_execute("SET lock_timeout = '150ms'")
        .await
        .unwrap();
    let waited = clusters::table
        .find(a)
        .for_update()
        .select(clusters::id)
        .first::<Uuid>(&mut other)
        .await
        .unwrap_err();
    let waited = RepoError::from(waited);
    assert_eq!(waited, RepoError::LockNotAvailable, "lock_timeout");
    assert!(nowait.is_timeout() && waited.is_timeout());

    // a statement cancelled by `statement_timeout` is the other class
    other
        .batch_execute("SET statement_timeout = '100ms'")
        .await
        .unwrap();
    let cancelled = diesel::select(common::pg_sleep(2.0))
        .execute(&mut other)
        .await
        .unwrap_err();
    let cancelled = RepoError::from(cancelled);
    assert_eq!(cancelled, RepoError::Timeout);
    assert_ne!(cancelled, waited);
    holder.batch_execute("ROLLBACK").await.unwrap();
}

/// 40001: two SERIALIZABLE transactions, each reads what the other writes (write skew): the server aborts one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_serialization_failure_is_retryable() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (owner, _a, _b) = two_clusters(&db).await;
    let mut x = db.connection().await;
    let mut y = db.connection().await;
    x.batch_execute("BEGIN ISOLATION LEVEL SERIALIZABLE")
        .await
        .unwrap();
    y.batch_execute("BEGIN ISOLATION LEVEL SERIALIZABLE")
        .await
        .unwrap();

    async fn insert(conn: &mut AsyncPgConnection, owner: Uuid, name: &str) -> QueryResult<usize> {
        diesel::insert_into(clusters::table)
            .values((
                clusters::id.eq(Uuid::new_v4()),
                clusters::owner_id.eq(owner),
                clusters::name.eq(name),
                clusters::offline_threshold_seconds.eq(1),
            ))
            .execute(conn)
            .await
    }
    async fn read(conn: &mut AsyncPgConnection, name: &str) -> QueryResult<i64> {
        clusters::table
            .filter(clusters::name.eq(name))
            .count()
            .get_result(conn)
            .await
    }
    // x reads "p" and writes "q"; y reads "q" and writes "p": a cycle of read-write dependencies
    let mut failures: Vec<RepoError> = Vec::new();
    let mut note = |r: QueryResult<()>| {
        if let Err(e) = r {
            failures.push(RepoError::from(e));
        }
    };
    note(read(&mut x, "p").await.map(|_| ()));
    note(read(&mut y, "q").await.map(|_| ()));
    note(insert(&mut x, owner, "q").await.map(|_| ()));
    note(insert(&mut y, owner, "p").await.map(|_| ()));
    for conn in [&mut x, &mut y] {
        note(conn.batch_execute("COMMIT").await);
    }
    assert!(
        failures.contains(&RepoError::Retryable(Retryable::SerializationFailure)),
        "one of the two must be aborted with 40001: {failures:?}"
    );
    assert!(
        failures
            .iter()
            .all(|f| matches!(f, RepoError::Retryable(Retryable::SerializationFailure))),
        "nothing else failed: {failures:?}"
    );
}

/// 40P01: two transactions lock two rows in opposite order: the server picks a victim after `deadlock_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deadlock_victim_is_retryable() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (_owner, a, b) = two_clusters(&db).await;
    let mut x = db.connection().await;
    let mut y = db.connection().await;
    for conn in [&mut x, &mut y] {
        conn.batch_execute("SET deadlock_timeout = '200ms'")
            .await
            .unwrap();
        conn.batch_execute("BEGIN").await.unwrap();
    }
    async fn lock(conn: &mut AsyncPgConnection, id: Uuid) -> Result<(), RepoError> {
        clusters::table
            .find(id)
            .for_update()
            .select(clusters::id)
            .first::<Uuid>(conn)
            .await
            .map(|_| ())
            .map_err(RepoError::from)
    }
    lock(&mut x, a).await.unwrap();
    lock(&mut y, b).await.unwrap();
    // x waits for b (held by y) in its own task; y then asks for a (held by x): a cycle
    let waiting = tokio::spawn(async move {
        let result = lock(&mut x, b).await;
        (x, result)
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = lock(&mut y, a).await;
    let (mut x, first) = waiting.await.unwrap();
    let outcomes = [first, second];
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, Err(RepoError::Retryable(Retryable::Deadlock)))),
        "one of the two is the deadlock's victim: {outcomes:?}"
    );
    let _ = x.batch_execute("ROLLBACK").await;
    let _ = y.batch_execute("ROLLBACK").await;
}

/// 25P02: a statement inside a transaction that an earlier statement aborted. The connection is of no further use until the
/// transaction ends: `Unavailable(Closed)`, which `condemns_the_connection` (the repository throws such a connection away).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_statement_in_an_aborted_transaction_condemns_the_connection() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (owner, a, _b) = two_clusters(&db).await;
    let mut conn = db.connection().await;
    conn.batch_execute("BEGIN").await.unwrap();
    // a unique violation (the primary key of `clusters`) aborts the transaction
    let first = diesel::insert_into(clusters::table)
        .values((
            clusters::id.eq(a),
            clusters::owner_id.eq(owner),
            clusters::name.eq("again"),
            clusters::offline_threshold_seconds.eq(1),
        ))
        .execute(&mut conn)
        .await
        .unwrap_err();
    assert!(matches!(
        RepoError::from(first),
        RepoError::UniqueViolation { .. }
    ));
    let second = diesel::select(common::pg_backend_pid())
        .get_result::<i32>(&mut conn)
        .await
        .unwrap_err();
    let second = RepoError::from(second);
    assert_eq!(
        second,
        RepoError::Unavailable(vezha_adapter_postgres::Unavailable::Closed)
    );
    assert!(second.condemns_the_connection());
}

// -- F6: the boundary, by source scan (plain tier) ------------------------------------------------------------------------

const SOURCES: &[(&str, &str)] = &[
    ("config.rs", include_str!("../src/config.rs")),
    ("error.rs", include_str!("../src/error.rs")),
    ("favorites.rs", include_str!("../src/favorites.rs")),
    ("gate.rs", include_str!("../src/gate.rs")),
    ("lib.rs", include_str!("../src/lib.rs")),
    ("pool.rs", include_str!("../src/pool.rs")),
    ("schema.rs", include_str!("../src/schema.rs")),
    ("tx.rs", include_str!("../src/tx.rs")),
];

/// The text of every `pub` item's header (a function's signature up to its body, a `pub use` / `pub type` line).
fn public_headers(source: &str) -> Vec<String> {
    let mut headers = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0;
    // inside `#[cfg(test)] mod tests { .. }` nothing is public API: stop at it
    while i < lines.len() {
        let line = lines[i].trim_start();
        if line.starts_with("#[cfg(test)]") {
            break;
        }
        let is_item = [
            "pub fn ",
            "pub async fn ",
            "pub use ",
            "pub type ",
            "pub const fn ",
        ]
        .iter()
        .any(|p| line.starts_with(p));
        if is_item {
            let mut text = String::new();
            let mut j = i;
            loop {
                text.push_str(lines[j].trim());
                text.push(' ');
                if lines[j].contains('{')
                    || lines[j].trim_end().ends_with(';')
                    || j + 1 >= lines.len()
                {
                    break;
                }
                j += 1;
            }
            headers.push(text);
            i = j;
        }
        i += 1;
    }
    headers
}

/// QA F6: the raw `diesel::result::Error` carries the bound values (the 22P02 / 22023 messages quote them), the pool library's
/// error and the driver's carry the connect failure's text: none of them is named in a public function, alias or re-export.
#[test]
fn a_raw_driver_error_is_in_no_public_signature() {
    let forbidden = [
        "DieselError",
        "diesel::result",
        "QueryResult",
        "ConnectionError",
        "ConnectionResult",
        "PoolError",
        "tokio_postgres",
        "deadpool::managed::",
        "RecycleError",
    ];
    let mut seen = 0;
    for (file, source) in SOURCES {
        for header in public_headers(source) {
            seen += 1;
            for word in forbidden {
                assert!(
                    !header.contains(word),
                    "{file}: a public item names the driver's own error type `{word}`: {header}"
                );
            }
        }
    }
    assert!(seen > 40, "the scan read the public items ({seen})");
}

/// The scan itself is not blind: it sees a planted leak in each of the shapes it forbids.
#[test]
fn the_scan_for_raw_driver_errors_sees_a_planted_leak() {
    for planted in [
        "pub fn f() -> QueryResult<()> {}\n",
        "pub async fn g(c: &mut Conn) -> Result<(), diesel::result::Error> {\n}\n",
        "pub fn h(\n    a: u8,\n) -> Result<(), DieselError> {\n}\n",
        "pub use diesel::result::Error;\n",
        "pub type E = deadpool::managed::PoolError<()>;\n",
    ] {
        let headers = public_headers(planted);
        assert_eq!(headers.len(), 1, "{planted}");
        assert!(
            ["DieselError", "diesel::result", "QueryResult", "PoolError"]
                .iter()
                .any(|w| headers[0].contains(w)),
            "{planted}"
        );
    }
    // and test code and private items are not public API
    assert!(public_headers("fn private() -> QueryResult<()> {}\n#[cfg(test)]\nmod t { pub fn x() -> DieselError {} }\n").is_empty());
}

/// The repository's code logs and prints nothing: a log line is the other way a bound value or a server message leaves.
#[test]
fn the_repository_logs_and_prints_nothing() {
    let code: String = SOURCES
        .iter()
        .find(|(f, _)| *f == "favorites.rs")
        .map(|(_, s)| {
            s.lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap();
    for word in [
        "tracing::",
        "println!",
        "eprintln!",
        "dbg!",
        "log::info",
        "log::warn",
        "log::error",
        "log::debug",
        "info!(",
        "warn!(",
        "error!(",
        "debug!(",
    ] {
        assert!(!code.contains(word), "favorites.rs: `{word}`");
    }
}
