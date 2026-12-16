//! What every repository of this crate does around its statements (VEZHA-35 PG1, shared by the second repository at PG2a): take a
//! connection of the standard caller class from the pool, and end the call by throwing away a connection the error says is
//! unusable and handing the error to the caller as the port's.
//!
//! A call that is DROPPED before it ends (the HTTP client went away, a proxy gave up, a bound of the caller fired) never reaches
//! [`finish`]: the connection it holds may be in the middle of a transaction (`BEGIN` sent, no `COMMIT` or `ROLLBACK`). It must
//! not go back to the pool in that state (the next caller would find its tables locked, the server would keep the transaction until
//! `idle_in_transaction_session_timeout`, 30 s), so [`checkout`] hands the connection out CONDEMNED and only [`finish`] lets it live.

use std::future::Future;

use diesel::QueryResult;
use diesel::result::Error as DieselError;
use diesel_async::methods::LoadQuery;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use vezha_application::RepoError as PortError;

use crate::error::{RepoError, Unavailable};
use crate::pool::{PgPool, PooledConn};

/// The ONE way this crate reads "the row" of a statement (VEZHA-29 S-RAW-12c): the FIRST row of the WHOLE answer, `Err(NotFound)` when
/// the statement answers no row, exactly the contract of diesel-async's `get_result`, but the stream is read to its END.
///
/// Why not `get_result`: it is `LoadNext`, which takes the first row and DROPS the stream, so what the server sends after the rows is
/// read by nobody, and for an AUTOCOMMIT statement that is the COMMIT. A deferred constraint trigger that raises at COMMIT left
/// `get_result` (and `get_result(..).optional()`) answering `Ok(row)` for a write the server rolled back (S-RAW-12 QA F-1, the
/// write-ahead audit row of an MCP call; S-RAW-7b, five more sites). That is why `diesel_async::RunQueryDsl::get_result` is a
/// `disallowed-method` of the compiler guard (`ci/sql-lint/clippy.toml`, pinned in `ci/baselines/sql-lint.txt`: a new call anywhere is a
/// line the PR guard refuses): this method reads `get_results` (the whole answer: a COMMIT that fails afterwards is an error) and takes
/// its first row. A multi-row answer yields its first row, as `get_result` did (the rest is read and dropped).
///
/// **It COLLECTS the whole answer into a `Vec` before it takes the first row** (S-RAW-12d, QF-5 of the S-RAW-12c QA): `get_result` read one
/// row, this reads them all. Every site of the crate answers at most one row (a `LIMIT 1`, a primary key, a single-row aggregate, a one-row
/// `INSERT`), so nothing is buffered today; a FUTURE `first_row` on an unbounded `SELECT` would buffer every row, so bound the statement in SQL
/// (`.limit(1)`) rather than here. The stream cannot be consumed item by item instead: `load_stream` and `LoadQuery::internal_load`, the two
/// ways to get it, are `disallowed-methods` of the compiler guard on purpose (the stream is exactly what a caller drops half read).
///
/// `.optional()` of the result is `None` for the empty answer, as before. Inside a transaction the COMMIT is a statement of its own and
/// every reader is immune; the method is used there too, so there is one reader and no per-site judgement of "is this a transaction".
pub trait FirstRow: RunQueryDsl<AsyncPgConnection> + Sized {
    /// The first row of the whole answer, or `Err(NotFound)` (see the trait).
    fn first_row<'query, 'conn, U>(
        self,
        conn: &'conn mut AsyncPgConnection,
    ) -> impl Future<Output = QueryResult<U>> + Send
    where
        U: Send + 'conn,
        Self: LoadQuery<'query, AsyncPgConnection, U> + Send + 'query,
    {
        async move {
            self.get_results::<U>(conn)
                .await?
                .into_iter()
                .next()
                .ok_or(DieselError::NotFound)
        }
    }
}

impl<T: RunQueryDsl<AsyncPgConnection>> FirstRow for T {}

/// A connection for a standard caller (a session tick inside `as_session_tick`: the ambient class), verified when handed out
/// (PG1 decision F3, see TESTING.md), refused as the port's error.
/// It is condemned until [`finish`] ends the call: a call dropped half way closes the connection instead of returning it to the
/// pool with a transaction open (PG2a QA F-2).
pub(crate) async fn checkout(pool: &PgPool) -> Result<PooledConn, PortError> {
    let mut conn = pool
        .get_as(crate::gate::ambient_class())
        .await
        .map_err(PortError::from)?;
    conn.condemn();
    Ok(conn)
}

/// Waits for the ANSWER of a statement for at most `bound`; a statement that is not answered by then is given up on (the future is
/// dropped) and is [`Unavailable::Unanswered`], which [`finish`] turns into a thrown-away connection: the call that was cut may still be
/// in flight on its socket, so the connection is closed and never handed out again (VEZHA-29 S-RAW-13c, QF-2 of the S-RAW-13b QA: a write
/// issued into a network black hole within the verify window of its connection waited for the kernel's 30 s). The bound is a parameter so
/// that a test holds it to a paused clock; production passes [`PgPool::statement_bound`] ([`within_statement_bound`]).
///
/// Never a retry: the statement may have run (the answer is what was lost), so a second attempt would be a second row for an insert.
pub(crate) async fn within<T>(
    bound: std::time::Duration,
    statement: impl std::future::Future<Output = Result<T, RepoError>>,
) -> Result<T, RepoError> {
    match tokio::time::timeout(bound, statement).await {
        Ok(result) => result,
        Err(_) => Err(RepoError::Unavailable(Unavailable::Unanswered)),
    }
}

/// [`within`] with the pool's client-side statement bound ([`PgPool::statement_bound`]).
pub(crate) async fn within_statement_bound<T>(
    pool: &PgPool,
    statement: impl std::future::Future<Output = Result<T, RepoError>>,
) -> Result<T, RepoError> {
    within(pool.statement_bound(), statement).await
}

/// Ends a call: a connection that the error says is unusable (closed, an aborted transaction) is thrown away, not given back
/// to the pool; any other connection is given back (its transaction, if there was one, ended with the call); the error leaves as
/// the port's.
pub(crate) fn finish<T>(
    mut conn: PooledConn,
    result: Result<T, RepoError>,
) -> Result<T, PortError> {
    match result {
        Ok(value) => {
            conn.absolve();
            Ok(value)
        }
        Err(error) => {
            if !error.condemns_the_connection() {
                conn.absolve();
            }
            Err(error.into())
        }
    }
}

/// VEZHA-35 PG2c-5 (the plant `a_condemn` of the PG2c-4 QA): the one rule of `checkout` and `finish`, asserted DIRECTLY on a real server
/// instead of through the consequences that the other guards of the pool (the `Verified` recycle, diesel-async's own check of a
/// transaction left open) also produce. A fake endpoint cannot do it: the driver's connect runs its setup statements, which a silent
/// endpoint swallows, so no plain test ever holds a handed-out connection.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PgConfig;
    use crate::error::Unavailable;
    use std::time::Duration;
    use tokio::time::Instant;

    /// VEZHA-29 S-RAW-13c (QF-2 of the S-RAW-13b QA), plain tier, paused clock: a statement nobody answers is given up on at EXACTLY the
    /// bound, as the one cause `Unanswered`, which condemns its connection; a statement that is answered in time is not touched; and
    /// the statement is started once (there is no retry here: the answer may be what was lost). The outer `timeout` is only the net of
    /// the test (a bound that is missing or infinite fails the assertions instead of hanging it); no wall clock is read.
    #[tokio::test(start_paused = true)]
    async fn a_statement_nobody_answers_is_given_up_on_at_exactly_the_bound() {
        let bound = Duration::from_secs(15);
        let started = Instant::now();
        let attempts = std::sync::atomic::AtomicU32::new(0);
        let outcome = tokio::time::timeout(
            bound * 3,
            within(bound, async {
                attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::pending::<Result<(), RepoError>>().await
            }),
        )
        .await;
        let elapsed = started.elapsed();
        assert_eq!(
            outcome,
            Ok(Err(RepoError::Unavailable(Unavailable::Unanswered))),
            "the call must end by itself, with its own cause, inside the net of the test"
        );
        assert_eq!(elapsed, bound, "at the bound, not before and not after");
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the statement is started once: a retry after a lost answer would be a second row"
        );
        assert!(
            RepoError::Unavailable(Unavailable::Unanswered).condemns_the_connection(),
            "the connection of a call that was cut is thrown away, never handed out again"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_statement_answered_in_time_is_not_touched_and_a_late_answer_is_never_waited_for() {
        let bound = Duration::from_secs(15);
        let started = Instant::now();
        let answered = within(bound, async {
            tokio::time::sleep(Duration::from_secs(14)).await;
            Ok::<u8, RepoError>(7)
        })
        .await;
        assert_eq!(answered, Ok(7));
        assert_eq!(started.elapsed(), Duration::from_secs(14));
        // a server error that comes back is the server's, not the client's cause
        let failed = within(bound, async { Err::<u8, _>(RepoError::Timeout) }).await;
        assert_eq!(failed, Err(RepoError::Timeout));
        // an answer that would have come after the bound is cut at the bound
        let started = Instant::now();
        let late = within(bound, async {
            tokio::time::sleep(Duration::from_secs(16)).await;
            Ok::<u8, RepoError>(7)
        })
        .await;
        assert_eq!(late, Err(RepoError::Unavailable(Unavailable::Unanswered)));
        assert_eq!(started.elapsed(), bound);
    }

    /// The bound a pool holds its calls to is DERIVED from the pool's own statement bound (and the default when it has none), plus the
    /// grace: it can only move with the ladder, never be set by itself.
    #[tokio::test]
    async fn the_client_statement_bound_is_the_pools_statement_bound_plus_the_grace() {
        let pool_with = |statement: Option<Duration>| {
            let mut config = PgConfig::new("postgres://u@127.0.0.1:1/db", 1)
                .expect("a usable connection string");
            config.statement_timeout = statement;
            PgPool::build(&config).expect("a lazy pool dials nothing")
        };
        assert_eq!(
            pool_with(Some(Duration::from_secs(15))).statement_bound(),
            Duration::from_millis(15_100)
        );
        assert_eq!(
            pool_with(Some(Duration::from_millis(250))).statement_bound(),
            Duration::from_millis(350)
        );
        assert_eq!(
            pool_with(None).statement_bound(),
            crate::config::DEFAULT_STATEMENT_BOUND + crate::config::STATEMENT_GRACE,
            "a pool with no bound of its own is still held to one"
        );
        assert_eq!(
            pool_with(None).acquire_bound(),
            crate::config::DEFAULT_ACQUIRE_TIMEOUT
        );
    }

    fn pool_of_one() -> PgPool {
        let url = std::env::var("VEZHA_TEST_DATABASE_URL").expect(
            "VEZHA_TEST_DATABASE_URL (the disposable Postgres, rust-backend/TESTING.md section 2)",
        );
        PgPool::build(&PgConfig::new(&url, 1).expect("a usable connection string"))
            .expect("the pool")
    }

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn checkout_condemns_until_finish_and_a_dropped_call_leaves_nothing_in_the_pool() {
        let pool = pool_of_one();
        // a call that is DROPPED half way (the caller's bound ran out, the client went away) never reaches `finish`: the connection is
        // closed with it, not returned, and holds no place of the pool
        let conn = checkout(&pool).await.expect("a connection");
        assert!(
            conn.is_condemned(),
            "checkout hands the connection out condemned"
        );
        drop(conn);
        assert_eq!(
            pool.stats().size,
            0,
            "a call dropped before finish closed its connection"
        );
        // a call that ends gives it back, with a value or with an error the connection survives
        let conn = checkout(&pool).await.expect("a connection");
        assert_eq!(finish(conn, Ok::<u8, RepoError>(7)).expect("the value"), 7);
        assert_eq!(pool.stats().size, 1, "finish(Ok) gives the connection back");
        let conn = checkout(&pool).await.expect("a connection");
        assert!(finish::<()>(conn, Err(RepoError::NotFound)).is_err());
        assert_eq!(
            pool.stats().size,
            1,
            "an error the connection survives gives it back"
        );
        // an error that says the connection is gone throws it away
        let conn = checkout(&pool).await.expect("a connection");
        assert!(finish::<()>(conn, Err(RepoError::Unavailable(Unavailable::Closed))).is_err());
        assert_eq!(
            pool.stats().size,
            0,
            "a connection the error condemns is closed"
        );
    }
}
