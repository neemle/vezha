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

/// Like [`within`], with ONE deadline for several statements in a row (VEZHA-29 S-RAW-13e, QD-F2 of the S-RAW-13d QA): a call of
/// three statements that is held to the bound statement by statement owns what it holds for the SUM of the bounds (26.0 s measured for a
/// page with two slow statements, up to three bounds). Here every statement of the call is awaited up to the same instant. A deadline
/// that has passed before the statement starts ends it as [`Unavailable::Unanswered`] WITHOUT sending it (the clock is read first:
/// `timeout_at` would poll the statement once, and a statement is sent by its first poll).
pub(crate) async fn within_deadline<T>(
    deadline: tokio::time::Instant,
    statement: impl std::future::Future<Output = Result<T, RepoError>>,
) -> Result<T, RepoError> {
    if tokio::time::Instant::now() >= deadline {
        return Err(RepoError::Unavailable(Unavailable::Unanswered));
    }
    match tokio::time::timeout_at(deadline, statement).await {
        Ok(result) => result,
        Err(_) => Err(RepoError::Unavailable(Unavailable::Unanswered)),
    }
}

/// What a call run by [`answered_within`] ended as.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answered<T> {
    /// the task answered within the caller's bound
    In(T),
    /// the caller's bound ran out first: the task goes on with what it started (see [`answered_within`])
    Cut,
    /// the task ended without an answer (it panicked, or its runtime stopped)
    TaskEnded,
}

/// Runs `work` in a task of its own and waits for its answer for at most `bound` (VEZHA-29 S-RAW-13e, QD-F1 of the S-RAW-13d QA: the
/// audit WRITE the way the audit PAGE has run since S-RAW-13d). The task OWNS everything `work` holds (the connection of the write) and
/// ends the call itself (the caller of this function never sees the connection), so a caller that is cut at `bound`, or goes away, does
/// not take the connection with it: **the statement and its connection stay with the task until the server answers or the task's OWN
/// bound ends it** (`work` holds itself to the pool's statement bound). A call cut at the caller's bound and then thrown away at the
/// connection (the tree of S-RAW-13d) made the pool open a replacement whose first statement waited for the very lock the cut one waited
/// for, was cut in turn, and so on: every `bound` the pool's connections were thrown away, dead backends piled up on the server until its
/// own statement timeout (27 to 43 sessions against 11) and the rows of the cut writes were never stored. Here the pool keeps its size, the
/// server keeps the sessions it had, and the statement that was cut for its caller runs to its end: a row the server stores after the
/// caller was told "lost" is an over-count, never a duplicate (there is no retry anywhere).
///
/// A caller is released at `bound` ([`Answered::Cut`]); the task is not: at most as many tasks as the pool has connections can be in this
/// state (each holds one), and each ends at the statement bound at the latest.
pub(crate) async fn answered_within<T, Fut>(bound: std::time::Duration, work: Fut) -> Answered<T>
where
    T: Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let (answer, answered) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        // a late answer finds nobody: the work has ended its call (and given its connection back or closed it) before it is sent
        let _ = answer.send(work.await);
    });
    match tokio::time::timeout(bound, answered).await {
        Ok(Ok(outcome)) => Answered::In(outcome),
        Ok(Err(_)) => Answered::TaskEnded,
        Err(_) => Answered::Cut,
    }
}

/// The side of a call that is run by [`owned_by_a_task`] which tells the task whether anybody still waits for its answer.
pub(crate) struct Caller {
    watch: tokio::sync::watch::Receiver<()>,
}

impl Caller {
    /// Has the caller gone away (its future was dropped: the HTTP client disconnected, a proxy gave up)? A page that finds this
    /// between two statements does not start the next one.
    pub(crate) fn is_gone(&self) -> bool {
        self.watch.has_changed().is_err()
    }

    /// Completes when the caller has gone away (never, while it waits).
    pub(crate) async fn gone(&mut self) {
        // nothing is ever sent on the channel: `changed` ends when the caller's end is dropped
        let _ = self.watch.changed().await;
    }
}

/// The task of [`owned_by_a_task`] ended without an answer: it panicked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TaskEnded;

/// Runs `work` in a task of its own that OWNS `place` (a permit of a gate) and everything `work` holds (the connection), and waits for its
/// answer (VEZHA-29 S-RAW-13d, QC-F1 of the S-RAW-13c QA). A gate whose permit travels with the CALLER's future gives the place back when the
/// caller goes away (the HTTP client disconnected), and the statement the caller had started goes on running on the SERVER: the database
/// then runs more statements than the gate has places (eight abandoned pages behind a gate of one were eight page statements at once, the
/// write p95 of the lab went from 3.5 to 5.9 ms to 60 to 80 ms). Here the place is released when the TASK ends, which is when the statement
/// it was running has ended (answered, failed, or cut at its client bound by [`within_statement_bound`]) and its connection is back in
/// the pool or closed: whoever waits for the answer may go away, the task finishes what it started (and `work` may ask the [`Caller`]
/// whether to start the next statement at all). The place is released BEFORE the answer is sent, so a caller that is answered finds the
/// place free. A panic of `work` drops the place and the connection with the task and is [`TaskEnded`].
pub(crate) async fn owned_by_a_task<T, F, Fut>(
    place: tokio::sync::OwnedSemaphorePermit,
    work: F,
) -> Result<T, TaskEnded>
where
    T: Send + 'static,
    F: FnOnce(Caller) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    // `waiting` lives as long as this future: dropping the future (or ending it) is what `Caller::gone` reports
    let (waiting, watch) = tokio::sync::watch::channel(());
    let (answer, answered) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let outcome = work(Caller { watch }).await;
        drop(place);
        let _ = answer.send(outcome);
    });
    let outcome = answered.await.map_err(|_| TaskEnded);
    drop(waiting);
    outcome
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

    fn one_place() -> (
        std::sync::Arc<tokio::sync::Semaphore>,
        tokio::sync::OwnedSemaphorePermit,
    ) {
        let places = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let place = places
            .clone()
            .try_acquire_owned()
            .expect("the only place is free");
        (places, place)
    }

    /// VEZHA-29 S-RAW-13d (QC-F1 of the S-RAW-13c QA), plain tier, paused clock: the place travels with the TASK, not with the caller's
    /// future. The caller goes away (its future is dropped) while the statement runs; the place is still taken, at every instant, until
    /// the statement has ended, and is free the moment it has. (The tree before the fix held the permit in the caller's future: it was
    /// back the instant the caller was dropped, and the server went on running the statement beside the next page.)
    #[tokio::test(start_paused = true)]
    async fn a_place_stays_owned_until_the_statement_has_ended_when_the_caller_goes_away() {
        let (places, place) = one_place();
        let statement = Duration::from_secs(10);
        let caller = tokio::spawn(owned_by_a_task(place, move |_caller| async move {
            tokio::time::sleep(statement).await;
            7u8
        }));
        tokio::task::yield_now().await;
        caller.abort();
        let _ = caller.await;
        assert_eq!(
            places.available_permits(),
            0,
            "the caller left: the statement runs on"
        );
        tokio::time::sleep(statement - Duration::from_millis(1)).await;
        assert_eq!(
            places.available_permits(),
            0,
            "one millisecond before the statement ends the place is still taken"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(
            places.available_permits(),
            1,
            "the statement ended: the place is back"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_task_answers_a_caller_that_waits_and_has_given_the_place_back_before_it() {
        let (places, place) = one_place();
        let for_task = places.clone();
        let answer = owned_by_a_task(place, move |caller| async move {
            assert!(!caller.is_gone(), "a caller that waits is not gone");
            tokio::time::sleep(Duration::from_secs(1)).await;
            // the place is released after the work and BEFORE the answer: seen from inside, still taken
            assert_eq!(for_task.available_permits(), 0);
            "answer"
        })
        .await;
        assert_eq!(answer, Ok("answer"));
        assert_eq!(
            places.available_permits(),
            1,
            "a caller that has its answer finds the place free"
        );
    }

    /// On several threads, where the answer can be read the instant it is sent: the place is released BEFORE the answer, never after it (a
    /// caller that is answered and asks again at once must find the place free, not queue behind a task that has not yet let go).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_caller_that_is_answered_finds_the_place_free_on_every_thread() {
        for round in 0..3000 {
            let (places, place) = one_place();
            let answer = owned_by_a_task(place, |_caller| async { 1u8 }).await;
            assert_eq!(answer, Ok(1));
            assert_eq!(
                places.available_permits(),
                1,
                "round {round}: the place must be free when the answer is"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_task_is_told_when_its_caller_has_gone_and_may_leave_the_next_statement_unstarted()
    {
        let (_places, place) = one_place();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let caller = tokio::spawn(owned_by_a_task(place, move |mut caller| async move {
            assert!(!caller.is_gone());
            // the first statement: the caller is dropped while it runs
            let _ = go_rx.await;
            let flagged = caller.is_gone();
            // `gone` completes at once for a caller that has gone
            caller.gone().await;
            let _ = seen_tx.send(flagged);
        }));
        tokio::task::yield_now().await;
        caller.abort();
        let _ = caller.await;
        let _ = go_tx.send(());
        assert_eq!(
            seen_rx.await,
            Ok(true),
            "the task sees that nobody waits for its answer"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_panics_gives_its_place_back_and_is_task_ended() {
        let (places, place) = one_place();
        let outcome = owned_by_a_task(place, |_caller| async {
            if true {
                panic!("the page task panicked (the test's own)");
            }
            0u8
        })
        .await;
        assert_eq!(outcome, Err(TaskEnded));
        assert_eq!(places.available_permits(), 1, "a panic leaks no place");
    }

    /// What a call holds (the connection of a write): sets its flag when it is dropped.
    struct Held(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Drop for Held {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn released() -> (
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        (flag.clone(), flag)
    }

    fn is_released(flag: &std::sync::atomic::AtomicBool) -> bool {
        flag.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// VEZHA-29 S-RAW-13e (QD-F1 of the S-RAW-13d QA), plain tier, paused clock: the caller is released at EXACTLY its bound ([`Answered::Cut`])
    /// and what the call holds (the connection of the write) is NOT released with it: it stays with the task until the call has ended, at its
    /// own end. (The tree before the fix dropped the call at the caller's bound, which closed its connection every bound.)
    #[tokio::test(start_paused = true)]
    async fn a_call_cut_at_the_callers_bound_keeps_what_it_holds_until_it_has_ended() {
        let (flag, guard_flag) = released();
        let bound = Duration::from_secs(3);
        let call = Duration::from_secs(10);
        let started = Instant::now();
        let outcome = answered_within(bound, async move {
            let _connection = Held(guard_flag);
            tokio::time::sleep(call).await;
            7u8
        })
        .await;
        assert_eq!(outcome, Answered::Cut);
        assert_eq!(
            started.elapsed(),
            bound,
            "the caller is released at the bound"
        );
        assert!(
            !is_released(&flag),
            "the cut released the caller and NOT the connection"
        );
        tokio::time::sleep(call - bound - Duration::from_millis(1)).await;
        assert!(
            !is_released(&flag),
            "one millisecond before the call ends it still holds its connection"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert!(
            is_released(&flag),
            "the call ended: its connection goes with it"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_answered_in_time_is_answered_and_a_caller_that_goes_away_leaves_the_call_to_end()
     {
        let started = Instant::now();
        let outcome = answered_within(Duration::from_secs(3), async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            7u8
        })
        .await;
        assert_eq!(outcome, Answered::In(7));
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        // the caller is dropped half way (the HTTP request went away): the call runs to its end all the same
        let (flag, guard_flag) = released();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let caller = tokio::spawn(answered_within(Duration::from_secs(60), async move {
            let _connection = Held(guard_flag);
            tokio::time::sleep(Duration::from_secs(5)).await;
            let _ = done_tx.send(());
        }));
        tokio::task::yield_now().await;
        caller.abort();
        let _ = caller.await;
        assert!(!is_released(&flag), "the caller left: the call goes on");
        done_rx.await.expect("the call ran to its end");
        tokio::task::yield_now().await;
        assert!(is_released(&flag), "and let go of what it held at its end");
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_that_panics_is_task_ended_and_lets_go_of_what_it_held() {
        let (flag, guard_flag) = released();
        let outcome = answered_within(Duration::from_secs(3), async move {
            let _connection = Held(guard_flag);
            if true {
                panic!("the write task panicked (the test's own)");
            }
            0u8
        })
        .await;
        assert_eq!(outcome, Answered::TaskEnded);
        assert!(
            is_released(&flag),
            "a panic drops the connection with the task"
        );
    }

    /// VEZHA-29 S-RAW-13e (QD-F2 of the S-RAW-13d QA), plain tier, paused clock: statements run in a row are held to ONE deadline, not to a
    /// bound each. Two statements of 8 s under a deadline of 10 s: the first is answered, the second is cut at the DEADLINE (2 s into it),
    /// not 10 s into it; a deadline that has passed ends a statement without starting it.
    #[tokio::test(start_paused = true)]
    async fn statements_in_a_row_share_one_deadline_and_a_passed_deadline_starts_nothing() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let started = Instant::now();
        let first = within_deadline(deadline, async {
            tokio::time::sleep(Duration::from_secs(8)).await;
            Ok::<u8, RepoError>(1)
        })
        .await;
        assert_eq!(first, Ok(1));
        assert_eq!(started.elapsed(), Duration::from_secs(8));
        let second = within_deadline(deadline, async {
            tokio::time::sleep(Duration::from_secs(8)).await;
            Ok::<u8, RepoError>(2)
        })
        .await;
        assert_eq!(second, Err(RepoError::Unavailable(Unavailable::Unanswered)));
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(10),
            "cut at the deadline of the whole, not 8 s into the second statement"
        );
        // the deadline has passed: the statement is not even polled (a statement is sent by its first poll)
        let polled = std::sync::atomic::AtomicBool::new(false);
        let third = within_deadline(deadline, async {
            polled.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok::<u8, RepoError>(3)
        })
        .await;
        assert_eq!(third, Err(RepoError::Unavailable(Unavailable::Unanswered)));
        assert!(
            !polled.load(std::sync::atomic::Ordering::SeqCst),
            "a statement after the deadline is never started"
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
