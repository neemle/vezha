//! VEZHA-29 S-RAW-11b (the findings of the S-RAW-11 QA that are code): the tests of what changed.
//!
//! * F-8: the accounts and licences adapters hold every call to the client-side bound of a statement, as the audit class does since
//!   S-RAW-13c (`within_statement_bound`): a statement into a network black hole inside the verify window of its connection used to wait for
//!   the kernel's guard (30 s) or, behind a proxy that does not trigger it, for ever. A lookup is cut at the pool's statement bound and a
//!   licence unit (several statements) at twice that; the cut call is `Unanswered`, its connection is thrown away and never reused, and
//!   nothing is retried. The database tier runs the REAL calls through the repository's fault endpoint on the production configuration of
//!   the classes, moving the clock instead of waiting for it.
//! * F-1: the figures of the account class and of the favourites class the legacy read moved between are pinned in `sraw13b_tests` and
//!   `sraw13d_tests` (the budget); the placement of the read itself is `accounts_legacy_pool.rs` of the adapter.
//!
//! Nothing here asserts a wall-clock threshold: the clock is paused or moved, and every real wait is the net of a loop that ends on a
//! condition.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_adapter_postgres::{PgAccounts, PgLicences, PgPool};
use vezha_application::accounts::Accounts;
use vezha_application::licences::{Licences, PauseOutcome, Step};

use crate::bootstrap::config::{account_pool_config, favorites_pool_config};
use crate::db_fault_harness::FaultyPostgres;
use crate::pg_test_harness::TestDb;

/// Moves the clock forward without waiting for it (the pool's checks that count real time are not moved).
async fn jump(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

/// Polls `condition` until it holds; the real wait is a net (10 s) around a loop that ends on the condition, not a threshold.
async fn poll_until(what: &str, mut condition: impl FnMut() -> bool) {
    let net = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < net, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The two pools the ports are built over, on the production configuration of their classes, behind the fault endpoint (the 3 s hold-off of
/// a failed connect is production's; the fault harnesses remove it, as `http_harness` does for every pool).
fn pools(url: &str) -> (PgPool, PgPool) {
    let mut account = account_pool_config(url, 10).expect("the account class");
    account.reconnect_backoff = Duration::ZERO;
    let mut favourites = favorites_pool_config(url, 10).expect("the favourites class");
    favourites.reconnect_backoff = Duration::ZERO;
    (
        PgPool::build(&account).expect("the account pool"),
        PgPool::build(&favourites).expect("the favourites pool"),
    )
}

/// F-8: the lookup of every request, issued within the verify window of its connection into a black hole, ends at the statement bound by
/// itself (the hole stays up), is the cause `Unanswered`, throws its connection away (the pool is empty) and is served by a NEW connection
/// once the network is back; it is never retried.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_lookup_into_a_black_hole_ends_at_the_client_bound_and_its_connection_is_never_reused()
{
    let db = TestDb::create().await.expect("a test database");
    let probe = crate::connect_postgres(db.url(), "sraw11b-probe")
        .await
        .expect("probe");
    probe
        .batch_execute(
            "INSERT INTO app_users (id, email, password, name) VALUES (gen_random_uuid(), 'hole@x.test', 'x', 'u')",
        )
        .await
        .expect("seed");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let (account, favourites) = pools(endpoint.url());
    let bound = account.statement_bound();
    let accounts = Arc::new(PgAccounts::new(account.clone(), favourites));
    // the warm lookup: the connection is open and was handed out a moment ago, inside the verify window of the class
    assert!(
        accounts
            .by_email("hole@x.test")
            .await
            .expect("warm")
            .is_some()
    );
    assert_eq!(account.stats().size, 1);

    endpoint.blackhole();
    let finished = Arc::new(AtomicBool::new(false));
    let answer: Arc<Mutex<Option<String>>> = Arc::default();
    let lookup = {
        let (accounts, finished, answer) = (accounts.clone(), finished.clone(), answer.clone());
        async move {
            let result = accounts.by_email("hole@x.test").await;
            *answer.lock().unwrap() = Some(match result {
                Ok(found) => format!("ANSWERED {}", found.is_some()),
                Err(error) => error.to_string(),
            });
            finished.store(true, Ordering::SeqCst);
        }
    };
    let driver = async {
        poll_until("the statement to be swallowed by the hole", || {
            endpoint.swallowed() >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "a lookup that is not answered waits for its bound"
        );
        jump(bound - Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "a second before the bound the lookup still waits: nothing ends it earlier than the ladder says"
        );
        jump(Duration::from_secs(2)).await;
        poll_until("the lookup to end at the bound, the hole still up", || {
            finished.load(Ordering::SeqCst)
        })
        .await;
    };
    tokio::join!(lookup, driver);
    let answer = answer.lock().unwrap().clone().expect("an answer");
    assert!(
        !answer.starts_with("ANSWERED") && answer.contains("lost under the statement"),
        "a lookup that was cut is an error (never `no such user`): {answer}"
    );
    assert_eq!(
        account.stats().size,
        0,
        "the connection of a call that was cut is thrown away, not given back"
    );

    // the network is back: the next lookup is served by a NEW connection (the swallowed one is dead for good)
    endpoint.restore();
    let accepted = endpoint.accepted();
    let served = tokio::time::timeout(Duration::from_secs(30), accounts.by_email("hole@x.test"))
        .await
        .expect("the pool must not wait on the connection that was cut")
        .expect("a lookup after the heal is served");
    assert!(served.is_some());
    assert_eq!(endpoint.accepted(), accepted + 1, "on a new connection");
}

/// F-8 for a UNIT of the licences port (several statements in one transaction): cut at twice the pool's statement bound, not before, as
/// `Unanswered`, reported at the unit's start (the statement it was waiting in is the first, `BEGIN`, in the usual case: a black hole is met
/// by the first statement after the quiet moment), its connection thrown away, and nothing retried.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_licence_unit_into_a_black_hole_ends_at_its_bound_and_its_connection_is_never_reused()
{
    let db = TestDb::create().await.expect("a test database");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let (_, favourites) = pools(endpoint.url());
    let bound = favourites.statement_bound() * 2;
    let licences = Arc::new(PgLicences::new(favourites.clone()));
    // the warm call: a read that opens the connection and hands it out a moment before the hole
    assert!(
        licences
            .cancellation_state(Uuid::new_v4())
            .await
            .expect("warm")
            .is_none()
    );
    assert_eq!(favourites.stats().size, 1);

    endpoint.blackhole();
    let finished = Arc::new(AtomicBool::new(false));
    let answer: Arc<Mutex<Option<String>>> = Arc::default();
    let unit = {
        let (licences, finished, answer) = (licences.clone(), finished.clone(), answer.clone());
        async move {
            let result = licences.pause(Uuid::new_v4(), "hole").await;
            *answer.lock().unwrap() = Some(match result {
                Ok(PauseOutcome::NotFound) => "ANSWERED not found".to_string(),
                Ok(_) => "ANSWERED".to_string(),
                Err(error) => {
                    assert_eq!(error.step, Step::Begin, "{error}");
                    error.to_string()
                }
            });
            finished.store(true, Ordering::SeqCst);
        }
    };
    let driver = async {
        poll_until("the statement to be swallowed by the hole", || {
            endpoint.swallowed() >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!finished.load(Ordering::SeqCst));
        jump(bound - Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "a second before the bound of the unit it still waits"
        );
        jump(Duration::from_secs(2)).await;
        poll_until("the unit to end at its bound, the hole still up", || {
            finished.load(Ordering::SeqCst)
        })
        .await;
    };
    tokio::join!(unit, driver);
    let answer = answer.lock().unwrap().clone().expect("an answer");
    assert!(
        !answer.starts_with("ANSWERED") && answer.contains("lost under the statement"),
        "a unit that was cut is an error, never a refusal or an answer: {answer}"
    );
    assert_eq!(
        favourites.stats().size,
        0,
        "the connection of a unit that was cut is thrown away, not given back"
    );
    endpoint.restore();
    let accepted = endpoint.accepted();
    tokio::time::timeout(
        Duration::from_secs(30),
        licences.cancellation_state(Uuid::new_v4()),
    )
    .await
    .expect("the pool must not wait on the connection that was cut")
    .expect("a read after the heal is served");
    assert_eq!(endpoint.accepted(), accepted + 1, "on a new connection");
}

/// F-6 (plain tier): every unit of the licences adapter is a `unit!` block, whose macro holds the ONE `conn.transaction` of the file, and the
/// macro notes the step a closure ended with BEFORE it returns it (the manager of diesel-async may replace the closure's error with the
/// ROLLBACK's). A unit written with a bare `conn.transaction` would lose its step again; this is the red of it. (The source scans of the
/// handlers count `unit!(conn, progress,` in a unit: `http_characterization_admin_tests`, `vezha82`, `vezha33_d3`, `clusters`.)
#[test]
fn the_licence_units_are_one_transaction_each_by_the_unit_macro() {
    let adapter = crate::source_corpus::squashed(include_str!(
        "../../vezha-adapter-postgres/src/licences.rs"
    ));
    assert_eq!(
        adapter
            .matches(".transaction::<$outcome,Abort<$outcome>")
            .count(),
        1,
        "the macro holds the only transaction of a UNIT (the list of assignments reads in a transaction of its own, which is not a unit)"
    );
    assert_eq!(
        adapter.matches(".transaction::<").count(),
        2,
        "the macro's and the snapshot of the assignment list: a third is a unit written without the macro"
    );
    assert_eq!(
        adapter.matches("unit!(conn,progress,").count(),
        7,
        "create, pause, unpause, cancel, delete, issue, assign"
    );
    let at = adapter.find("macro_rules!unit{").expect("the macro");
    let macro_text = &adapter[at..];
    let macro_text = &macro_text[..macro_text.find("}};}").expect("its end")];
    let begin = macro_text
        .find("progress.begin()")
        .expect("it notes the start");
    let note = macro_text
        .find("progress.note(&result)")
        .expect("it notes the result");
    let returned = macro_text.rfind("result").expect("it returns the result");
    assert!(
        begin < note && note < returned,
        "the step is noted before the result is returned"
    );
}
