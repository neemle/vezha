//! VEZHA-29 S-RAW-11b QA: the client-side bound of the acceptance UNIT of the accounts port. Database tier (`#[ignore]`d: it needs
//! `VEZHA_TEST_DATABASE_URL`).
//!
//! The developer's tests (and the QA's black-hole tests of the backend) open the hole before the call, so the first statement of the call
//! meets it; the acceptance is two calls (a first read on the account pool and, when something is pending, a unit on the favourites pool),
//! and the bound of the SECOND had no test: a mutant that removed `within_statement_bound` from the unit survived the whole tier. Here the
//! hole opens when the unit's first write (the insert of the membership) is about to be sent: the first read has been answered, the unit
//! has begun, and its statement is swallowed. The call must end at its bound as an error and leave nothing behind.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::accounts_db::RealAccountFixture;
use common::fault::FaultyPostgres;
use common::favorites_db::FavoritesDb;
use vezha_adapter_postgres::{PgAccounts, PgPool};
use vezha_application::accounts::Accounts;
use vezha_application::testing::{AccountFixture, AccountSpec};

async fn jump(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

async fn poll_until(what: &str, mut condition: impl FnMut() -> bool) {
    let net = Instant::now() + Duration::from_secs(15);
    while !condition() {
        assert!(Instant::now() < net, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_the_acceptance_unit_into_a_black_hole_ends_at_its_bound_and_leaves_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fx = RealAccountFixture::connect(db.url()).await;
    let email = "unit-hole@qb.test";
    let user = fx.account(AccountSpec::live(email)).await;
    let cluster = fx.cluster().await;
    fx.invite(cluster, email, "Admin").await;

    let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let mut config = common::config(endpoint.url(), 2);
    config.reconnect_backoff = Duration::ZERO;
    let (read, write) = (
        PgPool::build(&config).expect("read pool"),
        PgPool::build(&config).expect("write pool"),
    );
    let bound = write.statement_bound();
    let accounts = Arc::new(PgAccounts::new(read.clone(), write.clone()));
    // warm both pools (a connection handed out a moment ago skips the verifying round trip, so the unit's first statements are the call's)
    accounts
        .by_id(uuid::Uuid::new_v4())
        .await
        .expect("warm the read pool");
    accounts
        .legacy_by_email("warm@qb.test")
        .await
        .expect("warm the write pool");

    // the hole opens when the membership insert of the unit is about to be sent
    let on_match = {
        let endpoint = endpoint.clone();
        move || endpoint.blackhole()
    };
    endpoint.tap_statement(&["cluster_members"], on_match);

    let finished = Arc::new(AtomicBool::new(false));
    let outcome: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let call = {
        let (accounts, finished, outcome) = (accounts.clone(), finished.clone(), outcome.clone());
        let email = email.to_string();
        async move {
            let result = accounts.accept_invitations(user, &email).await;
            *outcome.lock().unwrap() = Some(match result {
                Ok(granted) => format!("ANSWERED {}", granted.len()),
                Err(failure) => format!("error, sqlstate {:?}", failure.sqlstate),
            });
            finished.store(true, Ordering::SeqCst);
        }
    };
    let driver = async {
        poll_until("the unit's statement to be swallowed", || {
            endpoint.swallowed() >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "a unit that is not answered waits for its bound"
        );
        jump(bound - Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !finished.load(Ordering::SeqCst),
            "a second before the bound the unit still waits"
        );
        jump(Duration::from_secs(2)).await;
        poll_until("the unit to end at its bound, the hole still up", || {
            finished.load(Ordering::SeqCst)
        })
        .await;
    };
    tokio::join!(call, driver);
    let outcome = outcome.lock().unwrap().clone().expect("an outcome");
    assert!(
        outcome.starts_with("error"),
        "a unit cut at its bound is an error, never an answer: {outcome}"
    );
    assert_eq!(
        write.stats().size,
        0,
        "the connection of a unit that was cut is thrown away"
    );
    // nothing was committed: the invitation is still pending and no membership exists
    assert!(
        fx.roles_of(user).await.is_empty(),
        "a membership leaked from a cut unit"
    );
    assert_eq!(
        fx.pending_of(email).await.len(),
        1,
        "the invitation was consumed by a cut unit"
    );
}
