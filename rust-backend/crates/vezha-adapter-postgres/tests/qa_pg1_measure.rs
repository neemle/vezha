//! VEZHA-35 PG1, acceptance item F3 of the PG0b QA: what the verified recycle (a `SELECT 1` when an idle connection is handed
//! out) costs a repository call, measured with the call the favourites routes make most (`cluster_owner`, one indexed
//! select), on a loopback server. The numbers go to rust-backend/TESTING.md (`## VEZHA-35 PG1`, F3); the assertions are loose
//! on purpose (they guard against an order-of-magnitude regression, not against a slow host).
//!
//! The decision that these numbers support: every caller class keeps `RecyclingMethod::Verified` (see TESTING.md). The cost of
//! the check is one round trip per checkout; on this host that is the difference between the two series below.
mod common;

use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;
use vezha_adapter_postgres::schema::clusters;
use vezha_application::ProcessFavorites;
use vezha_application::testing::FavoritesFixture;

const CALLS: u32 = 400;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_f3_the_cost_of_a_verified_checkout_for_a_repository_call() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let owner = fixture.user().await;
    let cluster = fixture.cluster(owner).await;
    let pool = db.pool(2);
    let repository = vezha_adapter_postgres::PgProcessFavorites::new(pool.clone());

    // a connection held for the whole series: the bare statement, no checkout
    let mut held = pool.get().await.unwrap();
    for _ in 0..50 {
        let _ = clusters::table
            .find(cluster)
            .select(clusters::owner_id)
            .first::<Uuid>(&mut *held)
            .await
            .unwrap();
    }
    let started = Instant::now();
    for _ in 0..CALLS {
        let found = clusters::table
            .find(cluster)
            .select(clusters::owner_id)
            .first::<Uuid>(&mut *held)
            .await
            .unwrap();
        assert_eq!(found, owner);
    }
    let bare_total = started.elapsed();
    drop(held);

    // the same statement through the repository: a checkout (verified) per call
    for _ in 0..50 {
        let _ = repository.cluster_owner(cluster).await.unwrap();
    }
    let started = Instant::now();
    for _ in 0..CALLS {
        assert_eq!(
            repository.cluster_owner(cluster).await.unwrap(),
            Some(owner)
        );
    }
    let port_total = started.elapsed();

    let per = |total: Duration| total.as_secs_f64() * 1e6 / f64::from(CALLS);
    let (bare_us, port_us) = (per(bare_total), per(port_total));
    eprintln!(
        "qa f3: bare statement {bare_us:.0} us, repository call (verified checkout + statement) {port_us:.0} us, \
         ratio {:.2}, the verification costs {:.0} us per call ({CALLS} calls each)",
        port_us / bare_us,
        port_us - bare_us
    );
    assert!(port_us < 20_000.0, "a repository call took {port_us:.0} us");
    assert!(
        port_us / bare_us < 6.0,
        "the checkout is a SELECT 1 and a statement's worth of work, not several: {port_us:.0} vs {bare_us:.0} us"
    );
}
