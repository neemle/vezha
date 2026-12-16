//! VEZHA-29 S-RAW-11b QA: the pick of the acceptance. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! A deployment whose start could not create the unique index of `(cluster_id, lower(email))` (the baseline creates it best-effort and
//! warns, "duplicate pending invitations stay possible until the next start-up") holds two pending invitations of one e-mail to one
//! cluster. The old statement's `DISTINCT ON (cluster_id) .. ORDER BY CASE role` granted the HIGHEST role and consumed both; the pick is
//! made in Rust now, and no other test reaches it (the index is there in every test database: a mutant that granted the LOWEST role
//! survived the whole tier). The index is removed here, both orders of age are made, and both invitations of each cluster are consumed.
mod common;

use common::NEEDS_DATABASE;
use common::accounts_db::RealAccountFixture;
use common::favorites_db::FavoritesDb;
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgAccounts;
use vezha_application::accounts::Accounts;
use vezha_application::testing::{AccountFixture, AccountSpec};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_two_invitations_of_one_cluster_grant_the_highest_role_whichever_is_older() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute("DROP INDEX idx_cluster_invitations_cluster_email")
        .await
        .expect("the best-effort unique index is removed");
    let fx = RealAccountFixture::connect(db.url()).await;
    let store = PgAccounts::new(db.pool(2), db.pool(2));
    let email = "twice@qb.test";
    let user = fx.account(AccountSpec::live(email)).await;
    let (older_is_lower, older_is_higher) = (fx.cluster().await, fx.cluster().await);
    // the lower role is the OLDER invitation
    fx.invite(older_is_lower, email, "Viewer").await;
    fx.invite(older_is_lower, email, "Admin").await;
    // the higher role is the OLDER invitation
    fx.invite(older_is_higher, email, "Admin").await;
    fx.invite(older_is_higher, email, "Viewer").await;
    let granted = store.accept_invitations(user, email).await.expect("accept");
    let mut got: Vec<(Uuid, String)> = granted
        .into_iter()
        .map(|g| (g.cluster_id, g.role))
        .collect();
    got.sort();
    let mut want = vec![
        (older_is_lower, "Admin".to_string()),
        (older_is_higher, "Admin".to_string()),
    ];
    want.sort();
    assert_eq!(
        got, want,
        "the highest role of the invitations of a cluster is granted"
    );
    assert!(
        fx.pending_of(email).await.is_empty(),
        "both invitations of each cluster are consumed"
    );
    let stored = fx.roles_of(user).await;
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(|(_, role)| role == "Admin"));
}
