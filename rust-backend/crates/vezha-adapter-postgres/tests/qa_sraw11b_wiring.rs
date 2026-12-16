//! VEZHA-29 S-RAW-11b QA: which POOL each call of the two ports runs on, as `PgRepositories` wires them (the repository set a process
//! builds), counted by the pools' own statement counters. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! `accounts_legacy_pool.rs` builds `PgAccounts` by hand over two pools, so a wrong wiring in `PgRepositories::new` (the lookups on the
//! favourites pool, the writes or the legacy read on the account pool, the licence units on the account pool) passed every test of the
//! slice: three mutants of the one line survived the tier. The rule (the bulkhead of PG2b): the lookups on the ACCOUNT pool and nowhere
//! else; the provisioning, the admin flag, the acceptance unit, the legacy read and every licence call on the FAVOURITES pool; nothing of
//! either port on the DIRECTORY pool.
mod common;

use common::NEEDS_DATABASE;
use common::accounts_db::RealAccountFixture;
use common::favorites_db::FavoritesDb;
use common::licences_db::RealLicenceFixture;
use uuid::Uuid;
use vezha_adapter_postgres::PgRepositories;
use vezha_application::accounts::Accounts;
use vezha_application::licences::Licences;
use vezha_application::testing::{
    AccountFixture, AccountSpec, LicenceFixture, LifecycleLicenceSpec,
};
use vezha_domain::entities::User;

fn user(email: &str) -> User {
    User {
        id: Uuid::new_v4(),
        email: email.to_string(),
        password: "oidc:x".into(),
        name: "N".into(),
        is_admin: false,
        created_at: vezha_domain::datetime::from_unix(1_798_761_600, 0).expect("an instant"),
        license_level: "Total".into(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".into(),
        blocked_at: None,
        deleted_at: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_the_repository_set_runs_each_call_on_the_pool_of_its_class() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (directory, favourites, account) = (db.pool(2), db.pool(2), db.pool(2));
    let repositories = PgRepositories::new(directory.clone(), favourites.clone(), account.clone());
    let counts = |pool: &vezha_adapter_postgres::PgPool| pool.activity().counts();
    let acc_fx = RealAccountFixture::connect(db.url()).await;
    let lic_fx = RealLicenceFixture::connect(db.url()).await;
    let existing = acc_fx.account(AccountSpec::live("wired@qb.test")).await;
    let customer = lic_fx.account().await;
    let licence = lic_fx
        .licence(LifecycleLicenceSpec::in_force(customer))
        .await;

    // (name, which pool it must run on: 'a' account, 'f' favourites) and the call
    let (d0, f0, a0) = (counts(&directory), counts(&favourites), counts(&account));
    repositories
        .accounts
        .by_email("wired@qb.test")
        .await
        .expect("by_email");
    repositories.accounts.by_id(existing).await.expect("by_id");
    let (d1, f1, a1) = (counts(&directory), counts(&favourites), counts(&account));
    assert!(
        a1.since(a0).statements >= 2,
        "the lookups run on the ACCOUNT pool"
    );
    assert_eq!(
        f1.since(f0).statements,
        0,
        "a lookup put a statement on the favourites pool"
    );
    assert_eq!(
        d1.since(d0).statements,
        0,
        "a lookup put a statement on the directory pool"
    );

    // the first read of the acceptance (nothing is pending) is a lookup of the account pool
    repositories
        .accounts
        .accept_invitations(existing, "wired@qb.test")
        .await
        .expect("accept");
    let a_accept = counts(&account);
    assert!(
        a_accept.since(a1).statements >= 1,
        "the first read of the acceptance runs on the ACCOUNT pool"
    );
    repositories
        .accounts
        .set_admin_flag(existing, true)
        .await
        .expect("flag");
    repositories
        .accounts
        .provision(&user("wired2@qb.test"))
        .await
        .expect("provision");
    repositories
        .accounts
        .legacy_by_email("nobody@qb.test")
        .await
        .expect("legacy");
    let (d2, f2, a2) = (counts(&directory), counts(&favourites), counts(&account));
    assert!(
        f2.since(f1).statements >= 3,
        "the writes and the legacy read run on the FAVOURITES pool"
    );
    assert_eq!(
        a2.since(a_accept).statements,
        0,
        "a write or the legacy read put statements on the account pool"
    );
    assert_eq!(
        d2.since(d1).statements,
        0,
        "the accounts port put a statement on the directory pool"
    );

    repositories
        .licences
        .pause(licence, "wired")
        .await
        .expect("pause");
    repositories
        .licences
        .assignments(Uuid::new_v4())
        .await
        .expect("assignments");
    repositories
        .licences
        .cancellation_state(licence)
        .await
        .expect("cancellation_state");
    let (d3, f3, a3) = (counts(&directory), counts(&favourites), counts(&account));
    assert!(
        f3.since(f2).statements >= 3,
        "every licence call runs on the FAVOURITES pool"
    );
    assert_eq!(
        a3.since(a2).statements,
        0,
        "a licence call put a statement on the account pool"
    );
    assert_eq!(
        d3.since(d2).statements,
        0,
        "a licence call put a statement on the directory pool"
    );
}
