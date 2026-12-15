//! QA of VEZHA-233 (independent), found while classifying `vezha70::parallel_first_sign_ins_accept_once`
//! ("500 failed to upsert OIDC user" under load): the provisioning upsert of `ensure_oidc_user_db`
//!
//! ```sql
//! INSERT INTO app_users (id, email, ...) VALUES (...) ON CONFLICT (email) DO UPDATE SET name = ...
//! ```
//!
//! is NOT safe against two first requests of the same new person. `ON CONFLICT (email)` only arbitrates
//! the `email` unique index; the person's identity-provider id is the row's primary key (`id` = the token's
//! `sub`), so two statements that both passed the speculative check before either inserted collide on
//! `app_users_pkey`, a non-arbiter unique index, and the loser fails with SQLSTATE 23505 (a 500).
//! Before VEZHA-33 the process had one shared connection, so the statements were serialised by the
//! database session and the race could not happen inside one process; the pool of VEZHA-33 S1 runs them
//! in parallel, which a browser that fires several API calls with its first token does at once.
//!
//! The test makes the race likely with a barrier INSIDE the database: a `BEFORE INSERT` trigger
//! (row triggers run before the speculative-insertion check) waits on a shared advisory lock that the test
//! holds exclusively, so every parallel upsert is parked before its check, and all of them are released
//! together. This test FAILS on main (fc5eff39) and on `run8-e233`; it is a defect report, not a pin.

use axum::http::StatusCode;

use crate::characterization::{
    Env, TestDirs, assert_clean_environment, build_database_app, scalar,
};
use crate::http_characterization_clusters_tests::{SUITE, exec_sql};
use crate::http_harness::{TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_first_requests_of_one_new_person_all_succeed_even_when_their_upserts_start_together()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();

    // the holder: a session of its own that keeps the barrier closed
    let holder = crate::connect_postgres(&url, "qa-race-holder")
        .await
        .expect("connect the holder");
    exec_sql(
        &built,
        "CREATE FUNCTION qa_race_barrier() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_lock_shared(72330); PERFORM pg_advisory_unlock_shared(72330); RETURN NEW; END $$; \
         CREATE TRIGGER qa_race_barrier BEFORE INSERT ON app_users FOR EACH ROW \
         WHEN (NEW.email LIKE 'first.race.%@vezha.test') EXECUTE FUNCTION qa_race_barrier()",
    )
    .await;

    // eight rounds, a new person each: parked upserts that are released together collide about one time
    // in two (the check of each ran before either inserted), so eight rounds fail on a defective
    // statement with a probability above 99 %, and pass every time on a correct one
    for round in 0..8 {
        let email = format!("first.race.{round}@vezha.test");
        holder
            .batch_execute("SELECT pg_advisory_lock(72330)")
            .await
            .expect("take the barrier");
        let spec = TokenSpec::verified(&email);
        let requests = futures_util::future::join_all((0..4).map(|_| {
            let request = TestRequest::new("GET", "/api/clusters")
                .bearer(&built.app.stub.mint(&spec))
                .client_ip(&next_client_ip());
            built.app.fetch(request)
        }));
        // let go once all the upserts that CAN be parked are (bounded: 15 s).
        //
        // VEZHA-29 S-RAW-11 (701.1; the property, the statement under test and the four parallel requests are unchanged): the upsert is a
        // call of the accounts port now, on the FAVOURITES pool (the class whose writes may wait for a lock, `FAVORITES_POOL_MAX_SIZE`
        // connections), where it ran on the in-tree pool of ten. The barrier parks every upsert that HAS a connection, so with four
        // requests and two connections two are parked and two wait for a connection (the pool serves them when the first two are done, ms
        // after the barrier opens, well inside the acquire bound); the test waited for FOUR parked, which a pool of two can never show, and
        // then let go at the 15 s bound, with the two queued requests refused by the acquire bound long before. Two parked statements are the
        // race: they pass the speculative check together and collide on the primary key about one time in two, so eight rounds still fail
        // on a defective statement with a probability above 99 %, and the other two requests find the winner's row (the update arm).
        let parkable = crate::bootstrap::config::FAVORITES_POOL_MAX_SIZE as u32;
        let release = async {
            for _ in 0..300 {
                let parked = scalar(
                    &built,
                    "SELECT count(*)::text FROM pg_stat_activity \
                     WHERE wait_event_type = 'Lock' AND wait_event = 'advisory' AND datname = current_database()",
                )
                .await;
                if parked.parse::<u32>().unwrap_or(0) >= parkable {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            holder
                .batch_execute("SELECT pg_advisory_unlock(72330)")
                .await
                .expect("open the barrier");
        };
        let (answers, ()) = futures_util::future::join(requests, release).await;

        for answer in &answers {
            assert_eq!(
                answer.status,
                StatusCode::OK,
                "round {round}: a first request of a new person failed while others created the same person \
                 at once (unique violation on app_users_pkey, which ON CONFLICT (email) does not arbitrate): {}",
                answer.text()
            );
        }
        assert_eq!(
            scalar(
                &built,
                &format!("SELECT count(*)::text FROM app_users WHERE email = '{email}'")
            )
            .await,
            "1"
        );
    }
}
