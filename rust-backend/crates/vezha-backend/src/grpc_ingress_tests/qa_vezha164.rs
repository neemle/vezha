//! BERSERK QA 2 (independent), VEZHA-164 (one trial licence per customer) and the join and
//! reconnect flow of an owner who is deleted and restored (VEZHA-81 seen from the agent side).
//! Database tier, over the real Enrollment server. What the developers' tests did not do:
//!
//! * the join race that the old `a_join_races_the_minting...` test only exercised by luck: a
//!   winning join of the MAIN cluster against a join of ANOTHER cluster of the same owner, with
//!   no new code minted, so the main join really wins every round (the trial is minted once,
//!   whichever of the two is first, and has exactly one assignment);
//! * two DIFFERENT owners joining at the same moment each get their own trial (the rule is per
//!   customer, not per platform);
//! * an owner who is deleted: the join code and the reconnect code are refused exactly like a
//!   wrong code, nothing is spent or created, and after the owner is restored the SAME codes work
//!   and the trial is not minted a second time.

use super::*;

/// How many rounds of the races below (3 by default, like the other QA races).
fn rounds() -> usize {
    qa_rounds() * 5
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_main_join_and_a_join_of_another_cluster_of_one_owner_mint_one_trial_with_one_assignment()
{
    let world = World::create().await;
    let main = world.id("c_main");
    let other = world.id("c_other");
    let owner = world.id("owner");
    let a = replica_on_own_pool(&world, "qa164-a", None).await;
    let b = replica_on_own_pool(&world, "qa164-b", None).await;
    let trials =
        format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial");
    let trial_assignments = format!(
        "SELECT count(*) FROM server_license_assignments a JOIN licenses l ON l.id = a.license_id \
         WHERE l.customer_id = '{owner}' AND l.is_trial"
    );
    let mut main_held = 0;
    let mut other_held = 0;
    for round in 0..rounds() {
        world.seed_join_otp("c_main", "222222", FUTURE).await;
        world.seed_join_otp("c_other", "444444", FUTURE).await;
        world.forget_trials().await;
        let before_main = probe(&world, main, owner).await;
        let before_other = probe(&world, other, owner).await;
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let join_main = {
            let (client, barrier) = (a.client().await, barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                client.join_with_otp(join_request(main, "222222")).await
            })
        };
        let join_other = {
            let (client, barrier) = (b.client().await, barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                client.join_with_otp(join_request(other, "444444")).await
            })
        };
        within("main join", LOADED_STEP, join_main)
            .await
            .expect("task")
            .unwrap_or_else(|e| panic!("round {round}: the main join: {e:?}"));
        within("other join", LOADED_STEP, join_other)
            .await
            .expect("task")
            .unwrap_or_else(|e| panic!("round {round}: the other join: {e:?}"));
        let after_main = probe(&world, main, owner).await;
        let after_other = probe(&world, other, owner).await;
        assert_eq!(after_main.servers - before_main.servers, 1, "round {round}");
        assert_eq!(
            after_other.servers - before_other.servers,
            1,
            "round {round}"
        );
        // the licences and trials are the OWNER's: counted once
        assert_eq!(
            world.count(&trials).await,
            1,
            "round {round}: one trial of the owner"
        );
        assert_eq!(
            after_main.licences - before_main.licences,
            1,
            "round {round}: one new licence, not one per join"
        );
        assert_eq!(
            world.count(&trial_assignments).await,
            1,
            "round {round}: one assignment"
        );
        // exactly one of the two clusters' servers got the assignment
        let held_main = after_main.assignments - before_main.assignments;
        let held_other = after_other.assignments - before_other.assignments;
        assert_eq!(
            held_main + held_other,
            1,
            "round {round}: ({held_main}, {held_other})"
        );
        main_held += held_main;
        other_held += held_other;
        assert_eq!(
            join_orphans(&world, main, owner).await.1,
            0,
            "round {round}: no licence without an assignment"
        );
    }
    // not a result, a note for the reader of a failure: which join was first over the rounds
    eprintln!("qa164 race: main held the trial {main_held} times, the other cluster {other_held}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_owners_joining_at_the_same_moment_each_get_their_own_trial() {
    let world = World::create().await;
    let (main, ignore) = (world.id("c_main"), world.id("c_ignore"));
    let (owner_a, owner_b) = (world.id("owner"), world.id("owner_ignore"));
    let a = replica_on_own_pool(&world, "qa164-two-a", None).await;
    let b = replica_on_own_pool(&world, "qa164-two-b", None).await;
    for round in 0..rounds() {
        world.seed_join_otp("c_main", "222222", FUTURE).await;
        world.seed_join_otp("c_ignore", "888888", FUTURE).await;
        world.forget_trials().await;
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let join_a = {
            let (client, barrier) = (a.client().await, barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                client.join_with_otp(join_request(main, "222222")).await
            })
        };
        let join_b = {
            let (client, barrier) = (b.client().await, barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                client.join_with_otp(join_request(ignore, "888888")).await
            })
        };
        within("join a", LOADED_STEP, join_a)
            .await
            .expect("task")
            .unwrap_or_else(|e| panic!("round {round}: owner a: {e:?}"));
        within("join b", LOADED_STEP, join_b)
            .await
            .expect("task")
            .unwrap_or_else(|e| panic!("round {round}: owner b: {e:?}"));
        for (who, owner) in [("a", owner_a), ("b", owner_b)] {
            assert_eq!(
                world
                    .count(&format!(
                        "SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial"
                    ))
                    .await,
                1,
                "round {round}: owner {who} has exactly one trial"
            );
            assert_eq!(
                world
                    .count(&format!(
                        "SELECT count(*) FROM server_license_assignments a \
                         JOIN licenses l ON l.id = a.license_id \
                         WHERE l.customer_id = '{owner}' AND l.is_trial"
                    ))
                    .await,
                1,
                "round {round}: and it is assigned once ({who})"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_codes_of_a_deleted_owner_are_refused_like_wrong_ones_and_work_again_when_restored() {
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    // a live server (it takes the owner's trial), a reconnect code of it and a join code
    let server = join_fresh_server(&world, &client, "111111").await;
    let reconnect_code = world.http_reconnect_otp("c_main", server).await;
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let trials =
        format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial");
    assert_eq!(
        world.count(&trials).await,
        1,
        "the first join minted the trial"
    );
    // what a wrong code answers, for the comparison (no oracle for the owner's standing)
    let wrong_join = client
        .join_with_otp(join_request(main, "999999"))
        .await
        .expect_err("a wrong join code");
    let wrong_reconnect = client
        .reconnect_with_otp(reconnect_request(server, "999999"))
        .await
        .expect_err("a wrong reconnect code");

    world
        .exec(&format!(
            "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner}'"
        ))
        .await;
    let before = probe(&world, main, owner).await;
    let join = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the owner is deleted");
    assert_eq!(
        status_text(&join),
        status_text(&wrong_join),
        "the join refusal"
    );
    let reconnect = client
        .reconnect_with_otp(reconnect_request(server, &reconnect_code))
        .await
        .expect_err("the owner is deleted");
    assert_eq!(
        status_text(&reconnect),
        status_text(&wrong_reconnect),
        "the reconnect refusal"
    );
    let after = probe(&world, main, owner).await;
    assert!(after == before, "a refused call created or spent nothing");
    assert_eq!(after.join_otps, 1, "the join code is still stored");
    assert_eq!(
        after.reconnect_otps, 1,
        "the reconnect code is still stored"
    );

    // restored: the same codes work, and the trial is not minted a second time
    world
        .exec(&format!(
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner}'"
        ))
        .await;
    let joined = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .unwrap_or_else(|e| panic!("the restored owner's code: {e:?}"));
    client
        .reconnect_with_otp(reconnect_request(server, &reconnect_code))
        .await
        .unwrap_or_else(|e| panic!("the restored owner's reconnect: {e:?}"));
    let restored = probe(&world, main, owner).await;
    assert_eq!(
        restored.servers - before.servers,
        1,
        "the joined server exists"
    );
    assert_eq!(restored.licences, before.licences, "no second trial");
    assert_eq!(world.count(&trials).await, 1);
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_license_assignments WHERE server_id = '{}'",
                joined.server_id
            ))
            .await,
        0,
        "the later server is unlicensed until an admin issues a licence"
    );
}
