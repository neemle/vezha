//! BERSERK RUN 1, STAGE 2, group 2, VEZHA-164: the join tests the run owed (database tier, over
//! the real Enrollment server):
//!
//! * an owner whose trial was minted BEFORE `is_trial` existed (unmarked) can still get one more,
//!   marked, and then none (the documented hole of the decision);
//! * the legacy-column variant of the redeem statement (`full_columns = false`) mints at most one
//!   trial per customer too;
//! * the statement alone (no unique index: the start-up script downgrades its failure to a
//!   warning) still mints one trial, and the start-up script restores the index and keeps going
//!   when two marked trials of one customer already exist.

use super::*;

const NEW_TRIAL: &str = "INSERT INTO licenses \
    (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, is_trial)";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_owner_with_an_old_unmarked_trial_gets_one_more_marked_trial_and_then_none() {
    // VEZHA-164 debt "old-trial path untested". A trial minted before the column existed has the
    // same fields as an admin's licence and stays unmarked (no rule tells them apart), so the
    // owner's first join after the change still mints ONE marked trial; the next ones mint none.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    let cluster = "c_reject";
    world
        .exec(&format!(
            "{NEW_TRIAL} VALUES ('{}', '{owner}', 'Total', CURRENT_DATE - 100, 1, CURRENT_DATE - 70, '{owner}', FALSE)",
            Uuid::new_v4()
        ))
        .await;
    let marked =
        format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial");
    let all = format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}'");
    assert_eq!(world.count(&marked).await, 0, "the old trial is unmarked");
    let licences_before = world.count(&all).await;
    for (round, otp) in [(1, "333333"), (2, "444444"), (3, "555555")] {
        world.seed_join_otp(cluster, otp, FUTURE).await;
        client
            .join_with_otp(join_request(world.id(cluster), otp))
            .await
            .unwrap_or_else(|e| panic!("join {round}: {e}"));
        assert_eq!(
            world.count(&all).await - licences_before,
            1,
            "round {round}: one more licence after the first join, none after"
        );
        assert_eq!(
            world.count(&marked).await,
            1,
            "round {round}: exactly one marked trial"
        );
    }
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND NOT is_trial AND end_date < CURRENT_DATE"
            ))
            .await,
        1,
        "the old unmarked licence is untouched"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_column_variant_mints_at_most_one_trial_per_customer() {
    // VEZHA-164 debt "legacy-column fallback (full_columns = false) has no trial-specific test":
    // on a `servers` table without the columns of the full statement the first join of a customer
    // gets the trial and the second gets a server only.
    let world = World::create().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world
        .exec(
            "ALTER TABLE servers DROP COLUMN hostname, DROP COLUMN os, DROP COLUMN pinned_ip, \
             DROP COLUMN platform_paused, DROP COLUMN ingest_mode",
        )
        .await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let trials =
        format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial");
    for (round, otp, expected) in [(1, "222222", (1, 1, 1, 0)), (2, "333333", (1, 0, 0, 0))] {
        world.seed_join_otp("c_main", otp, FUTURE).await;
        let before = probe(&world, main, owner).await;
        client
            .join_with_otp(join_request(main, otp))
            .await
            .unwrap_or_else(|e| panic!("legacy join {round}: {e}"));
        let after = probe(&world, main, owner).await;
        assert_eq!(
            (
                after.servers - before.servers,
                after.licences - before.licences,
                after.assignments - before.assignments,
                after.join_otps
            ),
            expected,
            "legacy join {round}: (servers, licences, assignments, codes left)"
        );
        assert_eq!(world.count(&trials).await, 1, "round {round}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_the_unique_index_the_statement_alone_mints_one_trial_and_the_startup_restores_the_index()
 {
    // VEZHA-164: the index is the BACKSTOP of the statement's NOT EXISTS, and the start-up script
    // downgrades a failure to build it to a warning. Without the index two sequential joins of
    // one customer still mint one trial (the statement alone); running the script again builds
    // the index and keeps the rows.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    let cluster = "c_reject";
    let index = "SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_licenses_one_trial_per_customer' \
                 AND indexdef LIKE '%UNIQUE%' AND indexdef LIKE '%(customer_id)%' AND indexdef LIKE '%WHERE is_trial%'";
    assert_eq!(
        world.count(index).await,
        1,
        "the schema builds the partial unique index"
    );
    world
        .exec("DROP INDEX idx_licenses_one_trial_per_customer")
        .await;
    assert_eq!(world.count(index).await, 0);
    let trials =
        format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial");
    for (round, otp) in [(1, "333333"), (2, "444444")] {
        world.seed_join_otp(cluster, otp, FUTURE).await;
        client
            .join_with_otp(join_request(world.id(cluster), otp))
            .await
            .unwrap_or_else(|e| panic!("join {round}: {e}"));
        assert_eq!(
            world.count(&trials).await,
            1,
            "round {round}: one trial, with no index to say so"
        );
    }
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    assert_eq!(
        world.count(index).await,
        1,
        "the start-up script builds it again"
    );
    assert_eq!(world.count(&trials).await, 1, "and keeps the trial");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_startup_script_survives_two_marked_trials_of_one_customer_and_the_join_adds_none() {
    // VEZHA-164 debt "the index fallback warning unmeasured": when two marked trials of one
    // customer already exist (a startup race, or a hand edit) the index cannot be built; the
    // script finishes (the EXCEPTION branch), no row changes and the index stays absent; the
    // join statement then still mints no third trial through its NOT EXISTS.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    let cluster = "c_reject";
    world
        .exec("DROP INDEX idx_licenses_one_trial_per_customer")
        .await;
    for _ in 0..2 {
        world
            .exec(&format!(
                "{NEW_TRIAL} VALUES ('{}', '{owner}', 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, '{owner}', TRUE)",
                Uuid::new_v4()
            ))
            .await;
    }
    let trials =
        format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial");
    assert_eq!(world.count(&trials).await, 2);
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    assert_eq!(
        world
            .count("SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_licenses_one_trial_per_customer'")
            .await,
        0,
        "the index could not be built and the script went on"
    );
    assert_eq!(world.count(&trials).await, 2, "no row was changed");
    world.seed_join_otp(cluster, "333333", FUTURE).await;
    client
        .join_with_otp(join_request(world.id(cluster), "333333"))
        .await
        .expect("a join on a database whose index could not be built");
    assert_eq!(
        world.count(&trials).await,
        2,
        "the statement's own NOT EXISTS mints no third trial"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_startup_that_could_not_build_the_trial_index_logs_an_error_and_a_full_one_says_nothing()
{
    // BERSERK fix batch 1 (VEZHA-164 TL): the schema block downgrades a failure to build the
    // index to a database WARNING nobody reads. After the script the start-up checks pg_indexes
    // and logs an ERROR (never fails) when the index is still absent; with the index there, no
    // error. The failure here is the one the block's `unique_violation` arm names: a customer
    // that already holds two marked trials.
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let errors = || {
        logs.text()
            .lines()
            .filter(|l| {
                l.contains("ERROR")
                    && l.contains("idx_licenses_one_trial_per_customer is ABSENT after")
            })
            .count()
    };
    let world = World::create().await;
    let owner = world.id("owner_reject");
    // the schema built the index: nothing absent, nothing logged
    let before = errors();
    assert!(!crate::report_missing_trial_index(&world.db).await);
    assert_eq!(errors(), before, "the index exists: no error");

    world
        .exec("DROP INDEX idx_licenses_one_trial_per_customer")
        .await;
    for _ in 0..2 {
        world
            .exec(&format!(
                "{NEW_TRIAL} VALUES ('{}', '{owner}', 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, '{owner}', TRUE)",
                Uuid::new_v4()
            ))
            .await;
    }
    world.exec(crate::BUSINESS_SCHEMA_SQL).await; // does not fail: the block warns
    assert!(
        crate::report_missing_trial_index(&world.db).await,
        "the index could not be built: reported absent"
    );
    assert!(
        errors() > before,
        "an ERROR line names the absent index: {}",
        logs.text()
    );

    // the duplicates are removed, the next start-up builds the index: no further error
    world
        .exec(&format!(
            "DELETE FROM licenses WHERE customer_id = '{owner}' AND is_trial"
        ))
        .await;
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    let after_first = errors();
    assert!(!crate::report_missing_trial_index(&world.db).await);
    assert_eq!(errors(), after_first, "the index is back: no new error");
}

// ---- VEZHA-33 D3: the owner's trial lock of the join (QA note N9 of the S1 completion) ------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_join_waits_for_the_owners_trial_lock_and_then_sees_the_trial_committed_meanwhile() {
    // VEZHA-33 D3: the statement of the join runs in a transaction that first takes the owner's
    // trial lock (`vezha:license-trial:<owner>`), so its snapshot is taken AFTER a join that is
    // running committed. The unique index is dropped here, so that nothing but the lock can stop a
    // second trial: another session holds the lock and an UNCOMMITTED trial of the owner (what a
    // join that is running holds); the join must be seen waiting for exactly that lock, must have
    // written nothing while it waits, and, once the trial is committed, must enrol WITHOUT minting
    // a second one. A join that did not wait would not see the uncommitted trial and, with no index
    // to meet it, would mint one more.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    world
        .exec("DROP INDEX idx_licenses_one_trial_per_customer")
        .await;
    world.seed_join_otp("c_reject", "333333", FUTURE).await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let holder = connect_postgres(&url, "trial-lock-holder")
        .await
        .expect("a holder connection");
    holder.batch_execute("BEGIN").await.expect("begin");
    holder
        .execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&format!("vezha:license-trial:{owner}")],
        )
        .await
        .expect("hold the owner's trial lock");
    holder
        .batch_execute(&format!(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, is_trial)
               VALUES (gen_random_uuid(), '{owner}', 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, '{owner}', TRUE)"
        ))
        .await
        .expect("an uncommitted trial");
    let servers_of_owner = format!(
        "SELECT count(*) FROM servers s JOIN clusters c ON c.id = s.cluster_id WHERE c.owner_id = '{owner}'"
    );
    let servers_before = world.count(&servers_of_owner).await;
    let cluster = world.id("c_reject");
    let join = tokio::spawn({
        let client = client.clone();
        async move { client.join_with_otp(join_request(cluster, "333333")).await }
    });
    let probe = connect_postgres(&url, "trial-lock-probe")
        .await
        .expect("a probe connection");
    crate::pg_test_harness::wait_for_a_queued_statement(&probe, "SELECT pg_advisory_xact_lock(")
        .await
        .expect("the join must wait for the owner's trial lock");
    assert!(!join.is_finished(), "the join waits for the lock");
    assert_eq!(
        world.count(&servers_of_owner).await,
        servers_before,
        "nothing is written while the lock is held"
    );
    assert_eq!(
        world
            .count("SELECT count(*) FROM cluster_join_otps WHERE otp = '333333'")
            .await,
        1,
        "the code is not spent while the join waits"
    );
    holder.batch_execute("COMMIT").await.expect("commit");
    let response = join
        .await
        .expect("the join task")
        .expect("the join does not fail");
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial"
            ))
            .await,
        1,
        "one trial: the one that was committed first"
    );
    assert_eq!(world.count(&servers_of_owner).await, servers_before + 1);
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_license_assignments WHERE server_id = '{}'",
                response.server_id
            ))
            .await,
        0,
        "the server joined without a trial"
    );
    assert_eq!(
        world
            .count("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())")
            .await,
        0,
        "no advisory lock outlives the join"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_first_joins_of_one_customer_mint_one_trial_even_without_the_unique_index() {
    // The timing twin of the test above and of `parallel_first_joins_of_one_customer_mint_exactly_one_trial`:
    // eight clusters of one customer joined at the same moment through four replicas, the unique
    // index dropped. The owner's trial lock is the only thing that makes the second statement see
    // the first one's trial.
    let world = World::create().await;
    let owner = world.id("owner_geo2");
    world
        .exec("DROP INDEX idx_licenses_one_trial_per_customer")
        .await;
    let mut replicas = Vec::new();
    for n in 0..4 {
        replicas.push(replica_on_own_pool(&world, &format!("trial-lock-replica-{n}"), None).await);
    }
    for round in 0..3 {
        world
            .exec(&format!(
                "DELETE FROM licenses WHERE customer_id = '{owner}' AND is_trial;
                 DELETE FROM clusters WHERE name LIKE 'race-%'"
            ))
            .await;
        let mut clusters = Vec::new();
        for n in 0..8 {
            let cluster = Uuid::new_v4();
            world
                .exec(&format!(
                    "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'race-{n}', 300);
                     INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '777777', {FUTURE});
                     INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('cluster_join', '{cluster}', '777777', {FUTURE});"
                ))
                .await;
            clusters.push(cluster);
        }
        let mut racers = Vec::new();
        for (n, cluster) in clusters.iter().copied().enumerate() {
            let client = replicas[n % 4].client().await;
            racers.push(tokio::spawn(async move {
                client.join_with_otp(join_request(cluster, "777777")).await
            }));
        }
        let results = join_with_progress("a trial racer", racers, NO_PROGRESS, PROGRESS_CAP).await;
        assert_eq!(results.len(), 8, "round {round}");
        for result in &results {
            assert!(result.is_ok(), "round {round}: a join failed: {result:?}");
        }
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial"
                ))
                .await,
            1,
            "round {round}: eight parallel first joins mint one trial with no index to say so"
        );
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM servers s JOIN clusters c ON c.id = s.cluster_id WHERE c.owner_id = '{owner}' AND c.name LIKE 'race-%'"
                ))
                .await,
            8,
            "round {round}: all eight servers exist"
        );
    }
}

#[test]
fn the_join_statement_runs_in_one_transaction_that_takes_the_owners_trial_lock_first() {
    let source = crate::source_corpus::GRPC_MODES;
    let redeem = {
        let start = source
            .find("async fn redeem_join_otp(")
            .expect("redeem_join_otp");
        let rest = &source[start..];
        &rest[..rest.find("\n}\n").expect("its end")]
    };
    assert_eq!(redeem.matches(".begin()").count(), 1, "{redeem}");
    assert_eq!(redeem.matches(".commit()").count(), 1, "{redeem}");
    assert!(
        redeem.find(".begin()").unwrap() < redeem.find("redeem_join_in(").unwrap(),
        "the transaction begins before the steps"
    );
    let steps = {
        let start = source
            .find("async fn redeem_join_in(")
            .expect("redeem_join_in");
        let rest = &source[start..];
        &rest[..rest.find("\n}\n").expect("its end")]
    };
    assert!(
        steps.find("JOIN_TRIAL_LOCK_SQL").unwrap()
            < steps.find("redeem_join_otp_sql(true)").unwrap(),
        "the owner's lock is taken before the statement: {steps}"
    );
    assert!(
        steps.contains("savepoint(") && steps.contains("is_undefined_column(&err)"),
        "the full-column attempt runs in a savepoint so the legacy variant can follow it"
    );
    assert!(source.contains("hashtextextended('vezha:license-trial:' || $1::uuid::text, 0))"));
    assert!(source.contains("const JOIN_TRIAL_LOCK_SQL: &str = \"SELECT pg_advisory_xact_lock(\\"));
}
