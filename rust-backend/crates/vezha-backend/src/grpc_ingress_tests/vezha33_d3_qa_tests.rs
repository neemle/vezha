//! VEZHA-33 wave B D3, independent QA: the join's trial lock (`vezha:license-trial:<owner>`).
//!
//! What the dev's tests leave open, covered here (database tier, over the real Enrollment server):
//!
//! * the joins of ONE owner in parallel, WITH the unique index and without it: one trial, every
//!   server exists, nobody fails; the wall time and the latency of each join are printed (to compare
//!   with the tree before D3: the joins of one owner are serialised now);
//! * a join that fails after the lock was taken (a planted failure on the trial's INSERT) leaves
//!   no lock, no open transaction, no server and the code unspent; the retry works;
//! * a join that is stopped by the lock's `lock_timeout` (another session holds the owner's lock
//!   for longer than 5 s) answers the database failure and not the answer of a wrong code, leaves
//!   the code usable and the lock free;
//! * a join whose caller goes away while it waits for the lock leaves no lock and no open
//!   transaction (no sleep: the wait is SEEN in `pg_stat_activity`, the clean-up is polled).

use std::time::{Duration, Instant};

use super::*;
use crate::tx_fault_harness::plant_failure;

const ADVISORY: &str = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
     AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
const IDLE_IN_TX: &str = "SELECT count(*) FROM pg_stat_activity \
     WHERE datname = current_database() AND state LIKE 'idle in transaction%' \
       AND pid <> pg_backend_pid()";

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let index = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[index.min(sorted.len() - 1)]
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_first_joins_of_one_owner_in_parallel_mint_one_trial_with_the_index_and_without() {
    let world = World::create().await;
    let owner = world.id("owner_geo2");
    let mut replicas = Vec::new();
    for n in 0..4 {
        replicas.push(replica_on_own_pool(&world, &format!("d3-qa-replica-{n}"), None).await);
    }
    for (variant, drop_index) in [("with the unique index", false), ("without it", true)] {
        if drop_index {
            world
                .exec("DROP INDEX idx_licenses_one_trial_per_customer")
                .await;
        }
        let mut latencies: Vec<Duration> = Vec::new();
        let mut walls: Vec<Duration> = Vec::new();
        for round in 0..5 {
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
            let started = Instant::now();
            let mut racers = Vec::new();
            for (n, cluster) in clusters.iter().copied().enumerate() {
                let client = replicas[n % 4].client().await;
                racers.push(tokio::spawn(async move {
                    let at = Instant::now();
                    let result = client.join_with_otp(join_request(cluster, "777777")).await;
                    (result, at.elapsed())
                }));
            }
            let results =
                join_with_progress("a trial racer", racers, NO_PROGRESS, PROGRESS_CAP).await;
            walls.push(started.elapsed());
            assert_eq!(results.len(), 8, "{variant}, round {round}");
            for (result, took) in &results {
                assert!(
                    result.is_ok(),
                    "{variant}, round {round}: a join failed: {result:?}"
                );
                latencies.push(*took);
            }
            assert_eq!(
                world
                    .count(&format!(
                        "SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial"
                    ))
                    .await,
                1,
                "{variant}, round {round}: one trial"
            );
            assert_eq!(
                world
                    .count(&format!(
                        "SELECT count(*) FROM servers s JOIN clusters c ON c.id = s.cluster_id \
                         WHERE c.owner_id = '{owner}' AND c.name LIKE 'race-%'"
                    ))
                    .await,
                8,
                "{variant}, round {round}: eight servers"
            );
            assert_eq!(
                world
                    .count(&format!(
                        "SELECT count(*) FROM server_license_assignments sla \
                         JOIN licenses l ON l.id = sla.license_id \
                         WHERE l.customer_id = '{owner}' AND l.is_trial"
                    ))
                    .await,
                1,
                "{variant}, round {round}: the trial is bound to one server"
            );
        }
        latencies.sort();
        walls.sort();
        eprintln!(
            "D3QA join timing, 8 parallel joins of one owner, {variant}: wall median {:?} max {:?}; \
             per join median {:?} p90 {:?} max {:?} ({} joins)",
            percentile(&walls, 0.5),
            walls.last().unwrap(),
            percentile(&latencies, 0.5),
            percentile(&latencies, 0.9),
            latencies.last().unwrap(),
            latencies.len()
        );
    }
    assert_eq!(world.count(ADVISORY).await, 0, "no advisory lock is left");
    assert_eq!(
        world.count(IDLE_IN_TX).await,
        0,
        "no open transaction is left"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_that_fails_after_the_owners_lock_leaves_no_lock_no_server_and_the_code_unspent() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    let cluster = world.id("c_reject");
    world.seed_join_otp("c_reject", "333333", FUTURE).await;
    let servers = format!(
        "SELECT count(*) FROM servers s JOIN clusters c ON c.id = s.cluster_id WHERE c.owner_id = '{owner}'"
    );
    let trials =
        format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial");
    let servers_before = world.count(&servers).await;
    let trials_before = world.count(&trials).await;
    let planted = plant_failure(&world.db, "licenses", "INSERT").await;
    let failed = client
        .join_with_otp(join_request(cluster, "333333"))
        .await
        .expect_err("the trial's INSERT fails, so does the join");
    assert_ne!(
        status_text(&failed),
        JOIN_REFUSAL,
        "a database failure is not the answer of a wrong code"
    );
    assert_eq!(world.count(&servers).await, servers_before, "no server");
    assert_eq!(world.count(&trials).await, trials_before, "no trial");
    assert_eq!(
        world
            .count("SELECT count(*) FROM cluster_join_otps WHERE otp = '333333'")
            .await,
        1,
        "the code is unspent"
    );
    assert_eq!(world.count(ADVISORY).await, 0, "no advisory lock is left");
    assert_eq!(world.count(IDLE_IN_TX).await, 0, "no open transaction");
    planted.remove(&world.db).await;
    client
        .join_with_otp(join_request(cluster, "333333"))
        .await
        .expect("with the failure removed the same code enrols");
    assert_eq!(world.count(&servers).await, servers_before + 1);
    assert_eq!(world.count(&trials).await, trials_before + 1);
    assert_eq!(world.count(ADVISORY).await, 0);
}

/// A session that holds the owner's trial lock; `release` ends its transaction.
async fn hold_the_trial_lock(url: &str, owner: Uuid) -> tokio_postgres::Client {
    let holder = connect_postgres(url, "d3-qa-trial-lock-holder")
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
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_stopped_by_the_lock_timeout_answers_a_database_failure_and_the_code_stays_usable() {
    // The transaction's `lock_timeout` is 5 s: another session that holds the owner's lock for
    // longer stops the join with a database failure (nothing was written, the code is not spent).
    // It must NOT be answered like a wrong code (the peer would be throttled for it) and must end
    // well before the 15 s bound of the enrolment calls.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    let cluster = world.id("c_reject");
    world.seed_join_otp("c_reject", "333333", FUTURE).await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let holder = hold_the_trial_lock(&url, owner).await;
    let started = Instant::now();
    let stopped = client
        .join_with_otp(join_request(cluster, "333333"))
        .await
        .expect_err("the join cannot take the lock");
    let took = started.elapsed();
    eprintln!(
        "D3QA lock timeout: the join answered after {took:?} with {:?}, attempts of the code {}",
        status_text(&stopped),
        world.join_attempts("c_reject").await
    );
    holder.batch_execute("COMMIT").await.expect("commit");
    assert_ne!(
        status_text(&stopped),
        JOIN_REFUSAL,
        "not the answer of a wrong code"
    );
    assert!(
        took >= Duration::from_secs(4) && took < Duration::from_secs(14),
        "stopped by the 5 s lock timeout, not by the 15 s bound: {took:?}"
    );
    assert_eq!(
        world
            .count("SELECT count(*) FROM cluster_join_otps WHERE otp = '333333'")
            .await,
        1,
        "the code is unspent"
    );
    assert_eq!(world.count(ADVISORY).await, 0);
    assert_eq!(world.count(IDLE_IN_TX).await, 0);
    client
        .join_with_otp(join_request(cluster, "333333"))
        .await
        .expect("the code is still usable");
}

/// MEASUREMENT (nothing is asserted about the other owner's join; the numbers go to TESTING.md): the
/// joins that wait for ONE owner's lock each hold a pooled enrolment connection while they wait
/// (the transaction is open), and the pool of the enrolment mode has four. With four joins of owner
/// A queued behind a slow holder, how does a join of owner B, who shares nothing with A, fare? An
/// unauthenticated caller waits 2 s for a pooled connection at most.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn measure_the_joins_waiting_for_one_owners_lock_against_a_join_of_another_owner() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner_a = world.id("owner_reject");
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let mut clusters_of_a = Vec::new();
    for n in 0..4 {
        let cluster = Uuid::new_v4();
        world
            .exec(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner_a}', 'wait-{n}', 300);
                 INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '888888', {FUTURE});
                 INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('cluster_join', '{cluster}', '888888', {FUTURE});"
            ))
            .await;
        clusters_of_a.push(cluster);
    }
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let holder = hold_the_trial_lock(&url, owner_a).await;
    let mut waiting = Vec::new();
    for cluster in clusters_of_a.iter().copied() {
        let client = client.clone();
        waiting.push(tokio::spawn(async move {
            let at = Instant::now();
            let result = client.join_with_otp(join_request(cluster, "888888")).await;
            (result, at.elapsed())
        }));
    }
    until_progress(
        "four joins queued at the lock",
        NO_PROGRESS,
        PROGRESS_CAP,
        || {
            let world = &world;
            async move {
                let queued = world
                    .count(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                     AND wait_event_type = 'Lock' AND query LIKE 'SELECT pg_advisory_xact_lock(%'",
                    )
                    .await;
                if queued == 4 {
                    Observed::Done(())
                } else {
                    Observed::Pending(format!("{queued} of 4 queued"))
                }
            }
        },
    )
    .await;
    // owner B (another owner, another cluster) joins while all four pooled connections wait at A's lock
    let at = Instant::now();
    let other = client
        .join_with_otp(join_request(world.id("c_main"), "222222"))
        .await;
    let other_took = at.elapsed();
    holder.batch_execute("COMMIT").await.expect("commit");
    let results = join_with_progress("a queued join", waiting, NO_PROGRESS, PROGRESS_CAP).await;
    let ok = results.iter().filter(|(r, _)| r.is_ok()).count();
    eprintln!(
        "D3QA starvation: join of ANOTHER owner while 4 joins of owner A wait at A's lock (pool of 4): {} after {other_took:?}; the 4 waiting joins: {ok} ok, took {:?}",
        match &other {
            Ok(_) => "served".to_string(),
            Err(status) => format!("FAILED {}", status_text(status)),
        },
        results.iter().map(|(_, t)| *t).collect::<Vec<_>>()
    );
    assert_eq!(world.count(ADVISORY).await, 0);
    assert_eq!(world.count(IDLE_IN_TX).await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_whose_caller_goes_while_it_waits_for_the_lock_leaves_no_lock_and_no_transaction() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    let cluster = world.id("c_reject");
    world.seed_join_otp("c_reject", "333333", FUTURE).await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let servers_before = world
        .count(&format!(
            "SELECT count(*) FROM servers WHERE cluster_id = '{cluster}'"
        ))
        .await;
    let holder = hold_the_trial_lock(&url, owner).await;
    let waiting = tokio::spawn({
        let client = client.clone();
        async move { client.join_with_otp(join_request(cluster, "333333")).await }
    });
    let probe = connect_postgres(&url, "d3-qa-probe")
        .await
        .expect("a probe connection");
    crate::pg_test_harness::wait_for_a_queued_statement(&probe, "SELECT pg_advisory_xact_lock(")
        .await
        .expect("the join waits for the owner's lock");
    waiting.abort();
    let _ = waiting.await;
    holder.batch_execute("COMMIT").await.expect("commit");
    // the clean-up is the server's: poll until the leftover session is gone (no fixed sleep)
    until_progress(
        "no lock and no open transaction",
        NO_PROGRESS,
        PROGRESS_CAP,
        || {
            let world = &world;
            async move {
                let locks = world.count(ADVISORY).await;
                let open = world.count(IDLE_IN_TX).await;
                let waiting = world
                    .count(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                     AND wait_event_type = 'Lock'",
                    )
                    .await;
                if locks == 0 && open == 0 && waiting == 0 {
                    Observed::Done(())
                } else {
                    Observed::Pending(format!("{locks} locks, {open} open, {waiting} waiting"))
                }
            }
        },
    )
    .await;
    // the abandoned join either never wrote (the code is there) or finished (one server, no code);
    // never both, never half of it
    let servers = world
        .count(&format!(
            "SELECT count(*) FROM servers WHERE cluster_id = '{cluster}'"
        ))
        .await
        - servers_before;
    let code = world
        .count("SELECT count(*) FROM cluster_join_otps WHERE otp = '333333'")
        .await;
    assert_eq!(servers + code, 1, "servers {servers}, code rows {code}");
    // and the pool is healthy: a fresh code enrols
    world.seed_join_otp("c_reject", "444444", FUTURE).await;
    client
        .join_with_otp(join_request(cluster, "444444"))
        .await
        .expect("a later join works");
}
