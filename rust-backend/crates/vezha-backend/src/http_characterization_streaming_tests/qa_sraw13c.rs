//! VEZHA-29 S-RAW-13c QA, database tier: the audit READ behind its gate of one place, attacked through the real router (the real ports of
//! the composition root, the real fixture, tokens minted by the stub).
//!
//! * authorisation comes BEFORE the gate: with the single place held by an Owner's page, a crowd of non-members, viewers and anonymous
//!   callers is answered 403 / 401 at once and never takes (or waits for) the place;
//! * a second reader of a place that stays taken waits the pool's acquire bound and is answered the pool's 503 with a `Retry-After`
//!   (retryable), and the body says nothing of the gate or the database;
//! * once the place is free the next page is served (the place was given back).

use super::*;
use std::time::Duration;
use std::time::Instant as WallInstant;

async fn probe(built: &Built) -> tokio_postgres::Client {
    connect_postgres(
        built.app.db.as_ref().expect("a database app").url(),
        "qac-sraw13c-probe",
    )
    .await
    .expect("connect the probe")
}

async fn waiting_on_the_audit_table(probe: &tokio_postgres::Client) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() \
             AND state = 'active' AND wait_event_type = 'Lock' AND query ILIKE '%audit_log%'",
            &[],
        )
        .await
        .expect("count")
        .get(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_the_unauthorised_never_reach_the_gate_and_a_second_reader_gets_a_retryable_503() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Plain, &dirs).await;
    let probe = probe(&built).await;
    let locker = probe_locker(&built).await;
    let path = "/api/clusters/{cluster_id}/audit";

    // the one place is taken by an Owner's page that waits on a lock of the audit table
    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let first_owner = call(&built, Some(Who::Owner), "GET", path, None);
    let driver = async {
        let net = WallInstant::now() + Duration::from_secs(20);
        while waiting_on_the_audit_table(&probe).await < 1 {
            assert!(
                WallInstant::now() < net,
                "the first page never reached the lock"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // the unauthorised, hammered while the place is held: refused by the authorisation, at once, in order, never the pool's 503
        let mut statuses = std::collections::BTreeMap::<(String, u16), u32>::new();
        let hammer_started = WallInstant::now();
        for round in 0..60 {
            for who in [
                None,
                Some(Who::Outsider),
                Some(Who::Viewer),
                Some(Who::Blocked),
                Some(Who::Deleted),
            ] {
                let response = call(&built, who, "GET", path, None).await;
                *statuses
                    .entry((
                        who.map_or("anonymous", Who::short).to_string(),
                        response.status.as_u16(),
                    ))
                    .or_default() += 1;
                assert_ne!(
                    response.status.as_u16(),
                    503,
                    "{who:?} round {round}: an unauthorised caller must never be told the audit read is busy (it reached the gate): {}",
                    response.text()
                );
                assert!(
                    response.status.is_client_error(),
                    "{who:?} round {round}: {} {}",
                    response.status,
                    response.text()
                );
            }
        }
        eprintln!(
            "QAC-LAB hammer: 300 unauthorised requests while the place is held, {:?} total, statuses {statuses:?}",
            hammer_started.elapsed()
        );
        // a second reader that IS allowed: waits for the place (the acquire bound), then 503 with Retry-After
        let asked = WallInstant::now();
        let second = call(&built, Some(Who::Owner), "GET", path, None).await;
        let waited = asked.elapsed();
        eprintln!(
            "QAC-LAB second owner: {} after {waited:?}, retry-after {:?}, body {}",
            second.status,
            second.header("retry-after"),
            second.text()
        );
        assert_eq!(second.status.as_u16(), 503, "{}", second.text());
        assert!(
            second.header("retry-after").is_some(),
            "a retryable refusal says when to retry"
        );
        // FLIPPED by S-RAW-13d (QC-F5: the refusal was the pool's `0x00090001` "database temporarily unavailable", the code and the words of
        // a database outage): a code and a message of its own, the same status and the same hint
        assert_eq!(second.header("retry-after"), Some("5"));
        assert!(
            second.text().contains("\"code\":\"0x00090002\"")
                && second
                    .text()
                    .contains("\"error\":\"audit log busy, retry\""),
            "{}",
            second.text()
        );
        assert!(
            !second.text().contains("0x00090001") && !second.text().contains("database"),
            "not the database's outage answer: {}",
            second.text()
        );
        let body = second.text().to_lowercase();
        for word in [
            "gate",
            "place",
            "audit_log",
            "postgres",
            "pool",
            "select",
            "semaphore",
        ] {
            assert!(!body.contains(word), "the 503 leaks `{word}`: {body}");
        }
        // the lock goes: the first page is served, then the next one at once (the place was given back)
        locker.batch_execute("ROLLBACK").await.expect("unlock");
    };
    let (first, ()) = tokio::join!(first_owner, driver);
    assert_eq!(first.status.as_u16(), 200, "{}", first.text());
    let third = call(&built, Some(Who::Owner), "GET", path, None).await;
    assert_eq!(third.status.as_u16(), 200, "{}", third.text());
    // the other roles that may read are served too
    let admin = call(&built, Some(Who::ClusterAdmin), "GET", path, None).await;
    assert_eq!(admin.status.as_u16(), 200, "{}", admin.text());
}

async fn probe_locker(built: &Built) -> tokio_postgres::Client {
    connect_postgres(
        built.app.db.as_ref().expect("a database app").url(),
        "qac-sraw13c-locker",
    )
    .await
    .expect("connect the locker")
}
