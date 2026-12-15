//! VEZHA-29 S-RAW-13c QA, database tier: the audit READ behind its gate of one place, attacked through the real router (the real ports of
//! the composition root, the real fixture, tokens minted by the stub).
//!
//! * authorisation comes BEFORE the gate: a crowd of non-members, viewers and anonymous callers is answered 403 / 401 and never asks the
//!   audit port for a page at all (VEZHA-29 S-RAW-13e: counted, one count per request, on a decorator of the port: the S-RAW-13c version
//!   hammered 300 requests against the server's own 15 s cancellation of the held page and failed when the host took 10 to 20 s for them);
//! * a second reader of a place that stays taken waits the pool's acquire bound and is answered a 503 with a `Retry-After` (retryable),
//!   and the body says nothing of the gate or the database;
//! * once the place is free the next page is served (the place was given back).
//!
//! No wall-clock threshold is asserted and nothing is counted in seconds. The one thing that is real time is the second reader's wait for the
//! place (the product's acquire bound, 5 s): the place is held by a lock wait that the server ends by its own `statement_timeout` after 15 s,
//! so the scenario is built to need the place for that wait and nothing else, and a place that was lost before the second reader was answered
//! is reported as what it is (an inconclusive run), not as a failure of the gate.

use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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

/// The audit port of the composition root, counting the pages the router asks it for (the decorator `wrap_audit_port` puts in front of it).
struct CountingAudit {
    inner: Arc<dyn vezha_application::AuditLog>,
    pages_asked: Arc<AtomicU64>,
}

#[async_trait::async_trait]
impl vezha_application::AuditLog for CountingAudit {
    async fn append(
        &self,
        entry: &vezha_application::audit_log::AuditEntry,
    ) -> Result<(), vezha_application::RepoError> {
        self.inner.append(entry).await
    }

    async fn page(
        &self,
        cluster_id: Uuid,
        window: &vezha_application::audit_log::AuditWindow,
        limit: i64,
        offset: i64,
    ) -> Result<vezha_application::audit_log::AuditPage, vezha_application::audit_log::PageError>
    {
        self.pages_asked.fetch_add(1, Ordering::SeqCst);
        self.inner.page(cluster_id, window, limit, offset).await
    }
}

/// How many polls of 20 ms at most a state of the server is waited for: a bound counted in POLLS, which only says "never", not how long.
const POLLS: u32 = 1_500;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qac_the_unauthorised_never_reach_the_gate_and_a_second_reader_gets_a_retryable_503() {
    let dirs = TestDirs::create();
    let pages_asked = Arc::new(AtomicU64::new(0));
    let built = {
        let pages_asked = pages_asked.clone();
        build_database_app_wrapping_audit(&SUITE, &dirs, move |inner| {
            Arc::new(CountingAudit { inner, pages_asked })
        })
        .await
    };
    let probe = probe(&built).await;
    let locker = probe_locker(&built).await;
    let path = "/api/clusters/{cluster_id}/audit";

    // PART 1: the one place is taken by an Owner's page that waits on a lock of the audit table; a second Owner asks for a page and is
    // refused as busy once the place has been waited for (the acquire bound)
    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let first_owner = call(&built, Some(Who::Owner), "GET", path, None);
    let driver = async {
        let mut polls = 0;
        while waiting_on_the_audit_table(&probe).await < 1 {
            polls += 1;
            assert!(polls < POLLS, "the first page never reached the lock");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            pages_asked.load(Ordering::SeqCst),
            1,
            "the Owner's page is the only page asked for so far"
        );
        let second = call(&built, Some(Who::Owner), "GET", path, None).await;
        assert_eq!(
            pages_asked.load(Ordering::SeqCst),
            2,
            "the second reader asked for a page: it is the one that waited at the gate"
        );
        // the place must still have been held when the second reader was answered: a first page that was cancelled by the SERVER
        // meanwhile (its own 15 s) would make this answer a different thing, and the run says so instead of failing the gate
        assert!(
            waiting_on_the_audit_table(&probe).await >= 1,
            "INCONCLUSIVE: the first page was cancelled by the server before the second reader was answered (a host too slow for this \
             scenario), not a failure of the gate; second reader got {} {}",
            second.status,
            second.text()
        );
        eprintln!(
            "QAC-LAB second owner: {}, retry-after {:?}, body {}",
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
        // the lock goes: the first page is served
        locker.batch_execute("ROLLBACK").await.expect("unlock");
    };
    let (first, ()) = tokio::join!(first_owner, driver);
    assert_eq!(first.status.as_u16(), 200, "{}", first.text());

    // PART 2: the unauthorised, hammered by COUNT (8 rounds of five kinds of caller): refused by the authorisation, in order, never the
    // busy answer, never a page; and the audit port was asked for NO page by any of them (a request that reached the gate would have
    // asked, whether the place was held or free, whatever it was answered)
    let asked_before = pages_asked.load(Ordering::SeqCst);
    let mut statuses = std::collections::BTreeMap::<(String, u16), u32>::new();
    for round in 0..8 {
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
    eprintln!("QAC-LAB hammer: 40 unauthorised requests, statuses {statuses:?}");
    assert_eq!(
        pages_asked.load(Ordering::SeqCst),
        asked_before,
        "an unauthorised caller asked the audit port for a page: the authorisation does not come before the gate"
    );

    // PART 3: the place was given back, and the other roles that may read are served too
    let third = call(&built, Some(Who::Owner), "GET", path, None).await;
    assert_eq!(third.status.as_u16(), 200, "{}", third.text());
    let admin = call(&built, Some(Who::ClusterAdmin), "GET", path, None).await;
    assert_eq!(admin.status.as_u16(), 200, "{}", admin.text());
    assert_eq!(
        pages_asked.load(Ordering::SeqCst),
        asked_before + 2,
        "exactly the two readers that were authorised asked for a page"
    );
}

async fn probe_locker(built: &Built) -> tokio_postgres::Client {
    connect_postgres(
        built.app.db.as_ref().expect("a database app").url(),
        "qac-sraw13c-locker",
    )
    .await
    .expect("connect the locker")
}
