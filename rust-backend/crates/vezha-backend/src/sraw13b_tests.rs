//! VEZHA-29 S-RAW-13b (the fixes of the S-RAW-13 QA): the plain-tier pins of what changed in the composition root and in the failure path of
//! the audit write.
//!
//! * QF-4: the configuration the retention's run dials with carries the plan cache mode and NO bound of a pool (the run sets its own on its
//!   session);
//! * QF-8: the cause text of a lost row, class by class, is pinned (the typed adapter's words replaced the driver's: no consumer in the
//!   repository matched the old text, see `## VEZHA-29 S-RAW-13b` in `rust-backend/TESTING.md`), and the loss that is the symptom of a pool
//!   too small for its load (`Unavailable` and `Overloaded`) is counted on a counter of its own and carries its running count in the one
//!   ERROR line of the row (QF-2).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_application::RepoError;
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditPage, AuditWindow, PageError};

use super::auth_db_outage_tests::capture_warnings;
use super::*;
use crate::bootstrap::config::audit_retention_config;

struct Scripted {
    calls: AtomicUsize,
    answer: Result<(), RepoError>,
}

#[async_trait]
impl AuditLog for Scripted {
    async fn append(&self, _entry: &AuditEntry) -> Result<(), RepoError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.answer.clone()
    }

    async fn page(
        &self,
        _c: Uuid,
        _w: &AuditWindow,
        _l: i64,
        _o: i64,
    ) -> Result<AuditPage, PageError> {
        unreachable!("the write path never reads")
    }
}

async fn write_through(answer: Result<(), RepoError>, action: &str) -> Arc<Scripted> {
    let port = Arc::new(Scripted {
        calls: AtomicUsize::new(0),
        answer,
    });
    write_audit_log(
        &*port,
        Uuid::new_v4(),
        Uuid::new_v4(),
        action,
        "Server",
        None,
        None,
        None,
    )
    .await;
    port
}

/// QF-4: the retention's run dials a string that carries `plan_cache_mode = force_custom_plan` in its startup `options`, together with the
/// socket guard and nothing of a pool's bounds: no `statement_timeout`, no `lock_timeout` (the run sets its own on the session, and the
/// string's would be a second, silent bound under it).
#[test]
fn the_retention_run_dials_with_the_plan_cache_mode_and_no_bound_of_a_pool() {
    let config = audit_retention_config("postgres://app:pw@db.invalid:5432/vezha?sslmode=disable")
        .expect("a usable string");
    assert_eq!(
        config.plan_cache_mode,
        Some(vezha_adapter_postgres::PlanCacheMode::ForceCustomPlan)
    );
    let dialled = config.dial_url().expect("dial");
    assert!(
        dialled.contains("plan_cache_mode%3Dforce_custom_plan"),
        "{dialled}"
    );
    assert!(
        !dialled.contains("statement_timeout") && !dialled.contains("lock_timeout"),
        "the run's bounds are the session's, not the string's: {dialled}"
    );
    assert!(
        dialled.contains("tcp_user_timeout"),
        "the socket guard is kept: {dialled}"
    );
}

/// QF-4: the string with `options` of its own keeps them (the run asks for the mode on its session anyway: the adapter test
/// `a_run_pins_its_plan_cache_mode_and_names_instants_in_utc_whatever_the_database_and_the_string_say`), and the start-up WARN, which reads the same
/// string, is the one that names what is lost.
#[test]
fn a_string_with_options_of_its_own_is_dialled_as_it_is_by_the_retention() {
    let url = "postgres://app:pw@db.invalid:5432/vezha?options=-c%20search_path%3Dpublic";
    let config = audit_retention_config(url).expect("usable");
    let dialled = config.dial_url().expect("dial");
    assert!(
        dialled.contains("search_path%3Dpublic") && !dialled.contains("force_custom_plan"),
        "an operator's options are not merged with ours: {dialled}"
    );
}

/// QF-8: the cause text of a lost row, per class of failure. These are the words the operators read now (the port's error: the class and,
/// where the server names one, the constraint; never a bound value); the driver's own text used to be here (`db error: ERROR: insert or
/// update on table "audit_log" violates foreign key constraint ...`) and nothing in the repository (tests aside) matched it. A change of
/// a word is a decision, so it is pinned.
#[tokio::test]
async fn the_cause_text_of_a_lost_row_is_pinned_class_by_class() {
    for (error, expected) in [
        (
            RepoError::Reference {
                constraint: Some("audit_log_cluster_id_fkey".into()),
            },
            "insert failed: foreign key violation (constraint audit_log_cluster_id_fkey)",
        ),
        (
            RepoError::Internal("P0001 planted".into()),
            "insert failed: database error: P0001 planted",
        ),
        (
            RepoError::Timeout,
            "insert failed: the database gave up on the statement (timeout)",
        ),
        (
            RepoError::ConnectionLost,
            "insert failed: the database connection was lost under the statement",
        ),
        (
            RepoError::LockNotAvailable,
            "insert failed: a database lock could not be taken",
        ),
    ] {
        let (log, _guard) = capture_warnings();
        write_through(Err(error.clone()), "TerminalCommand").await;
        let text = log.text();
        let line = text
            .lines()
            .find(|l| l.contains("audit row NOT written"))
            .unwrap_or_else(|| panic!("{error:?}: {text}"));
        assert!(
            line.contains(expected),
            "{error:?}: the cause reads `{expected}`: {line}"
        );
        assert!(
            !line.contains("unavailable_total"),
            "a statement that failed is not the pool's symptom: {line}"
        );
    }
}

/// QF-2: a row lost because the pool gave no connection is counted twice (the failures and, apart, the pool's own count), carries both
/// running counts in its ONE line, and a failed statement moves only the first.
#[tokio::test]
async fn a_row_lost_to_the_pool_has_a_count_and_a_log_field_of_its_own() {
    for error in [
        RepoError::Unavailable("pool exhausted".into()),
        RepoError::Overloaded,
    ] {
        let (log, _guard) = capture_warnings();
        let (failures, pool) = (
            metrics::audit_write_failures().get(),
            metrics::audit_write_pool_unavailable().get(),
        );
        let port = write_through(Err(error.clone()), "TerminalOpen").await;
        assert_eq!(
            port.calls.load(Ordering::SeqCst),
            1,
            "{error:?}: asked once"
        );
        assert!(
            metrics::audit_write_failures().get() > failures,
            "{error:?}"
        );
        assert!(
            metrics::audit_write_pool_unavailable().get() > pool,
            "{error:?}: counted as the pool's symptom"
        );
        let text = log.text();
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("audit row NOT written"))
            .collect();
        assert_eq!(lines.len(), 1, "{error:?}: one line per lost row: {text}");
        assert!(
            lines[0].contains("failures_total=") && lines[0].contains("unavailable_total="),
            "{error:?}: {}",
            lines[0]
        );
        assert!(
            lines[0].contains("no database connection (code 0x00090001)"),
            "the platform's words are unchanged: {}",
            lines[0]
        );
    }
}

const URL: &str = "postgres://app:pw@db.invalid:5432/vezha?sslmode=disable";

/// QF-2: the audit log is a pool class of its own, built by the one function every class goes through (`pool_config_with`), so it carries
/// the plan cache mode, the verify window, the socket guard and the statement bound; it has the in-tree acquire bound (5 s) and no lock
/// bound (the insert waits for no lock of its own); and it never exceeds the in-tree pool's size (the same rule as every class).
#[test]
fn the_audit_class_is_built_like_the_other_classes_and_is_capped_by_the_in_tree_pool() {
    use crate::bootstrap::config::{
        AUDIT_POOL_MAX_SIZE, REPOSITORY_STATEMENT_TIMEOUT, audit_pool_config,
    };
    let config = audit_pool_config(URL, 10).expect("config");
    assert_eq!(config.max_size, AUDIT_POOL_MAX_SIZE);
    assert_eq!(
        audit_pool_config(URL, 3).expect("config").max_size,
        3,
        "never above the in-tree pool's own size (`DB_POOL_MAX_SIZE` makes every class smaller)"
    );
    assert_eq!(
        config.plan_cache_mode,
        Some(vezha_adapter_postgres::PlanCacheMode::ForceCustomPlan)
    );
    // (its own, shorter, verify window: the black-hole exposure of the end of a session, see `AUDIT_VERIFY_IDLE_AFTER`)
    assert_eq!(
        config.verify_idle_after,
        crate::bootstrap::config::AUDIT_VERIFY_IDLE_AFTER
    );
    assert_eq!(
        crate::bootstrap::config::AUDIT_VERIFY_IDLE_AFTER,
        std::time::Duration::from_secs(1)
    );
    assert!(
        !config.verify_idle_after.is_zero()
            && config.verify_idle_after < vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER,
        "shorter than the other classes' window, never zero (D9)"
    );
    assert_eq!(config.statement_timeout, Some(REPOSITORY_STATEMENT_TIMEOUT));
    assert_eq!(config.lock_timeout, None);
    assert_eq!(
        config.acquire_timeout,
        vezha_adapter_postgres::config::DEFAULT_ACQUIRE_TIMEOUT
    );
    assert!(config.socket_guard.is_some());
    let dialled = config.dial_url().expect("dial");
    assert!(
        dialled.contains("plan_cache_mode%3Dforce_custom_plan"),
        "{dialled}"
    );
    assert!(dialled.contains("statement_timeout"), "{dialled}");
}

/// QF-2: the connection budget of a business-api replica, pinned (the S-RAW-13 record's 22 with the notification class, plus the audit
/// class): 10 in-tree + 6 directory + 2 account + 2 favourites + 2 notification + the audit pool. The sum over all replicas of a stack
/// has to stay under the server's `max_connections`; changing a number here is an owner's decision, which is why it is a test.
#[test]
fn the_connection_budget_of_a_replica_is_pinned_with_the_audit_class() {
    use crate::bootstrap::config::{
        ACCOUNT_POOL_MAX_SIZE, AUDIT_POOL_MAX_SIZE, FAVORITES_POOL_MAX_SIZE,
        REPOSITORY_POOL_MAX_SIZE,
    };
    let in_tree = crate::pg_pool::PoolConfig::default_max_size(crate::ServiceMode::BusinessApi);
    let classes = [
        ("directory", REPOSITORY_POOL_MAX_SIZE, 6),
        // (VEZHA-29 S-RAW-11, 701.1: 2 -> 4; the user lookup of every request joined the standing read on this class, D9)
        ("account", ACCOUNT_POOL_MAX_SIZE, PINNED_ACCOUNT_POOL),
        ("favourites", FAVORITES_POOL_MAX_SIZE, 2),
        (
            "notification",
            vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE,
            2,
        ),
        ("audit", AUDIT_POOL_MAX_SIZE, PINNED_AUDIT_POOL),
        // VEZHA-29 S-RAW-13f: the agent runtime's class of S-RAW-7b is the sixth line of the registry (the merge of that slice and this
        // one left this pin at 30)
        (
            "agent",
            vezha_adapter_postgres::AGENT_POOL_MAX_SIZE,
            PINNED_AGENT_POOL,
        ),
    ];
    for (name, actual, pinned) in classes {
        assert_eq!(
            actual, pinned,
            "the {name} class's size is pinned: a change is the owner's decision"
        );
    }
    assert_eq!(in_tree, 10);
    let total = in_tree + classes.iter().map(|(_, actual, _)| actual).sum::<usize>();
    // (VEZHA-29 S-RAW-11b: the figure is the typed pin of the budget, `PINNED_BUDGET`, the one place a number is written; this test typed
    // `22 + audit + agent` and the merge of the account class's growth needed a second edit here)
    assert_eq!(
        total,
        crate::sraw13d_tests::PINNED_BUDGET.replica,
        "a business-api replica holds at most {} connections",
        crate::sraw13d_tests::PINNED_BUDGET.replica
    );
    // and the six constants are the six lines of the registry the budget is derived from
    assert_eq!(
        total,
        crate::sraw13d_tests::connection_budget().replica,
        "the classes typed here are the classes of ADAPTER_POOL_CLASSES"
    );
}

/// The account pool's size as pinned (see `ACCOUNT_POOL_MAX_SIZE`; 2 before VEZHA-29 S-RAW-11, 4 there, 6 since S-RAW-11b: the budget
/// of the request model, `rust-backend/TESTING.md` `## VEZHA-29 S-RAW-11b`, section 5). THE one typed copy of the size: the tests that
/// pin a sum with the account class in it (`pg2b_small_fixes_tests`, `notification_channels_tests`, `qa_pg2c1b_qa`, `qa_einc8`) read this.
pub(crate) const PINNED_ACCOUNT_POOL: usize = 6;

/// The agent pool's size as pinned (see `AGENT_POOL_MAX_SIZE`).
const PINNED_AGENT_POOL: usize = 6;

/// The audit pool's size as pinned (see `AUDIT_POOL_MAX_SIZE`).
const PINNED_AUDIT_POOL: usize = 8;

/// QF-2, on a real server: the audit log of the ports the composition root builds has a pool of ITS OWN of [`AUDIT_POOL_MAX_SIZE`]
/// connections. A trigger makes each insert take 0.4 s and 24 writers arrive at once: the server must see exactly
/// `AUDIT_POOL_MAX_SIZE` inserts running at the same time (not the favourites class's two, which carried the audit log in S-RAW-13 and
/// which a plant that builds the audit log on that pool leaves at two; not more than the class's size), every row is stored, and none
/// of the 24 is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_log_of_the_composition_root_has_a_pool_of_its_own_of_the_pinned_size() {
    use crate::bootstrap::config::{
        AUDIT_POOL_MAX_SIZE, FAVORITES_POOL_MAX_SIZE, open_pg_adapters,
    };
    let db = crate::pg_test_harness::TestDb::create()
        .await
        .expect("a test database");
    let probe = crate::connect_postgres(db.url(), "sraw13b-probe")
        .await
        .expect("probe");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300); \
             CREATE FUNCTION sraw13b_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.4); RETURN NEW; END $$; \
             CREATE TRIGGER sraw13b_slow BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw13b_slow()"
        ))
        .await
        .expect("seed");
    let ports = open_pg_adapters(db.url(), 10).expect("the adapters");
    let audit = ports.audit_log.clone();
    let mut jobs = Vec::new();
    for n in 0..24 {
        let audit = audit.clone();
        jobs.push(tokio::spawn(async move {
            audit
                .append(&AuditEntry {
                    cluster_id: cluster,
                    actor_id: owner,
                    action: format!("SrawPool{n}"),
                    resource_type: "Server".to_string(),
                    resource_id: None,
                    metadata_json: None,
                    ip: None,
                })
                .await
        }));
    }
    let mut peak = 0i64;
    while !jobs.iter().all(|job| job.is_finished()) {
        let running: i64 = probe
            .query_one(
                "SELECT count(*)::bigint FROM pg_stat_activity WHERE datname = current_database() AND state = 'active' \
                 AND query LIKE 'INSERT INTO \"audit_log\"%'",
                &[],
            )
            .await
            .expect("count")
            .get(0);
        peak = peak.max(running);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    for job in jobs {
        job.await
            .expect("a writer")
            .expect("every row of the crowd is stored");
    }
    assert!(
        peak > FAVORITES_POOL_MAX_SIZE as i64,
        "the audit log is not on the favourites class (peak {peak})"
    );
    assert_eq!(
        peak, AUDIT_POOL_MAX_SIZE as i64,
        "24 slow inserts at once run on exactly the audit class's connections"
    );
    let stored: i64 = probe
        .query_one(
            "SELECT count(*)::bigint FROM audit_log WHERE action LIKE 'SrawPool%'",
            &[],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(stored, 24);
}
