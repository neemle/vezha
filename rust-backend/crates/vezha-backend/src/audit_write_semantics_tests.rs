//! VEZHA-29 S-RAW-13: what a failed AUDIT write does, pinned for every caller of the audit port. The audit pipeline is a security control:
//! its failure semantics are a contract, and the move behind the `AuditLog` port must not change a word of it. The policy of the platform
//! since VEZHA-142 / VEZHA-214 (read from each caller, not assumed):
//!
//! | caller | the action it audits | a lost audit row |
//! |---|---|---|
//! | `generate_join_otp`, `generate_reconnect_otp` (`http/clusters.rs`) | the code is stored and answered | the answer is unchanged; the row is counted and logged |
//! | `audit_server_write` (`http/server_ops.rs`) | the agent already did it | the answer is unchanged; the row is counted and logged |
//! | the terminal rows (`http/ws.rs`, `http/ws_terminal.rs`) | a session | the session goes on; every row is counted and logged |
//! | `RemoteSessionAudit` (`http/ws.rs`) | a VNC / exec session | the same |
//!
//! No caller refuses the action because its audit row could not be written: that is the policy (decided in VEZHA-142 and never changed), and
//! it is kept as it is. What a caller owes instead, and what this file pins on the function every one of them goes through
//! (`write_audit_log`): the failure is COUNTED (`audit_write_failures`, once per lost row), LOGGED at ERROR with the action and the cause and
//! never the row's content, the write is attempted ONCE (no retry that could store a row twice), and nothing is raised. The route-level
//! proof (the answer of every route beside a failing audit table) is the differential of `sraw13_audit_xdiff` and the existing database
//! tests of `http_characterization_streaming_tests` (VEZHA-142, VEZHA-217).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditPage, AuditWindow, PageError};
use vezha_application::testing::{AuditFixture, InMemoryAuditLog, ManualClock};
use vezha_application::{Ports, RepoError};

use super::auth_db_outage_tests::capture_warnings;
use super::*;

const SECRET: &str = "typed-at-a-sudo-prompt-hunter2";

/// A port that counts its calls and answers what it was told to.
struct Scripted {
    calls: AtomicUsize,
    answer: Result<(), RepoError>,
}

impl Scripted {
    fn new(answer: Result<(), RepoError>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            answer,
        })
    }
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

async fn write_through(port: &dyn AuditLog, action: &str) {
    let metadata = serde_json::json!({"command": SECRET}).to_string();
    write_audit_log(
        port,
        Uuid::new_v4(),
        Uuid::new_v4(),
        action,
        "Server",
        Some(Uuid::new_v4()),
        Some(&metadata),
        Some("192.0.2.1"),
    )
    .await;
}

#[tokio::test]
async fn a_failed_write_is_attempted_once_counted_once_and_logged_without_content() {
    for error in [
        RepoError::Internal("P0001 planted".into()),
        RepoError::Timeout,
        RepoError::ConnectionLost,
        RepoError::LockNotAvailable,
        RepoError::Reference {
            constraint: Some("audit_log_cluster_id_fkey".into()),
        },
    ] {
        let port = Scripted::new(Err(error.clone()));
        let (log, _guard) = capture_warnings();
        let before = crate::metrics::audit_write_failures().get();
        write_through(&*port, "TerminalCommand").await;
        // (the counter is process-wide: other tests move it, so the claim is "at least one more", and the exact-once claim is the log)
        assert!(
            crate::metrics::audit_write_failures().get() > before,
            "{error:?}: the lost row is counted"
        );
        assert_eq!(
            port.calls.load(Ordering::SeqCst),
            1,
            "{error:?}: the store is asked ONCE, never retried (a retry after a lost answer would be a second row)"
        );
        let text = log.text();
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("audit row NOT written"))
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "{error:?}: one ERROR line per lost row: {text}"
        );
        assert!(lines[0].contains("ERROR"), "{}", lines[0]);
        assert!(lines[0].contains("TerminalCommand"), "{}", lines[0]);
        assert!(lines[0].contains("insert failed"), "{}", lines[0]);
        assert!(lines[0].contains("failures_total="), "{}", lines[0]);
        assert!(
            !text.contains(SECRET) && !text.contains("192.0.2.1"),
            "{error:?}: no content of the row in the log: {text}"
        );
    }
}

#[tokio::test]
async fn a_database_that_cannot_be_reached_is_logged_with_the_platforms_no_connection_code() {
    for error in [
        RepoError::Unavailable("pool full".into()),
        RepoError::Overloaded,
    ] {
        let port = Scripted::new(Err(error.clone()));
        let (log, _guard) = capture_warnings();
        write_through(&*port, "TerminalOpen").await;
        let text = log.text();
        assert!(
            text.lines().any(|l| l.contains("ERROR")
                && l.contains("TerminalOpen")
                && l.contains("audit row NOT written")
                && l.contains("no database connection (code 0x00090001)")),
            "{error:?}: {text}"
        );
        assert_eq!(port.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn a_stored_row_moves_nothing() {
    let port = Scripted::new(Ok(()));
    let (log, _guard) = capture_warnings();
    write_through(&*port, "TerminalClose").await;
    assert_eq!(port.calls.load(Ordering::SeqCst), 1);
    assert!(
        !log.text().contains("audit row NOT written"),
        "a stored row is not a failure: {}",
        log.text()
    );
}

#[tokio::test]
async fn a_port_that_is_not_wired_is_a_counted_loss_never_a_silent_one() {
    // `Ports::unwired` (a test or a composition that forgot the port) answers every call with `NotWired`
    let ports = Ports::unwired(Arc::new(crate::app_state::BackendClock));
    let (log, _guard) = capture_warnings();
    let before = crate::metrics::audit_write_failures().get();
    write_through(&*ports.audit_log, "ServiceRestart").await;
    assert!(crate::metrics::audit_write_failures().get() > before);
    assert!(
        log.text().contains("audit_log") && log.text().contains("audit row NOT written"),
        "{}",
        log.text()
    );
}

/// The double with a planted failure behaves as the real store does for the caller: the failing store stores nothing, the next write (the
/// failure repaired) stores exactly one row, and the lost one is not replayed.
#[tokio::test]
async fn a_lost_row_is_not_replayed_when_the_store_comes_back() {
    let log_store = Arc::new(InMemoryAuditLog::new(Arc::new(ManualClock::at_unix(
        1_798_761_600,
    ))));
    let cluster = log_store.cluster().await;
    let actor = log_store.user("op@audit.test").await;
    log_store.set_inserts_fail(true).await;
    let write = |action: &'static str| {
        let store = log_store.clone();
        async move {
            write_audit_log(&*store, cluster, actor, action, "Server", None, None, None).await;
        }
    };
    write("Lost").await;
    log_store.set_inserts_fail(false).await;
    write("Kept").await;
    let rows = log_store.stored(cluster).await;
    assert_eq!(
        rows.iter().map(|r| r.action.as_str()).collect::<Vec<_>>(),
        ["Kept"],
        "the lost row stays lost (no queue, no replay), the next one is stored once"
    );
}
