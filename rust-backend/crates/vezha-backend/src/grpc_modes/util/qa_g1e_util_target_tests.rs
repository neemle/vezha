//! VEZHA-37 G1e (cut b): the log TARGET of the moved root utilities and database-error helpers.
//!
//! A `tracing` event carries the module path of its call site as its target, so the two events of the utility cluster
//! (which moved from `grpc_modes.rs` into `grpc_modes/util.rs` in G1e) have the target
//! `vezha_backend::grpc_modes::util` and not `vezha_backend::grpc_modes`. Same decision as for the policy, enrolment
//! and dispatch clusters (G1b, G1c, G1d): accept it once for the whole series, with a release note per cut, no
//! `target:` override. These tests pin the fact on the REAL code, the consequence for a filter, and the list of the
//! events (so that a new event of this file is a decision about the release note):
//!
//! * the real `db_status` error (`grpc database operation failed`, the line the D2 trace golden holds) and the real
//!   `retry_once_if_closed` warning carry the new target;
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the child's events (prefix), a
//!   directive on the child alone reaches neither the root's events nor the siblings';
//! * the production text of the file holds exactly the two events of the release note (`error!` one, `warn!` one) and
//!   no `target:` override.

use super::*;
use crate::db_fault_harness::FaultyPostgres;
use crate::enrolment_otp_tests::{LogBuffer, capture_warnings};
use tracing::Instrument;
use tracing_subscriber::EnvFilter;

/// The lines of the process-wide capture that name `marker`.
fn lines_about(marker: Uuid) -> Vec<String> {
    let marker = marker.to_string();
    capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&marker))
        .map(|line| line.trim_start().to_string())
        .collect()
}

#[tokio::test]
async fn qa_the_moved_db_status_error_has_the_util_target() {
    // the process-wide capture must stand BEFORE the first event of the test (see `capture_warnings`)
    capture_warnings();
    // a failing statement of a fake server, through the REAL `db_status`; the span names the marker, so the line is found
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = crate::PgPool::new(fake.url(), "vezha37g1e").await.unwrap();
    let marker = Uuid::new_v4();
    let status = async {
        let err = pool
            .get()
            .await
            .unwrap()
            .query_opt("SELECT 1", &[])
            .await
            .expect_err("every statement fails");
        db_status(err)
    }
    .instrument(tracing::error_span!("g1e_util_probe", %marker))
    .await;
    assert_eq!(status.message(), "[0x000C000D] database operation failed");
    let lines = lines_about(marker);
    assert_eq!(lines.len(), 1, "one line names the marker: {lines:#?}");
    let line = &lines[0];
    assert!(
        line.starts_with("ERROR "),
        "the event is an error event: {line}"
    );
    assert!(
        line.contains("}: vezha_backend::grpc_modes::util: grpc database operation failed"),
        "the moved error names the new module: {line}"
    );
    assert!(
        !line.contains("vezha_backend::grpc_modes: grpc database operation failed"),
        "the old target is not the target of the moved event: {line}"
    );
}

#[tokio::test]
async fn qa_the_moved_retry_warning_has_the_util_target() {
    capture_warnings();
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = crate::PgPool::new(fake.url(), "vezha37g1e-retry")
        .await
        .unwrap();
    // a closed connection as the step's first answer: the REAL `retry_once_if_closed` warns, reconnects, runs again
    let mut closed = fixed(Code::Internal, "[0x000C000D] database operation failed");
    closed.set_source(Arc::new(LostConnection));
    assert!(is_transient_closed(&closed));
    let marker = Uuid::new_v4();
    let what = marker.to_string();
    let runs = std::sync::atomic::AtomicUsize::new(0);
    let answer = retry_once_if_closed(&pool, &what, || {
        let at = runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let outcome = if at == 0 { Err(closed.clone()) } else { Ok(7) };
        async move { outcome }
    })
    .await;
    assert_eq!(answer.unwrap(), 7);
    let lines = lines_about(marker);
    assert_eq!(lines.len(), 1, "one line names the marker: {lines:#?}");
    let line = &lines[0];
    assert!(
        line.starts_with("WARN vezha_backend::grpc_modes::util: "),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.starts_with("WARN vezha_backend::grpc_modes: "),
        "the old target is not the target of the moved event: {line}"
    );
    assert!(
        line.contains("database connection was closed, retrying this step once"),
        "{line}"
    );
}

/// The text a subscriber built from `directives` wrote for one utility event, one dispatch event, one enrolment event,
/// one policy event and one root event, from call sites of their own (one macro expansion per case: a scoped subscriber
/// loses events of a call site that another test thread reaches at the same time, see `capture_warnings`).
macro_rules! emitted_under {
    ($directives:expr) => {{
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new($directives))
            .with_writer(buffer.clone())
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "vezha_backend::grpc_modes::util", "a utility event");
            tracing::info!(target: "vezha_backend::grpc_modes::nats_dispatch", "a dispatch event");
            tracing::info!(target: "vezha_backend::grpc_modes::enrolment", "an enrolment event");
            tracing::info!(target: "vezha_backend::grpc_modes::policy", "a policy event");
            tracing::info!(target: "vezha_backend::grpc_modes", "a root event");
        });
        buffer.text()
    }};
}

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_utility_events_by_prefix() {
    // the old directive, as an operator wrote it before G1e: all five lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    for line in [
        "a utility event",
        "a dispatch event",
        "an enrolment event",
        "a policy event",
        "a root event",
    ] {
        assert!(text.contains(line), "`{line}` is missing: {text}");
    }
    // turned DOWN or off, it silences the child too
    let text = emitted_under!("info,vezha_backend::grpc_modes=warn");
    assert_eq!(
        text, "",
        "the parent's level applies to the children: {text}"
    );
    let text = emitted_under!("info,vezha_backend::grpc_modes=off");
    assert_eq!(text, "", "off on the parent is off for the children");
}

#[test]
fn qa_a_directive_on_the_util_child_alone_reaches_only_its_events() {
    let text = emitted_under!("warn,vezha_backend::grpc_modes::util=info");
    assert!(text.contains("a utility event"), "{text}");
    for other in [
        "a root event",
        "a policy event",
        "an enrolment event",
        "a dispatch event",
    ] {
        assert!(
            !text.contains(other),
            "the child's directive reaches `{other}`: {text}"
        );
    }
    // the utility lines can be kept while the rest of the module is silenced
    let text =
        emitted_under!("info,vezha_backend::grpc_modes=off,vezha_backend::grpc_modes::util=info");
    assert!(text.contains("a utility event"), "{text}");
    for other in [
        "a root event",
        "a policy event",
        "an enrolment event",
        "a dispatch event",
    ] {
        assert!(!text.contains(other), "`{other}`: {text}");
    }
    // an anchored match on the old whole target finds the root's line only
    let text = emitted_under!("info");
    let anchored = "INFO vezha_backend::grpc_modes: ";
    let found: Vec<&str> = text
        .lines()
        .filter(|line| line.trim_start().starts_with(anchored))
        .collect();
    assert_eq!(found.len(), 1, "{text}");
    assert!(found[0].contains("a root event"), "{text}");
    // the unanchored substring of the e2e scan (`/DEBUG vezha_backend::grpc_modes/`) finds the child's line too
    assert!(
        text.lines().any(|line| {
            line.contains("a utility event") && line.contains("vezha_backend::grpc_modes")
        }),
        "{text}"
    );
}

/// The release note lists the events of this file: two (`error!` one, `warn!` one), no `info!`, `debug!` or `trace!`, no
/// span, no `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_util_file_holds_the_two_events_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/util.rs")
        .expect("the corpus holds grpc_modes/util.rs")
        .1;
    let count = |needle: &str| production.matches(needle).count();
    // VEZHA-29 S-RAW-7: `db_status` writes one, `port_status` (the agent runtime port's counterpart) three: the two forms of the outage line (the
    // first one of a window, the one that counts what it held back) and the statement that failed
    assert_eq!(count("error!("), 4, "the error! events");
    assert_eq!(count("warn!("), 1, "the warn! event");
    for forbidden in [
        "info!(",
        "debug!(",
        "trace!(",
        "span!(",
        "#[instrument",
        ".instrument(",
        "target:",
        "tracing::",
    ] {
        assert_eq!(
            count(forbidden),
            0,
            "`{forbidden}` in grpc_modes/util.rs changes the events of the release note"
        );
    }
}
