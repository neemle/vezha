//! VEZHA-37 G1j (step d1-rest of the AgentHub cut): the log TARGET of the one event of `grpc_modes/cleanup.rs`.
//!
//! A `tracing` event carries the module path of its call site as its target, so the `warn!` of `impl Drop for
//! StreamCleanup` (`agent stream task ended without its cleanup`), which moved from `grpc_modes.rs` into
//! `grpc_modes/cleanup.rs`, has the target `vezha_backend::grpc_modes::cleanup` and not `vezha_backend::grpc_modes`. Same
//! decision as for the other clusters (G1b to G1j): accept it once for the whole series, with a release note per cut, no
//! `target:` override. The test pins the fact on the REAL code (a guard dropped before its stream ended) and the list of the
//! events of the file (so that a new event is a decision about the release note).

use super::*;
use crate::enrolment_otp_tests::capture_warnings;

#[tokio::test]
async fn qa_the_moved_cleanup_guard_warning_has_the_cleanup_target() {
    // the process-wide capture must stand BEFORE the first event of the test (see `capture_warnings`)
    capture_warnings();
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(16);
    let registration = hub.register(server, tx).await;
    let permit = Arc::new(IngressGuard::new(IngressLimits::default(), 0))
        .admit(None)
        .expect("a slot");
    // dropped before its stream ended: the drop guard logs, then runs the cleanup on a task
    drop(StreamCleanup::new(
        hub.clone(),
        None,
        server,
        registration.generation,
        permit,
    ));
    let marker = server.to_string();
    let lines: Vec<String> = capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&marker))
        .map(|line| line.trim_start().to_string())
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "exactly one warning names {server}: {lines:#?}"
    );
    let line = &lines[0];
    assert!(line.starts_with("WARN "), "the event is a warning: {line}");
    assert!(
        line.starts_with(
            "WARN vezha_backend::grpc_modes::cleanup: agent stream task ended without its cleanup"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.starts_with("WARN vezha_backend::grpc_modes: "),
        "the old target is not the target of the moved event: {line}"
    );
    // the behaviour is untouched: the cleanup the guard started takes the registration off
    for _ in 0..200 {
        if hub.stream_cleanups() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(hub.stream_cleanups(), 1, "the drop guard ran the cleanup");
}

/// The release note lists the events of this file: one `warn!`, no `info!`, `error!`, `debug!` or `trace!`, no span, no
/// `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_cleanup_file_holds_the_one_event_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/cleanup.rs")
        .expect("the corpus holds grpc_modes/cleanup.rs")
        .1;
    let count = |needle: &str| production.matches(needle).count();
    assert_eq!(count("warn!("), 1, "the warn! event");
    for forbidden in [
        "error!(",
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
            "`{forbidden}` in grpc_modes/cleanup.rs changes the events of the release note"
        );
    }
}
