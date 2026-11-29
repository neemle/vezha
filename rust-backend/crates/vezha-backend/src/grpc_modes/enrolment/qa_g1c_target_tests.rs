//! VEZHA-37 G1c: the log TARGET of the moved enrolment and identity code.
//!
//! A `tracing` event carries the module path of its call site as its target, so every event of the enrolment and
//! identity cluster (which moved from `grpc_modes.rs` into `grpc_modes/enrolment.rs` in G1c) has the target
//! `vezha_backend::grpc_modes::enrolment` and not `vezha_backend::grpc_modes`. Same decision as for the policy
//! cluster (G1b, `grpc_modes/policy/qa_g1b_target_tests.rs`: accept it once for the whole series, with a release
//! note per cut, no `target:` override). These tests pin the fact on the REAL code, the consequence for a filter,
//! and the list of the events (so that a new event of this file is a decision about the release note):
//!
//! * the real `note_legacy_hello_admitted` and `log_identity_refusal` warnings carry the new target;
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the child's events (prefix), a
//!   directive on the child alone reaches neither the root's events nor the sibling `policy`'s;
//! * the production text of the file holds exactly the seven events of the release note and no `target:` override.

use super::*;
use crate::enrolment_otp_tests::{LogBuffer, capture_warnings};
use tracing_subscriber::EnvFilter;

/// The line of the process-wide warning capture that names `subject`, trimmed.
fn warning_line_about(subject: Uuid) -> String {
    let subject = subject.to_string();
    let lines: Vec<String> = capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&subject))
        .map(|line| line.trim_start().to_string())
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "exactly one warning names {subject}: {lines:#?}"
    );
    lines.into_iter().next().unwrap()
}

#[test]
fn qa_the_moved_enrolment_warnings_have_the_enrolment_target() {
    // the process-wide capture must stand BEFORE the first event of the test (G1b QA: it is installed by whichever
    // test asks first, and an event emitted earlier is lost)
    capture_warnings();
    // the legacy-hello admission note (VEZHA-22): a window of zero in a test process, so it always logs
    let admitted = Uuid::new_v4();
    note_legacy_hello_admitted(admitted);
    let line = warning_line_about(admitted);
    assert!(
        line.starts_with("WARN vezha_backend::grpc_modes::enrolment: "),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.starts_with("WARN vezha_backend::grpc_modes: "),
        "the old target is not the target of the moved event: {line}"
    );
    // the identity refusal log (a cause that is never throttled, a throttle of its own)
    let refused = Uuid::new_v4();
    log_identity_refusal(
        &crate::log_gate::LogGate::new(),
        std::time::Instant::now(),
        StdDuration::ZERO,
        refused,
        IdentityCause::Replayed,
    );
    let line = warning_line_about(refused);
    assert!(
        line.starts_with("WARN vezha_backend::grpc_modes::enrolment: "),
        "the moved warning names the new module: {line}"
    );
    assert!(
        line.contains("rejecting Hello: identity not proven"),
        "{line}"
    );
}

/// The text a subscriber built from `directives` wrote for one enrolment event, one root event and one policy
/// event, from call sites of its own (one macro expansion per case: a scoped subscriber loses events of a call
/// site that another test thread reaches at the same time, see `capture_warnings`).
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
            tracing::info!(target: "vezha_backend::grpc_modes::enrolment", "an enrolment event");
            tracing::info!(target: "vezha_backend::grpc_modes::policy", "a policy event");
            tracing::info!(target: "vezha_backend::grpc_modes", "a root event");
        });
        buffer.text()
    }};
}

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_enrolment_events_by_prefix() {
    // the old directive, as an operator wrote it before G1c: all three lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    for line in ["an enrolment event", "a policy event", "a root event"] {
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
fn qa_a_directive_on_the_enrolment_child_alone_reaches_only_its_events() {
    let text = emitted_under!("warn,vezha_backend::grpc_modes::enrolment=info");
    assert!(text.contains("an enrolment event"), "{text}");
    assert!(
        !text.contains("a root event") && !text.contains("a policy event"),
        "the child's directive reaches neither the root's nor the sibling's events: {text}"
    );
    // the enrolment lines can be kept while the rest of the module is silenced
    let text = emitted_under!(
        "info,vezha_backend::grpc_modes=off,vezha_backend::grpc_modes::enrolment=info"
    );
    assert!(text.contains("an enrolment event"), "{text}");
    assert!(
        !text.contains("a root event") && !text.contains("a policy event"),
        "{text}"
    );
    // an anchored match on the old whole target finds the root's line only
    let text = emitted_under!("info");
    let anchored = "INFO vezha_backend::grpc_modes: ";
    let found: Vec<&str> = text
        .lines()
        .filter(|line| line.trim_start().starts_with(anchored))
        .collect();
    assert_eq!(found.len(), 1, "{text}");
    assert!(found[0].contains("a root event"), "{text}");
}

/// The release note lists the events of this file: seven (`warn!` five, `info!` two), no `error!`, `debug!` or
/// `trace!`, no span, no `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_enrolment_file_holds_the_seven_events_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/enrolment.rs")
        .expect("the corpus holds grpc_modes/enrolment.rs")
        .1;
    let count = |needle: &str| production.matches(needle).count();
    assert_eq!(count("warn!("), 5, "the warn! events");
    assert_eq!(count("info!("), 2, "the info! events");
    for forbidden in [
        "error!(",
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
            "`{forbidden}` in grpc_modes/enrolment.rs changes the events of the release note"
        );
    }
}
