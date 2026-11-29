//! VEZHA-37 G1d: the log TARGET of the moved NATS and Redis dispatch code.
//!
//! A `tracing` event carries the module path of its call site as its target, so every event of the dispatch cluster
//! (which moved from `grpc_modes.rs` into `grpc_modes/nats_dispatch.rs` in G1d) has the target
//! `vezha_backend::grpc_modes::nats_dispatch` and not `vezha_backend::grpc_modes`. Same decision as for the policy
//! cluster (G1b, `grpc_modes/policy/qa_g1b_target_tests.rs`) and the enrolment cluster (G1c,
//! `grpc_modes/enrolment/qa_g1c_target_tests.rs`): accept it once for the whole series, with a release note per cut,
//! no `target:` override. These tests pin the fact on the REAL code, the consequence for a filter, and the list of
//! the events (so that a new event of this file is a decision about the release note):
//!
//! * the real `dispatch_tunnel_command` warning (an invalid container id for a `start-docker-exec`) carries the new
//!   target;
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the child's events (prefix), a
//!   directive on the child alone reaches neither the root's events nor the siblings' (`policy`, `enrolment`);
//! * the production text of the file holds exactly the fourteen events of the release note (`warn!` six, `info!`
//!   seven, `debug!` one) and no `target:` override.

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

#[tokio::test]
async fn qa_the_moved_nats_dispatch_warning_has_the_nats_dispatch_target() {
    // the process-wide capture must stand BEFORE the first event of the test (G1b QA: it is installed by whichever
    // test asks first, and an event emitted earlier is lost)
    capture_warnings();
    // the drop of a `start-docker-exec` whose payload is not a container id, through the REAL dispatch (the path a
    // tunnel message of NATS takes): it logs the server id
    let server = Uuid::new_v4();
    dispatch_tunnel_action(
        &AgentHub::new(),
        server,
        "sess-qa",
        "start-docker-exec",
        b"not a container id".to_vec(),
    )
    .await;
    let line = warning_line_about(server);
    assert!(
        line.starts_with("WARN vezha_backend::grpc_modes::nats_dispatch: "),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.starts_with("WARN vezha_backend::grpc_modes: "),
        "the old target is not the target of the moved event: {line}"
    );
    assert!(
        line.contains("dropped a start-docker-exec tunnel command"),
        "{line}"
    );
}

/// The text a subscriber built from `directives` wrote for one dispatch event, one policy event, one enrolment event
/// and one root event, from call sites of its own (one macro expansion per case: a scoped subscriber loses events of
/// a call site that another test thread reaches at the same time, see `capture_warnings`).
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
            tracing::info!(target: "vezha_backend::grpc_modes::nats_dispatch", "a dispatch event");
            tracing::info!(target: "vezha_backend::grpc_modes::enrolment", "an enrolment event");
            tracing::info!(target: "vezha_backend::grpc_modes::policy", "a policy event");
            tracing::info!(target: "vezha_backend::grpc_modes", "a root event");
        });
        buffer.text()
    }};
}

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_dispatch_events_by_prefix() {
    // the old directive, as an operator wrote it before G1d: all four lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    for line in [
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
fn qa_a_directive_on_the_dispatch_child_alone_reaches_only_its_events() {
    let text = emitted_under!("warn,vezha_backend::grpc_modes::nats_dispatch=info");
    assert!(text.contains("a dispatch event"), "{text}");
    for other in ["a root event", "a policy event", "an enrolment event"] {
        assert!(
            !text.contains(other),
            "the child's directive reaches `{other}`: {text}"
        );
    }
    // the dispatch lines can be kept while the rest of the module is silenced
    let text = emitted_under!(
        "info,vezha_backend::grpc_modes=off,vezha_backend::grpc_modes::nats_dispatch=info"
    );
    assert!(text.contains("a dispatch event"), "{text}");
    for other in ["a root event", "a policy event", "an enrolment event"] {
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
            line.contains("a dispatch event") && line.contains("vezha_backend::grpc_modes")
        }),
        "{text}"
    );
}

/// The release note lists the events of this file: fourteen (`warn!` six, `info!` seven, `debug!` one), no `error!` or
/// `trace!`, no span, no `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_nats_dispatch_file_holds_the_fourteen_events_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/nats_dispatch.rs")
        .expect("the corpus holds grpc_modes/nats_dispatch.rs")
        .1;
    let count = |needle: &str| production.matches(needle).count();
    assert_eq!(count("warn!("), 6, "the warn! events");
    assert_eq!(count("info!("), 7, "the info! events");
    assert_eq!(count("debug!("), 1, "the debug! event");
    for forbidden in [
        "error!(",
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
            "`{forbidden}` in grpc_modes/nats_dispatch.rs changes the events of the release note"
        );
    }
}
