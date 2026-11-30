//! VEZHA-37 G1f (cut c): the log TARGET of the moved gRPC services and their server runners.
//!
//! A `tracing` event carries the module path of its call site as its target, so the five events of the two services and
//! their runners (which moved from `grpc_modes.rs` into `grpc_modes/services.rs` in G1f) have the target
//! `vezha_backend::grpc_modes::services` and not `vezha_backend::grpc_modes`. Same decision as for the policy,
//! enrolment, dispatch, utility and agent stream clusters (G1b to G1e): accept it once for the whole series, with a
//! release note per cut, no `target:` override. These tests pin the fact on the REAL code, the consequence for a
//! filter, and the list of the events (so that a new event of this file is a decision about the release note):
//!
//! * the real `scrub_decode_status` warning (the unreadable request of an unauthenticated caller of an Enrollment
//!   method) carries the new target. The other four events are not pinned on the real code on purpose: the two
//!   `... mode started` lines are written by a server runner that needs a bound port and a whole runtime state, and the
//!   two `error!` lines (`agent cert mint failed`, `persist identity secret`) need a failing certificate mint and a
//!   failing store of the identity secret inside a live `mint_cert` call. The text pin below counts all five call sites;
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the child's events (prefix), a
//!   directive on the child alone reaches neither the root's events nor the siblings';
//! * the production text of the file holds exactly the five events of the release note (`info!` two, `warn!` one,
//!   `error!` two) and no `target:` override.

use super::*;
use crate::enrolment_otp_tests::{LogBuffer, capture_warnings};
use tracing_subscriber::EnvFilter;

/// A response of the Enrollment service as tonic writes it for a request it could not decode.
fn undecodable_answer() -> axum::http::Response<()> {
    axum::http::Response::builder()
        .header("grpc-status", "13")
        .header(
            "grpc-message",
            "failed%20to%20decode%20Protobuf%20message%3A%20JoinWithOtpRequest.otp",
        )
        .body(())
        .expect("a response")
}

#[test]
fn qa_the_moved_scrub_warning_has_the_services_target() {
    // the process-wide capture must stand BEFORE the first event of the test (see `capture_warnings`)
    capture_warnings();
    let marker = uuid::Uuid::new_v4();
    // the REAL `scrub_decode_status`; the span names the marker, so the line is found among those of other tests
    let answer = tracing::warn_span!("g1f_services_probe", %marker)
        .in_scope(|| scrub_decode_status(undecodable_answer()));
    // the behaviour is untouched: the code stays, the text is the fixed one
    assert_eq!(answer.headers().get("grpc-status").unwrap(), "13");
    assert_eq!(
        answer.headers().get("grpc-message").unwrap(),
        &UNREADABLE_REQUEST_TEXT.replace(' ', "%20")
    );
    let marker = marker.to_string();
    let lines: Vec<String> = capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&marker))
        .map(|line| line.trim_start().to_string())
        .collect();
    assert_eq!(lines.len(), 1, "one warning names {marker}: {lines:#?}");
    let line = &lines[0];
    assert!(line.starts_with("WARN "), "the event is a warning: {line}");
    assert!(
        line.contains(
            "}: vezha_backend::grpc_modes::services: enrolment: a request could not be read"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.contains("vezha_backend::grpc_modes: enrolment: a request could not be read"),
        "the old target is not the target of the moved event: {line}"
    );
}

/// The text a subscriber built from `directives` wrote for one services event, one agent stream event, one utility
/// event, one dispatch event, one enrolment event, one policy event and one root event, from call sites of their own (one
/// macro expansion per case: a scoped subscriber loses events of a call site that another test thread reaches at the
/// same time, see `capture_warnings`).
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
            tracing::info!(target: "vezha_backend::grpc_modes::services", "a services event");
            tracing::info!(target: "vezha_backend::grpc_modes::agent_stream", "a stream event");
            tracing::info!(target: "vezha_backend::grpc_modes::util", "a utility event");
            tracing::info!(target: "vezha_backend::grpc_modes::nats_dispatch", "a dispatch event");
            tracing::info!(target: "vezha_backend::grpc_modes::enrolment", "an enrolment event");
            tracing::info!(target: "vezha_backend::grpc_modes::policy", "a policy event");
            tracing::info!(target: "vezha_backend::grpc_modes", "a root event");
        });
        buffer.text()
    }};
}

const SIBLINGS: [&str; 6] = [
    "a stream event",
    "a utility event",
    "a dispatch event",
    "an enrolment event",
    "a policy event",
    "a root event",
];

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_services_events_by_prefix() {
    // the old directive, as an operator wrote it before G1f: all seven lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    assert!(text.contains("a services event"), "{text}");
    for line in SIBLINGS {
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
fn qa_a_directive_on_the_services_child_alone_reaches_only_its_events() {
    let text = emitted_under!("warn,vezha_backend::grpc_modes::services=info");
    assert!(text.contains("a services event"), "{text}");
    for other in SIBLINGS {
        assert!(
            !text.contains(other),
            "the child's directive reaches `{other}`: {text}"
        );
    }
    // the services lines can be kept while the rest of the module is silenced
    let text = emitted_under!(
        "info,vezha_backend::grpc_modes=off,vezha_backend::grpc_modes::services=info"
    );
    assert!(text.contains("a services event"), "{text}");
    for other in SIBLINGS {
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
            line.contains("a services event") && line.contains("vezha_backend::grpc_modes")
        }),
        "{text}"
    );
}

/// The release note lists the events of this file: five (`info!` two, `warn!` one, `error!` two), no `debug!` or
/// `trace!`, no span, no `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_services_file_holds_the_five_events_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/services.rs")
        .expect("the corpus holds grpc_modes/services.rs")
        .1;
    let count = |needle: &str| production.matches(needle).count();
    assert_eq!(count("error!("), 2, "the error! events");
    assert_eq!(count("warn!("), 1, "the warn! events");
    assert_eq!(count("info!("), 2, "the info! events");
    for forbidden in [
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
            "`{forbidden}` in grpc_modes/services.rs changes the events of the release note"
        );
    }
}
