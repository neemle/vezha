//! VEZHA-37 G1e (cut a): the log TARGET of the moved agent stream helpers and loop.
//!
//! A `tracing` event carries the module path of its call site as its target, so the five events of the agent stream
//! code (which moved from `grpc_modes.rs` into `grpc_modes/agent_stream.rs` in G1e) have the target
//! `vezha_backend::grpc_modes::agent_stream` and not `vezha_backend::grpc_modes`. Same decision as for the policy,
//! enrolment, dispatch and utility clusters (G1b, G1c, G1d, G1e cut b): accept it once for the whole series, with a
//! release note per cut, no `target:` override. These tests pin the fact on the REAL code, the consequence for a
//! filter, and the list of the events (so that a new event of this file is a decision about the release note):
//!
//! * the real `screen_telemetry` warning (a duplicate sequence number is dropped at ingress, the first drop of a
//!   stream is written at once) carries the new target. The other two warnings are not pinned on the real code on
//!   purpose: the refusal of an oversized tunnel frame is bounded by a process-wide `LogGate` (one line per minute for
//!   the whole test process, which the tests of the message limits reach too, so a pin that needed that line would
//!   depend on the order of the tests) and the first-message warning needs a tonic stream that fails to decode; the two
//!   `agent stream cancelled` events need a live stream evicted by a newer one. The text pin below counts all five
//!   call sites;
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the child's events (prefix), a
//!   directive on the child alone reaches neither the root's events nor the siblings';
//! * the production text of the file holds exactly the five events of the release note (`warn!` three, `info!` two)
//!   and no `target:` override.

use super::*;
use crate::enrolment_otp_tests::{LogBuffer, capture_warnings};
use tracing_subscriber::EnvFilter;

#[test]
fn qa_the_moved_telemetry_drop_warning_has_the_agent_stream_target() {
    // the process-wide capture must stand BEFORE the first event of the test (see `capture_warnings`)
    capture_warnings();
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let mut ingest = StreamIngest::new(tokio::time::Instant::now());
    // the first frame of the stream is accepted; the same sequence number again is dropped as a duplicate, and the
    // first drop of a stream is written at once (through the REAL `screen_telemetry`)
    let mut first = grpc::TelemetrySample {
        seq: 1,
        ..Default::default()
    };
    assert!(screen_telemetry(&hub, server, 1, &mut first, &mut ingest));
    let mut again = grpc::TelemetrySample {
        seq: 1,
        ..Default::default()
    };
    assert!(!screen_telemetry(&hub, server, 1, &mut again, &mut ingest));
    let server = server.to_string();
    let lines: Vec<String> = capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&server))
        .map(|line| line.trim_start().to_string())
        .collect();
    assert_eq!(lines.len(), 1, "one warning names {server}: {lines:#?}");
    let line = &lines[0];
    assert!(
        line.starts_with("WARN vezha_backend::grpc_modes::agent_stream: "),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.starts_with("WARN vezha_backend::grpc_modes: "),
        "the old target is not the target of the moved event: {line}"
    );
    assert!(
        line.contains("agent telemetry dropped at ingress since the last line of this stream"),
        "{line}"
    );
}

/// The text a subscriber built from `directives` wrote for one stream event, one utility event, one dispatch event, one
/// enrolment event, one policy event and one root event, from call sites of their own (one macro expansion per case: a
/// scoped subscriber loses events of a call site that another test thread reaches at the same time, see
/// `capture_warnings`).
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

const SIBLINGS: [&str; 5] = [
    "a utility event",
    "a dispatch event",
    "an enrolment event",
    "a policy event",
    "a root event",
];

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_stream_events_by_prefix() {
    // the old directive, as an operator wrote it before G1e: all six lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    assert!(text.contains("a stream event"), "{text}");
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
fn qa_a_directive_on_the_agent_stream_child_alone_reaches_only_its_events() {
    let text = emitted_under!("warn,vezha_backend::grpc_modes::agent_stream=info");
    assert!(text.contains("a stream event"), "{text}");
    for other in SIBLINGS {
        assert!(
            !text.contains(other),
            "the child's directive reaches `{other}`: {text}"
        );
    }
    // the stream lines can be kept while the rest of the module is silenced
    let text = emitted_under!(
        "info,vezha_backend::grpc_modes=off,vezha_backend::grpc_modes::agent_stream=info"
    );
    assert!(text.contains("a stream event"), "{text}");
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
            line.contains("a stream event") && line.contains("vezha_backend::grpc_modes")
        }),
        "{text}"
    );
}

/// The release note lists the events of this file: five (`warn!` three, `info!` two), no `error!`, `debug!` or `trace!`,
/// no span, no `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_agent_stream_file_holds_the_five_events_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/agent_stream.rs")
        .expect("the corpus holds grpc_modes/agent_stream.rs")
        .1;
    let count = |needle: &str| production.matches(needle).count();
    assert_eq!(count("warn!("), 3, "the warn! events");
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
            "`{forbidden}` in grpc_modes/agent_stream.rs changes the events of the release note"
        );
    }
}
