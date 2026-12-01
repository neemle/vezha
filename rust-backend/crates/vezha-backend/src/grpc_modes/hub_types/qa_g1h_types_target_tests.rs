//! VEZHA-37 G1h (step d1 of the AgentHub cut): the log TARGET of the two events of the moved type files.
//!
//! A `tracing` event carries the module path of its call site as its target, so the one `warn!` of `PublishGate::run`
//! (which moved from `grpc_modes.rs` into `grpc_modes/hub_types.rs`) has the target `vezha_backend::grpc_modes::hub_types`
//! and the one `warn!` of the `Drop` of `TunnelGuard` (moved into `grpc_modes/tunnel_guard.rs`) has the target
//! `vezha_backend::grpc_modes::tunnel_guard`, and neither has `vezha_backend::grpc_modes` any more. `eviction.rs` makes
//! no event. Same decision as for the policy, enrolment, dispatch, utility, agent stream, services and commands clusters
//! (G1b to G1h): accept it once for the whole series, with a release note per cut, no `target:` override. These tests pin
//! the fact on the REAL code, the consequence for a filter, and the list of the events (so that a new event of these
//! files is a decision about the release note):
//!
//! * the real `PublishGate::run` with a publish that never finishes: `a publish held the agent stream for the whole bound
//!   ...` carries the hub_types target;
//! * the real `Drop` of a `TunnelGuard` whose registry lock is held, on a thread with no tokio runtime: `TunnelGuard
//!   dropped outside a tokio runtime; entry not removed` carries the tunnel_guard target;
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the children's events (prefix), a directive
//!   on one child alone reaches neither the root's events nor the siblings';
//! * the production text of each file holds exactly the events of the release note and no `target:` override.

use super::*;
use crate::enrolment_otp_tests::{LogBuffer, capture_warnings};
use tracing::Instrument;
use tracing_subscriber::EnvFilter;

/// The lines of the process-wide capture that name `marker` (the span of the probe carries it), trimmed.
fn lines_naming(marker: &str) -> Vec<String> {
    capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(marker))
        .map(|line| line.trim_start().to_string())
        .collect()
}

#[tokio::test]
async fn qa_the_moved_publish_bound_warning_has_the_hub_types_target() {
    // the process-wide capture must stand BEFORE the first event of the test (see `capture_warnings`)
    capture_warnings();
    let marker = uuid::Uuid::new_v4();
    let gate = PublishGate::new(StdDuration::from_millis(30));
    let dropped = AtomicU64::new(0);
    // the REAL `PublishGate::run`; the span names the marker, so the line is found among those of other tests
    let published = gate
        .run(&dropped, "g1h probe", std::future::pending::<bool>())
        .instrument(tracing::warn_span!("g1h_types_probe", %marker))
        .await;
    // the behaviour is untouched: the publish was cancelled and counted
    assert!(!published);
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    let lines = lines_naming(&marker.to_string());
    assert_eq!(lines.len(), 1, "one warning names {marker}: {lines:#?}");
    let line = &lines[0];
    assert!(line.starts_with("WARN "), "the event is a warning: {line}");
    assert!(
        line.contains(
            "}: vezha_backend::grpc_modes::hub_types: a publish held the agent stream for the whole bound"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.contains("vezha_backend::grpc_modes: a publish held"),
        "the old target is not the target of the moved event: {line}"
    );
}

#[test]
fn qa_the_moved_tunnel_guard_warning_has_the_tunnel_guard_target() {
    capture_warnings();
    let marker = uuid::Uuid::new_v4();
    let senders = Arc::new(RwLock::new(HashMap::new()));
    let guard = crate::grpc_modes::TunnelGuard {
        senders: senders.clone(),
        session_id: "g1h-probe".to_string(),
        stream_ended: Arc::new(AtomicBool::new(false)),
        stall: Arc::new(StallSignal::default()),
        server_id: uuid::Uuid::new_v4(),
        generation: None,
        input_mode: Arc::new(AtomicU8::new(0)),
    };
    // the registry lock is held (the fast path fails) and no tokio runtime is on this thread (the slow path cannot spawn)
    let held = senders.try_write().expect("the lock is free");
    // the REAL `Drop` of the guard
    tracing::warn_span!("g1h_types_probe", %marker).in_scope(|| drop(guard));
    drop(held);
    let lines = lines_naming(&marker.to_string());
    assert_eq!(lines.len(), 1, "one warning names {marker}: {lines:#?}");
    let line = &lines[0];
    assert!(line.starts_with("WARN "), "the event is a warning: {line}");
    assert!(
        line.contains(
            "}: vezha_backend::grpc_modes::tunnel_guard: TunnelGuard dropped outside a tokio runtime; entry not removed"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.contains("vezha_backend::grpc_modes: TunnelGuard dropped"),
        "the old target is not the target of the moved event: {line}"
    );
}

/// The text a subscriber built from `directives` wrote for one event of each of the two children, of the commands child,
/// of the services child and of the root, from call sites of their own (one macro expansion per case: a scoped
/// subscriber loses events of a call site that another test thread reaches at the same time, see `capture_warnings`).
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
            tracing::info!(target: "vezha_backend::grpc_modes::hub_types", "a types event");
            tracing::info!(target: "vezha_backend::grpc_modes::tunnel_guard", "a guard event");
            tracing::info!(target: "vezha_backend::grpc_modes::hub_commands", "a commands event");
            tracing::info!(target: "vezha_backend::grpc_modes::services", "a services event");
            tracing::info!(target: "vezha_backend::grpc_modes", "a root event");
        });
        buffer.text()
    }};
}

const ALL: [&str; 5] = [
    "a types event",
    "a guard event",
    "a commands event",
    "a services event",
    "a root event",
];

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_type_file_events_by_prefix() {
    // the old directive, as an operator wrote it before G1h: all five lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    for line in ALL {
        assert!(text.contains(line), "`{line}` is missing: {text}");
    }
    // turned DOWN or off, it silences the children too
    let text = emitted_under!("info,vezha_backend::grpc_modes=warn");
    assert_eq!(
        text, "",
        "the parent's level applies to the children: {text}"
    );
    let text = emitted_under!("info,vezha_backend::grpc_modes=off");
    assert_eq!(text, "", "off on the parent is off for the children");
}

#[test]
fn qa_a_directive_on_one_type_file_alone_reaches_only_its_events() {
    // one macro expansion per case (see `emitted_under`)
    let text = emitted_under!("warn,vezha_backend::grpc_modes::hub_types=info");
    assert!(text.contains("a types event"), "{text}");
    for other in ALL.iter().filter(|line| **line != "a types event") {
        assert!(
            !text.contains(other),
            "a directive on hub_types reaches `{other}`: {text}"
        );
    }
    let text = emitted_under!("warn,vezha_backend::grpc_modes::tunnel_guard=info");
    assert!(text.contains("a guard event"), "{text}");
    for other in ALL.iter().filter(|line| **line != "a guard event") {
        assert!(
            !text.contains(other),
            "a directive on tunnel_guard reaches `{other}`: {text}"
        );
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
    // the unanchored substring of the e2e scan (`/DEBUG vezha_backend::grpc_modes/`) finds the children's lines too
    for own in ["a types event", "a guard event"] {
        assert!(
            text.lines()
                .any(|line| line.contains(own) && line.contains("vezha_backend::grpc_modes")),
            "{text}"
        );
    }
}

/// The release note lists the events of these files: three `warn!` in `hub_types.rs` (`PublishGate::run`, and since G1j
/// step d1-rest the two of `publish_closed_batch`), one in `tunnel_guard.rs`, none in `eviction.rs`; no `info!`, `error!`,
/// `debug!` or `trace!`, no span, no `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_type_files_hold_the_two_events_of_the_release_note() {
    for (path, warns) in [
        ("grpc_modes/hub_types.rs", 3),
        ("grpc_modes/tunnel_guard.rs", 1),
        ("grpc_modes/eviction.rs", 0),
    ] {
        let production = crate::source_corpus::grpc_modes_production_files()
            .into_iter()
            .find(|(candidate, _)| *candidate == path)
            .unwrap_or_else(|| panic!("the corpus holds {path}"))
            .1;
        let count = |needle: &str| production.matches(needle).count();
        assert_eq!(count("warn!("), warns, "the warn! events of {path}");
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
                "`{forbidden}` in {path} changes the events of the release note"
            );
        }
    }
}
