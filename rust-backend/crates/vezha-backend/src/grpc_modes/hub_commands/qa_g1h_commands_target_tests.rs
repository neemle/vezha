//! VEZHA-37 G1h (step d4 of the AgentHub cut): the log TARGET of the two events of the moved command group.
//!
//! A `tracing` event carries the module path of its call site as its target, so the two `warn!` events of the commands
//! group of `impl AgentHub` (which moved from `grpc_modes.rs` into `grpc_modes/hub_commands.rs`) have the target
//! `vezha_backend::grpc_modes::hub_commands` and not `vezha_backend::grpc_modes`. Same decision as for the policy,
//! enrolment, dispatch, utility, agent stream and services clusters (G1b to G1f): accept it once for the whole series,
//! with a release note per cut, no `target:` override. These tests pin the fact on the REAL code (both events are
//! reachable from a unit test through the hub's own methods), the consequence for a filter, and the list of the events (so
//! that a new event of this file is a decision about the release note):
//!
//! * `deliver_command_result` for a server that is not the one the command was sent to: `command_result from wrong
//!   server_id; dropping`;
//! * `evict_stuck_stream`, reached by `fire_command` at an agent whose channel is full for the whole bound: `agent stream
//!   dropped: a send to it found its channel full for the whole bound ...`;
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the child's events (prefix), a directive on
//!   the child alone reaches neither the root's events nor the siblings';
//! * the production text of the file holds exactly the two `warn!` events and no `target:` override.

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
async fn qa_the_moved_wrong_server_warning_has_the_hub_commands_target() {
    // the process-wide capture must stand BEFORE the first event of the test (see `capture_warnings`)
    capture_warnings();
    let marker = uuid::Uuid::new_v4();
    let hub = AgentHub::new();
    let (owner, intruder) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let command = uuid::Uuid::new_v4().to_string();
    let (waiter, mut result) = oneshot::channel();
    hub.command_waiters
        .write()
        .await
        .insert(command.clone(), (owner, 0, waiter));
    // the REAL `deliver_command_result`; the span names the marker, so the line is found among those of other tests
    hub.deliver_command_result(&command, grpc::CommandResult::default(), intruder)
        .instrument(tracing::warn_span!("g1h_commands_probe", %marker))
        .await;
    // the behaviour is untouched: nothing reached the waiter
    assert!(result.try_recv().is_err(), "the waiter got nothing");
    let lines = lines_naming(&marker.to_string());
    assert_eq!(lines.len(), 1, "one warning names {marker}: {lines:#?}");
    let line = &lines[0];
    assert!(line.starts_with("WARN "), "the event is a warning: {line}");
    assert!(
        line.contains(
            "}: vezha_backend::grpc_modes::hub_commands: command_result from wrong server_id; dropping"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.contains("vezha_backend::grpc_modes: command_result from wrong server_id"),
        "the old target is not the target of the moved event: {line}"
    );
}

#[tokio::test]
async fn qa_the_moved_stuck_stream_warning_has_the_hub_commands_target() {
    capture_warnings();
    let marker = uuid::Uuid::new_v4();
    let hub = AgentHub::new();
    hub.set_agent_send_timeout(StdDuration::from_millis(100));
    let id = uuid::Uuid::new_v4();
    let (tx, _agent_side) = mpsc::channel(2);
    let held = tx.clone();
    let _registration = hub.register(id, tx).await;
    // the agent stops reading: fill what is left of the channel
    while held
        .try_send(Ok(grpc::ServerToAgent { payload: None }))
        .is_ok()
    {}
    // the REAL `fire_command` -> `send_bounded` -> `evict_stuck_stream`
    let error = hub
        .fire_command(id, 9, HashMap::new())
        .instrument(tracing::warn_span!("g1h_commands_probe", %marker))
        .await
        .expect_err("a stuck agent fails the call");
    assert_eq!(error, AGENT_STUCK_ERROR);
    assert!(!hub.is_online(id).await, "the stuck stream was dropped");
    let lines = lines_naming(&marker.to_string());
    assert_eq!(lines.len(), 1, "one warning names {marker}: {lines:#?}");
    let line = &lines[0];
    assert!(line.starts_with("WARN "), "the event is a warning: {line}");
    assert!(
        line.contains(
            "}: vezha_backend::grpc_modes::hub_commands: agent stream dropped: a send to it"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.contains("vezha_backend::grpc_modes: agent stream dropped"),
        "the old target is not the target of the moved event: {line}"
    );
}

/// The text a subscriber built from `directives` wrote for one commands event, one services event, one agent stream
/// event and one root event, from call sites of their own (one macro expansion per case: a scoped subscriber loses
/// events of a call site that another test thread reaches at the same time, see `capture_warnings`).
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
            tracing::info!(target: "vezha_backend::grpc_modes::hub_commands", "a commands event");
            tracing::info!(target: "vezha_backend::grpc_modes::services", "a services event");
            tracing::info!(target: "vezha_backend::grpc_modes::agent_stream", "a stream event");
            tracing::info!(target: "vezha_backend::grpc_modes", "a root event");
        });
        buffer.text()
    }};
}

const SIBLINGS: [&str; 3] = ["a services event", "a stream event", "a root event"];

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_commands_events_by_prefix() {
    // the old directive, as an operator wrote it before G1h: all four lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    assert!(text.contains("a commands event"), "{text}");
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
fn qa_a_directive_on_the_commands_child_alone_reaches_only_its_events() {
    let text = emitted_under!("warn,vezha_backend::grpc_modes::hub_commands=info");
    assert!(text.contains("a commands event"), "{text}");
    for other in SIBLINGS {
        assert!(
            !text.contains(other),
            "the child's directive reaches `{other}`: {text}"
        );
    }
    // the commands lines can be kept while the rest of the module is silenced
    let text = emitted_under!(
        "info,vezha_backend::grpc_modes=off,vezha_backend::grpc_modes::hub_commands=info"
    );
    assert!(text.contains("a commands event"), "{text}");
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
            line.contains("a commands event") && line.contains("vezha_backend::grpc_modes")
        }),
        "{text}"
    );
}

/// The release note lists the events of this file: two `warn!`, no `info!`, `error!`, `debug!` or `trace!`, no span, no
/// `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_hub_commands_file_holds_the_two_events_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/hub_commands.rs")
        .expect("the corpus holds grpc_modes/hub_commands.rs")
        .1;
    let count = |needle: &str| production.matches(needle).count();
    assert_eq!(count("warn!("), 2, "the warn! events");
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
            "`{forbidden}` in grpc_modes/hub_commands.rs changes the events of the release note"
        );
    }
}
