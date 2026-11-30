//! VEZHA-37 G1j (step d7 of the AgentHub cut): the log TARGET of the events of the moved registration group.
//!
//! A `tracing` event carries the module path of its call site as its target, so the seven events of the registration
//! blocks of `impl AgentHub` that moved from `grpc_modes.rs` into `grpc_modes/hub_registration.rs` have the target
//! `vezha_backend::grpc_modes::hub_registration` and not `vezha_backend::grpc_modes`. Same decision as for the policy,
//! enrolment, dispatch, utility, agent stream, services, commands, type and tunnels clusters (G1b to G1j): accept it once
//! for the whole series, with a release note per cut, no `target:` override. These tests pin the fact on the REAL code for
//! the two warnings (the process-wide capture is at WARN: the five `info!` are pinned by the whole-call table of the
//! corpus, `qa_g1c`), and the list of the events of the file (so that a new event is a decision about the release note):
//!
//! * `register_relaying` for a server whose live stream a newer one replaced again within the flap window logs the
//!   flap breaker's refusal; this was the "event that stays in the root" of `qa_g1b_target_tests` until this step moved it
//!   (that test names an event of `GrpcRuntimeState` now);
//! * `notify_replaced_stream` for a channel that stays full for the whole eviction bound logs the drop of the queued messages;
//! * the production text of the file holds exactly two `warn!` and five `info!` events and no `target:` override.

use super::*;
use crate::enrolment_otp_tests::capture_warnings;

/// The lines of the process-wide capture that name `subject` (the server id is a field of both events), trimmed.
fn lines_naming(subject: Uuid) -> Vec<String> {
    let subject = subject.to_string();
    capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&subject))
        .map(|line| line.trim_start().to_string())
        .collect()
}

#[tokio::test]
async fn qa_the_moved_flap_refusal_warning_has_the_hub_registration_target() {
    // the process-wide capture must stand BEFORE the first event of the test (see `capture_warnings`)
    capture_warnings();
    let server = Uuid::new_v4();
    let hub = AgentHub::new_with_flap_limit(0);
    let (old_tx, _old_rx) = mpsc::channel(8);
    let (new_tx, _new_rx) = mpsc::channel(8);
    hub.register(server, old_tx).await;
    hub.register(server, new_tx).await;
    let lines = lines_naming(server);
    assert_eq!(
        lines.len(),
        1,
        "exactly one warning names {server}: {lines:#?}"
    );
    let line = &lines[0];
    assert!(line.starts_with("WARN "), "the event is a warning: {line}");
    assert!(
        line.starts_with(
            "WARN vezha_backend::grpc_modes::hub_registration: agent stream replaced a live one again within the flap window"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.starts_with("WARN vezha_backend::grpc_modes: "),
        "the old target is not the target of the moved event: {line}"
    );
}

#[tokio::test(start_paused = true)]
async fn qa_the_moved_stayed_full_warning_has_the_hub_registration_target() {
    capture_warnings();
    let server = Uuid::new_v4();
    // a channel with room for one message that is already taken: the notice finds no room and is handed to the task that
    // waits for the eviction bound
    let (tx, _rx) = mpsc::channel(1);
    tx.try_send(Ok(stop_message(1, "fills the channel")))
        .expect("room for one");
    AgentHub::notify_replaced_stream(server, 3, tx.clone(), vec![Ok(stop_message(1, "queued"))]);
    // the clock is paused and auto-advances while every task is idle: the sleep ends AFTER the task's timeout (an
    // `advance` before the spawned task has been polled once would move the clock under a timeout not yet made)
    tokio::time::sleep(EVICTION_SEND_TIMEOUT + StdDuration::from_secs(1)).await;
    let mut lines = lines_naming(server);
    for _ in 0..100 {
        if !lines.is_empty() {
            break;
        }
        tokio::task::yield_now().await;
        lines = lines_naming(server);
    }
    assert_eq!(
        lines.len(),
        1,
        "exactly one warning names {server}: {lines:#?}"
    );
    let line = &lines[0];
    assert!(
        line.starts_with(
            "WARN vezha_backend::grpc_modes::hub_registration: the stream's channel stayed full: the messages queued for it"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.starts_with("WARN vezha_backend::grpc_modes: "),
        "the old target is not the target of the moved event: {line}"
    );
}

/// The release note lists the events of this file: two `warn!` and five `info!`, no `error!`, `debug!` or `trace!`, no
/// span, no `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_hub_registration_file_holds_the_seven_events_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/hub_registration.rs")
        .expect("the corpus holds grpc_modes/hub_registration.rs")
        .1;
    let count = |needle: &str| production.matches(needle).count();
    assert_eq!(count("warn!("), 2, "the warn! events");
    assert_eq!(count("info!("), 5, "the info! events");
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
            "`{forbidden}` in grpc_modes/hub_registration.rs changes the events of the release note"
        );
    }
}
