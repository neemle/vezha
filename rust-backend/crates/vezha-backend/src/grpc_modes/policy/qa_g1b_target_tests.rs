//! VEZHA-37 G1b QA: the log TARGET of the moved policy code.
//!
//! A `tracing` event carries the module path of its call site as its target, so every event of the policy cluster
//! (which moved from `grpc_modes.rs` into `grpc_modes/policy.rs` in G1b) now has the target
//! `vezha_backend::grpc_modes::policy` and not `vezha_backend::grpc_modes`. These tests pin that fact, on the REAL
//! code (a moved event of the policy cluster and a moved event of the runtime state, which must not carry the target of
//! the root's own test seam: since VEZHA-37 G1k no production event stays in the root), and the consequence for a
//! filter:
//!
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the child's events (the target of a
//!   filter is matched as a prefix), so a `RUST_LOG` written for the old target keeps its effect;
//! * a directive on the child alone does NOT reach the root's events (an operator who wants only the policy lines);
//! * what does stop matching is a consumer that compares the target as a whole string (equality, an anchored regex,
//!   a log-pipeline label): see `## VEZHA-37 G1b QA and TL review` in rust-backend/TESTING.md for the repo-wide
//!   search (there is none in the repository).
//!
//! The filter cases emit from call sites of their OWN (one macro expansion per case): a scoped subscriber loses
//! events of a call site that another test thread reaches at the same time (see `capture_warnings`).

use super::*;
use crate::enrolment_otp_tests::{LogBuffer, capture_warnings};
use tracing::Instrument;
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
async fn qa_the_moved_policy_warning_has_the_policy_target_and_a_root_warning_keeps_the_root_target()
 {
    // the process-wide capture must stand BEFORE the first event of this test: it is installed by whichever test asks
    // first, and an event emitted earlier is lost (this test passed in a full run, where another test had installed
    // it, and failed alone: found by the planted-failure run of the QA of G1b)
    capture_warnings();
    // a warning of the moved cluster: `note_ip_mismatch`
    let moved = Uuid::new_v4();
    note_ip_mismatch(moved, "198.51.100.9", "203.0.113.1");
    let line = warning_line_about(moved);
    assert!(
        line.starts_with("WARN vezha_backend::grpc_modes::policy: "),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.starts_with("WARN vezha_backend::grpc_modes: "),
        "the old target is not the target of the moved event: {line}"
    );
    // the root's own target (VEZHA-37 G1k, step d8, the last cut: NO production event stays in the root any more. History
    // of this half: G1c moved the legacy-hello admission note it used first to `grpc_modes/enrolment.rs`; G1d moved the
    // tunnel dispatch's drop of an invalid container id that replaced it to `grpc_modes/nats_dispatch.rs`; G1j d7 moved the
    // hub's flap-breaker refusal that replaced that one to `grpc_modes/hub_registration.rs`; the failure log of
    // `GrpcRuntimeState::db()` that replaced it carried the root's target until d8 moved it, with `GrpcRuntimeState`, to
    // `grpc_modes/runtime_state.rs`.) What the root can hold is the `#[cfg(test)]` seam `emit_root_target_probe`, one
    // `warn!` whose call site IS the root: it pins the ROOT's target (weaker than a real call site, the only thing the root
    // can emit), and the real failure log of `db()`, a moved event on the real code, must carry another target than the
    // seam's: that is what this half was always for (the target of a moved event is not the root's).
    let seam = Uuid::new_v4();
    crate::grpc_modes::emit_root_target_probe(seam);
    let seam_line = warning_line_about(seam);
    assert!(
        seam_line.starts_with("WARN vezha_backend::grpc_modes: "),
        "an event of the root keeps the root's target: {seam_line}"
    );
    assert!(
        !seam_line.contains("vezha_backend::grpc_modes::"),
        "the root's event names no child module: {seam_line}"
    );
    let stayed = Uuid::new_v4();
    let fake = crate::db_fault_harness::FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = crate::PgPool::new(fake.url(), "vezha-g1b-root-probe")
        .await
        .unwrap();
    fake.cut();
    for _ in 0..500 {
        if pool.all_connections_closed() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let app = crate::http_harness::TestApp::unconnected().await;
    let runtime = GrpcRuntimeState::new(
        pool,
        app.state.agent_hub.clone(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
    );
    let answer = runtime
        .db()
        .instrument(tracing::error_span!("g1b_root_probe", marker = %stayed))
        .await;
    assert!(
        answer.is_err(),
        "premise: the pool cannot hand out a client"
    );
    // the pool logs its own cause in the same span; the line of `db()` is the one that names the failure
    let marker = stayed.to_string();
    let lines: Vec<String> = capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&marker) && line.contains("business database unavailable"))
        .map(|line| line.trim_start().to_string())
        .collect();
    assert_eq!(lines.len(), 1, "exactly one line from db(): {lines:#?}");
    let line = &lines[0];
    assert!(
        line.starts_with("ERROR g1b_root_probe{marker=")
            && line.contains(
                "}: vezha_backend::grpc_modes::runtime_state: grpc: business database unavailable"
            ),
        "a moved event of the runtime state has the target of its new module: {line}"
    );
    // the target of a moved event is not the root's: the two lines name different targets
    let target_of = |line: &str| {
        let at = line.find("vezha_backend::").expect("a target");
        line[at..]
            .split(": ")
            .next()
            .unwrap_or_default()
            .to_string()
    };
    assert_ne!(
        target_of(line),
        target_of(&seam_line),
        "a moved event carries the root's target: {line} / {seam_line}"
    );
}

/// The text a subscriber built from `directives` wrote for one moved event and one root event, from call sites
/// of its own.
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
            tracing::info!(target: "vezha_backend::grpc_modes::policy", "a moved event");
            tracing::info!(target: "vezha_backend::grpc_modes", "a root event");
        });
        buffer.text()
    }};
}

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_moved_events_by_prefix() {
    // the old directive, as an operator wrote it before G1b: both lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    assert!(
        text.contains("a moved event"),
        "prefix reaches the child: {text}"
    );
    assert!(text.contains("a root event"), "{text}");
    // and the old directive turned DOWN silences the child too (it matched the policy events before the move as
    // well: they were in the module the directive names)
    let text = emitted_under!("info,vezha_backend::grpc_modes=warn");
    assert!(
        !text.contains("a moved event") && !text.contains("a root event"),
        "the parent's level applies to the child: {text}"
    );
    let text = emitted_under!("info,vezha_backend::grpc_modes=off");
    assert_eq!(text, "", "off on the parent is off for the child");
}

#[test]
fn qa_a_directive_on_the_child_alone_reaches_only_the_moved_events() {
    let text = emitted_under!("warn,vezha_backend::grpc_modes::policy=info");
    assert!(text.contains("a moved event"), "{text}");
    assert!(
        !text.contains("a root event"),
        "the child's directive does not reach the root's events: {text}"
    );
    // the more specific directive wins over the parent's: the policy lines can be kept while the rest of the
    // module is silenced, a thing the old single target could not express
    let text =
        emitted_under!("info,vezha_backend::grpc_modes=off,vezha_backend::grpc_modes::policy=info");
    assert!(text.contains("a moved event"), "{text}");
    assert!(!text.contains("a root event"), "{text}");
}

#[test]
fn qa_an_exact_match_on_the_old_target_string_no_longer_finds_the_moved_events() {
    // what a consumer that compares the whole target text sees: the moved events do not carry the old target
    let text = emitted_under!("info");
    let moved = text
        .lines()
        .find(|line| line.contains("a moved event"))
        .expect("the moved event");
    let root = text
        .lines()
        .find(|line| line.contains("a root event"))
        .expect("the root event");
    assert!(
        moved
            .trim_start()
            .starts_with("INFO vezha_backend::grpc_modes::policy: ")
    );
    assert!(
        root.trim_start()
            .starts_with("INFO vezha_backend::grpc_modes: ")
    );
    // an anchored match on `INFO vezha_backend::grpc_modes: ` finds the root's line and not the moved one
    let anchored = "INFO vezha_backend::grpc_modes: ";
    assert!(root.trim_start().starts_with(anchored));
    assert!(!moved.trim_start().starts_with(anchored));
    // an unanchored match on the module name (the e2e scan `/DEBUG vezha_backend::grpc_modes/`) finds both
    assert!(
        moved.contains("vezha_backend::grpc_modes") && root.contains("vezha_backend::grpc_modes")
    );
}
