//! VEZHA-37 G1i (step d6a of the AgentHub cut): the log TARGET of the one event of the moved tunnels blocks.
//!
//! A `tracing` event carries the module path of its call site as its target, so the one `warn!` of the tunnels blocks of
//! `impl AgentHub` that moved from `grpc_modes.rs` into `grpc_modes/hub_tunnels.rs` (`close_stalled_tunnel`: `tunnel
//! closed: its consumer did not read for the whole bound while its channel was full`) has the target
//! `vezha_backend::grpc_modes::hub_tunnels` and not `vezha_backend::grpc_modes`. Same decision as for the policy,
//! enrolment, dispatch, utility, agent stream, services, commands and type clusters (G1b to G1h): accept it once for the
//! whole series, with a release note per cut, no `target:` override. These tests pin the fact on the REAL code, the
//! consequence for a filter, and the list of the events (so that a new event of this file is a decision about the release
//! note):
//!
//! * `deliver_tunnel_data` to a session whose consumer does not read for the whole bound: the real
//!   `close_stalled_tunnel` logs the warning, with the hub_tunnels target;
//! * a directive on the PARENT (`vezha_backend::grpc_modes=..`) still reaches the child's event (prefix), a directive on
//!   the child alone reaches neither the root's events nor the siblings';
//! * the production text of the file holds exactly the one `warn!` event and no `target:` override.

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
async fn qa_the_moved_stalled_tunnel_warning_has_the_hub_tunnels_target() {
    // the process-wide capture must stand BEFORE the first event of the test (see `capture_warnings`)
    capture_warnings();
    let marker = uuid::Uuid::new_v4();
    let hub = AgentHub::new();
    hub.set_tunnel_send_timeout(StdDuration::from_millis(100));
    let server = uuid::Uuid::new_v4();
    let (stream_tx, _stream_rx) = mpsc::channel(16);
    let _registration = hub.register(server, stream_tx).await;
    let session = format!("g1i-{marker}");
    // a consumer with room for ONE frame that never reads
    let (tx, _consumer) = mpsc::channel::<Vec<u8>>(1);
    let _guard = hub
        .register_tunnel_with_stop(server, session.clone(), tx, Some(9))
        .await;
    assert_eq!(hub.tunnel_count().await, 1);
    hub.deliver_tunnel_data(&session, b"fills the channel".to_vec(), server)
        .await;
    // the REAL `deliver_tunnel_data` -> `close_stalled_tunnel`; the span names the marker, so the line is found among those
    // of other tests
    hub.deliver_tunnel_data(&session, b"finds no room".to_vec(), server)
        .instrument(tracing::warn_span!("g1i_tunnels_probe", %marker))
        .await;
    // the behaviour is untouched: the stalled tunnel is gone and counted once
    assert_eq!(hub.tunnel_count().await, 0, "the stalled tunnel was closed");
    assert_eq!(hub.tunnel_relay_stats().stalled_closed, 1);
    let lines = lines_naming(&marker.to_string());
    assert_eq!(lines.len(), 1, "one warning names {marker}: {lines:#?}");
    let line = &lines[0];
    assert!(line.starts_with("WARN "), "the event is a warning: {line}");
    assert!(
        line.contains(
            "}: vezha_backend::grpc_modes::hub_tunnels: tunnel closed: its consumer did not read"
        ),
        "the moved warning names the new module: {line}"
    );
    assert!(
        !line.contains("vezha_backend::grpc_modes: tunnel closed"),
        "the old target is not the target of the moved event: {line}"
    );
}

/// The text a subscriber built from `directives` wrote for one tunnels event, one commands event, one services event and
/// one root event, from call sites of their own (one macro expansion per case: a scoped subscriber loses events of a call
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
            tracing::info!(target: "vezha_backend::grpc_modes::hub_tunnels", "a tunnels event");
            tracing::info!(target: "vezha_backend::grpc_modes::hub_commands", "a commands event");
            tracing::info!(target: "vezha_backend::grpc_modes::services", "a services event");
            tracing::info!(target: "vezha_backend::grpc_modes", "a root event");
        });
        buffer.text()
    }};
}

const SIBLINGS: [&str; 3] = ["a commands event", "a services event", "a root event"];

#[test]
fn qa_a_directive_on_the_old_target_still_reaches_the_tunnels_event_by_prefix() {
    // the old directive, as an operator wrote it before G1i: all four lines are there
    let text = emitted_under!("warn,vezha_backend::grpc_modes=info");
    assert!(text.contains("a tunnels event"), "{text}");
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
fn qa_a_directive_on_the_tunnels_child_alone_reaches_only_its_event() {
    let text = emitted_under!("warn,vezha_backend::grpc_modes::hub_tunnels=info");
    assert!(text.contains("a tunnels event"), "{text}");
    for other in SIBLINGS {
        assert!(
            !text.contains(other),
            "the child's directive reaches `{other}`: {text}"
        );
    }
    // the tunnels line can be kept while the rest of the module is silenced
    let text = emitted_under!(
        "info,vezha_backend::grpc_modes=off,vezha_backend::grpc_modes::hub_tunnels=info"
    );
    assert!(text.contains("a tunnels event"), "{text}");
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
            line.contains("a tunnels event") && line.contains("vezha_backend::grpc_modes")
        }),
        "{text}"
    );
}

/// The release note lists the events of this file: one `warn!`, no `info!`, `error!`, `debug!` or `trace!`, no span, no
/// `#[instrument]`, no `target:` override. A new event is a new line of the note.
#[test]
fn qa_the_hub_tunnels_file_holds_the_one_event_of_the_release_note() {
    let production = crate::source_corpus::grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/hub_tunnels.rs")
        .expect("the corpus holds grpc_modes/hub_tunnels.rs")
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
            "`{forbidden}` in grpc_modes/hub_tunnels.rs changes the events of the release note"
        );
    }
}
