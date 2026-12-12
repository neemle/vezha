//! VEZHA-208 E-UX2, F-1 of the E-UX1 QA: the message loop must remember the sentence the Welcome logged
//! about an ignored stream, or the "one warning per change" promise holds only for streams that began
//! Active. The sentence travels from the Welcome into the loop through `stream_session`; these tests
//! build the session the way `run_stream` does and feed the loop the refreshes of the live repro
//! (`e2e-agent-stats01`: ignored for the licence, then paused, then licensed).
//!
//! Planted failures: `stream_session` passes `None`; the loop starts with `None` instead of the
//! session's sentence; the rule ignores the remembered sentence.

use super::super::proto::{
    server_to_agent, IgnoreReason, IngestMode, PolicyUpdate, ServerToAgent, Welcome,
};
use super::test_support::real_session;
use super::{initial_knobs, serve_messages, stream_session};
use std::sync::{Arc, Mutex};

const LICENCE: i32 = IgnoreReason::LicenseExpired as i32;
const PAUSED: i32 = IgnoreReason::PlatformPaused as i32;

#[derive(Clone)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    // the one global subscriber of the test process first (E-CONT-10: see process/docker_econt4_body_tests.rs)
    crate::config::install_global_log_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::subscriber::set_default(subscriber), buf)
}

fn welcome(mode: IngestMode, reasons: &[i32]) -> Welcome {
    Welcome {
        ingest_mode: mode as i32,
        ignore_reasons: reasons.to_vec(),
        ..Default::default()
    }
}

fn refresh(mode: IngestMode, reasons: &[i32]) -> Result<ServerToAgent, tonic::Status> {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::PolicyUpdate(PolicyUpdate {
            ingest_mode: mode as i32,
            ignore_reasons: reasons.to_vec(),
            ..Default::default()
        })),
    })
}

/// The warnings the loop logged for the refreshes, after a Welcome of the given kind. Only the
/// warning lines of the notice (the loop's `Policy update:` info lines are not counted).
async fn warnings_after(
    opened_by: &Welcome,
    refreshes: Vec<Result<ServerToAgent, tonic::Status>>,
) -> Vec<String> {
    let (_guard, buf) = capture_logs();
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let (parts, _ingest) = real_session(tx, Default::default());
    let knobs = initial_knobs(opened_by, 10);
    let session = stream_session(opened_by, parts.tx, parts.commands, knobs, parts.collectors);
    let mut stream = tokio_stream::iter(refreshes);
    serve_messages(&mut stream, session)
        .await
        .map_err(|e| e.to_string())
        .expect("a closed stream ends cleanly");
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    text.lines()
        .filter(|l| l.contains("WARN") && l.contains("IGNORE"))
        .map(str::to_string)
        .collect()
}

/// The repro of the QA, as the loop runs it: a stream that began ignored for the licence; the
/// refreshes repeat it (silent), then the platform pauses the server (a change: said), the refreshes
/// repeat that (silent), then the licence is issued and only the pause is left (a change: said).
#[tokio::test(flavor = "current_thread")]
async fn a_stream_that_began_ignored_says_each_change_of_its_reasons_once() {
    let warnings = warnings_after(
        &welcome(IngestMode::Ignore, &[LICENCE]),
        vec![
            refresh(IngestMode::Ignore, &[LICENCE]),
            refresh(IngestMode::Ignore, &[LICENCE]),
            refresh(IngestMode::Ignore, &[LICENCE, PAUSED]),
            refresh(IngestMode::Ignore, &[LICENCE, PAUSED]),
            refresh(IngestMode::Ignore, &[PAUSED]),
            refresh(IngestMode::Ignore, &[PAUSED]),
        ],
    )
    .await;
    assert_eq!(
        warnings.len(),
        2,
        "the two changes after the Welcome, and no repeat: {warnings:#?}"
    );
    assert!(
        warnings[0].contains("paused this server") && warnings[0].contains("no active licence"),
        "{}",
        warnings[0]
    );
    assert!(
        warnings[1].contains("paused this server") && !warnings[1].contains("no active licence"),
        "{}",
        warnings[1]
    );
}

/// The refreshes that only repeat the Welcome's sentence say nothing (the first refresh of a stream
/// that began ignored is not announced a second time).
#[tokio::test(flavor = "current_thread")]
async fn refreshes_that_repeat_the_welcome_are_silent() {
    let warnings = warnings_after(
        &welcome(IngestMode::Ignore, &[LICENCE]),
        vec![
            refresh(IngestMode::Ignore, &[LICENCE]),
            refresh(IngestMode::Ignore, &[LICENCE]),
        ],
    )
    .await;
    assert!(warnings.is_empty(), "{warnings:#?}");
}

/// A stream that began Active is unchanged: the turn to Ignore is one warning, a repeat is silent.
#[tokio::test(flavor = "current_thread")]
async fn a_stream_that_began_active_still_says_the_turn_to_ignore_once() {
    let warnings = warnings_after(
        &welcome(IngestMode::Active, &[]),
        vec![
            refresh(IngestMode::Active, &[]),
            refresh(IngestMode::Ignore, &[LICENCE]),
            refresh(IngestMode::Ignore, &[LICENCE]),
        ],
    )
    .await;
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
}
