//! VEZHA-250 QA: the message loop of a stream, fed from a list instead of a server. What ends the
//! stream decides the reconnect pacing (`reconnect`): `SessionEvicted` must end it as `Evicted`,
//! every other end as `Closed`.

use super::super::proto::{
    server_to_agent, IngestMode, PolicyUpdate, ServerToAgent, SessionEvicted,
};
use super::super::reconnect::StreamEnd;
use super::serve_messages;
use super::test_support::real_session;
use std::sync::atomic::Ordering;

fn msg(payload: server_to_agent::Payload) -> Result<ServerToAgent, tonic::Status> {
    Ok(ServerToAgent {
        payload: Some(payload),
    })
}

fn policy(mode: IngestMode) -> Result<ServerToAgent, tonic::Status> {
    msg(server_to_agent::Payload::PolicyUpdate(PolicyUpdate {
        ingest_mode: mode as i32,
        ..Default::default()
    }))
}

fn evicted() -> Result<ServerToAgent, tonic::Status> {
    msg(server_to_agent::Payload::SessionEvicted(SessionEvicted {
        reason: "replaced by a newer stream".into(),
    }))
}

async fn serve(
    items: Vec<Result<ServerToAgent, tonic::Status>>,
) -> (Result<StreamEnd, String>, i32) {
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let (session, ingest) = real_session(tx, Default::default());
    let mut stream = tokio_stream::iter(items);
    let end = serve_messages(&mut stream, session)
        .await
        .map_err(|e| e.to_string());
    (end, ingest.load(Ordering::Relaxed))
}

/// A `SessionEvicted` message ends the stream as `Evicted` (the pacing of the next
/// connection depends on it: mapping it to `Closed` brings back the fixed 5 s wait).
#[tokio::test]
async fn session_evicted_ends_the_stream_as_evicted() {
    let (end, _) = serve(vec![evicted()]).await;
    assert_eq!(end, Ok(StreamEnd::Evicted));
}

/// Messages before the eviction are processed, the eviction stops the loop: nothing after it
/// is read.
#[tokio::test]
async fn the_eviction_stops_the_loop_after_the_messages_before_it() {
    let (end, ingest) = serve(vec![
        policy(IngestMode::Ignore),
        evicted(),
        policy(IngestMode::Active),
    ])
    .await;
    assert_eq!(end, Ok(StreamEnd::Evicted));
    assert_eq!(
        ingest,
        IngestMode::Ignore as i32,
        "the first policy applied, the one after the eviction did not"
    );
}

/// A stream the server just closes ends as `Closed`, after its messages were processed.
#[tokio::test]
async fn a_closed_stream_ends_as_closed() {
    let (end, ingest) = serve(vec![policy(IngestMode::Ignore)]).await;
    assert_eq!(end, Ok(StreamEnd::Closed));
    assert_eq!(ingest, IngestMode::Ignore as i32);
    let (end, _) = serve(vec![]).await;
    assert_eq!(end, Ok(StreamEnd::Closed));
}

/// A message without a payload (or one the loop does not handle) is skipped, it does not end
/// the stream as an eviction.
#[tokio::test]
async fn an_empty_message_is_skipped() {
    let (end, _) = serve(vec![Ok(ServerToAgent { payload: None })]).await;
    assert_eq!(end, Ok(StreamEnd::Closed));
}

/// A transport error is an error (the reconnect loop counts it as an ordinary end), not an
/// eviction; messages before it were processed.
#[tokio::test]
async fn a_transport_error_is_an_error_not_an_eviction() {
    let (end, ingest) = serve(vec![
        policy(IngestMode::Ignore),
        Err(tonic::Status::unavailable("connection reset")),
        evicted(),
    ])
    .await;
    let err = end.expect_err("a stream error must come back as an error");
    assert!(err.contains("connection reset"), "{err}");
    assert_eq!(ingest, IngestMode::Ignore as i32);
}
