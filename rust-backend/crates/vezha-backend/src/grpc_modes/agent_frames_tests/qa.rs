//! VEZHA-173 QA, plain tier: the refresh of `servers.last_seen_at` against many streams on ONE
//! pool, and what ended the read of a stream (a message that cannot be read, or a connection that
//! failed).

use super::*;

/// MANY STREAMS, ONE POOL. Every refresh is a statement on the one connection of the pool; the
/// process allows [`LAST_SEEN_MAX_IN_FLIGHT`] of them at once however many streams ask in the
/// same instant (the windows of the agents that reconnected together after a restart end
/// together). The others are put off, not lost: they ask again with their next frame and are
/// served as the slots come back, still never more than the allowance at once.
#[tokio::test]
async fn many_streams_on_one_pool_never_have_more_refreshes_in_flight_than_the_process_allows() {
    use super::super::agent_frames::LAST_SEEN_MAX_IN_FLIGHT as MOST;
    const STREAMS: usize = 200;
    // (VEZHA-29 S-RAW-7: the runtime is the double of the port; a statement the database never answers is a call that never ends, and the
    // refresher gives it up at its bound, which drops it)
    let runtime = Arc::new(vezha_application::testing::InMemoryAgentRuntime::new(
        Arc::new(vezha_application::testing::ManualClock::at_unix(
            1_798_761_600,
        )),
    ));
    runtime.hang_touches(true);
    let hub = AgentHub::new();
    let mut streams: Vec<LastSeenRefresher> = (0..STREAMS)
        .map(|_| LastSeenRefresher::new(runtime.clone(), Uuid::new_v4(), hub.agent_frames.clone()))
        .collect();

    past_the_window().await;
    for stream in streams.iter_mut() {
        stream.alive();
    }
    poll_until("the allowed statements to reach the store", || {
        runtime.touch_calls() >= MOST
    })
    .await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    let stats = hub.agent_frame_stats();
    assert_eq!(
        (stats.last_seen_in_flight, stats.last_seen_peak_in_flight),
        (MOST, MOST),
        "{STREAMS} streams asked in the same instant: {stats:?}"
    );
    assert_eq!(
        stats.last_seen_deferred_busy,
        (STREAMS - MOST) as u64,
        "the others were put off: {stats:?}"
    );
    assert!(
        runtime.touch_calls() <= 2 * MOST,
        "{} calls reached the store for {STREAMS} streams (allowance {MOST})",
        runtime.touch_calls()
    );

    // the allowance's statements are given up at their bound and their slots come back
    poll_until("the slots to come back", || {
        let s = hub.agent_frame_stats();
        s.last_seen_in_flight == 0 && s.last_seen_failed == MOST as u64
    })
    .await;
    // the streams that were put off ask again with their next frame: another allowance runs, and
    // the streams that were served do not run again inside their window
    for stream in streams.iter_mut() {
        stream.alive();
    }
    poll_until("the second allowance to be given up", || {
        let s = hub.agent_frame_stats();
        s.last_seen_in_flight == 0 && s.last_seen_failed == 2 * MOST as u64
    })
    .await;
    let stats = hub.agent_frame_stats();
    assert_eq!(stats.last_seen_peak_in_flight, MOST, "{stats:?}");
    assert_eq!(stats.last_seen_written, 0, "{stats:?}");
}

/// What ended a read of the stream: a message that cannot be read (the decoder's statuses, made
/// of text alone) is told apart from a connection that failed (a status made from the transport's
/// error, a cancel, an unavailable): the first gets the fixed status and counts as unreadable, the
/// second gets nothing and counts as a connection failure.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the subject: a status made from the transport's error, as tonic itself makes it"
)]
fn a_connection_failure_is_told_apart_from_an_unreadable_message() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let unreadable = [
        fixed(
            Code::Internal,
            "failed to decode Protobuf message: AgentToServer.payload: invalid wire type",
        ),
        fixed(
            Code::OutOfRange,
            "Error, decoded message length too large: found 5242880 bytes, the limit is: 4194304 bytes",
        ),
        fixed(Code::Internal, "Unexpected EOF decoding stream."),
        fixed(
            Code::Internal,
            "protocol error: received message with invalid compression flag: 7",
        ),
    ];
    // what tonic makes of an h2 reset with INTERNAL_ERROR (or a protocol error): the code
    // Internal, the same as the decoder's, and the transport's error as the source
    let mut internal_with_a_source = fixed(Code::Internal, "h2 protocol error: stream error");
    internal_with_a_source.set_source(Arc::new(std::io::Error::other("stream error")));
    let connection = [
        internal_with_a_source,
        Status::from_error(Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection reset by peer",
        ))),
        Status::from_error(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken pipe",
        ))),
        fixed(
            Code::Cancelled,
            "h2 protocol error: stream no longer needed",
        ),
        fixed(Code::Unavailable, "keep-alive timed out"),
        fixed(Code::Unknown, "transport error"),
    ];
    for err in &unreadable {
        assert!(
            hub.agent_frames.note_read_failure(server, 1, err),
            "{err:?} is a message that cannot be read: the agent is told the fixed status"
        );
    }
    for err in &connection {
        assert!(
            !hub.agent_frames.note_read_failure(server, 1, err),
            "{err:?} is a failed connection: no status for an agent that went away"
        );
    }
    let stats = hub.agent_frame_stats();
    assert_eq!(
        (stats.unreadable_frames, stats.connection_failures),
        (unreadable.len() as u64, connection.len() as u64)
    );
}

/// A frame that names a command or a tunnel session of ANOTHER server is refused and COUNTED, one
/// counter for each, apart from the frames nobody waits for: nothing of it reaches the waiter or
/// the session, and the real owner's own frames still do.
#[tokio::test]
async fn a_frame_for_another_servers_command_or_session_is_counted_and_never_delivered() {
    let hub = AgentHub::new();
    let (owner, intruder) = (Uuid::new_v4(), Uuid::new_v4());
    let command = Uuid::new_v4().to_string();
    let (waiter, mut result) = oneshot::channel();
    hub.command_waiters
        .write()
        .await
        .insert(command.clone(), (owner, 0, waiter));
    let (agent_tx, _agent_rx) = mpsc::channel(8);
    let _registration = hub.register(owner, agent_tx).await;
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
    let _guard = hub
        .register_tunnel_guarded(owner, "session-1".to_string(), tunnel_tx)
        .await;

    for _ in 0..500 {
        hub.deliver_command_result(&command, grpc::CommandResult::default(), intruder)
            .await;
        hub.deliver_tunnel_data("session-1", b"x".to_vec(), intruder)
            .await;
    }
    let stats = hub.agent_frame_stats();
    assert_eq!(
        (
            stats.wrong_server_command_results,
            stats.wrong_server_tunnel_frames
        ),
        (500, 500),
        "{stats:?}"
    );
    assert_eq!(
        (
            stats.unmatched_command_results,
            stats.unrouted_tunnel_frames
        ),
        (0, 0),
        "a frame for another server's command is not one nobody waits for: {stats:?}"
    );
    assert!(result.try_recv().is_err(), "the waiter got nothing");
    assert!(tunnel_rx.try_recv().is_err(), "the session got nothing");

    // the owner's own frames are delivered and move no counter
    hub.deliver_tunnel_data("session-1", b"mine".to_vec(), owner)
        .await;
    assert_eq!(tunnel_rx.try_recv().expect("the owner's bytes"), b"mine");
    hub.deliver_command_result(&command, grpc::CommandResult::default(), owner)
        .await;
    assert!(result.try_recv().is_ok(), "the owner's result");
    assert_eq!(hub.agent_frame_stats(), stats);
}
