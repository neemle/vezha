//! VEZHA-148, database tier: the message limits of the agent gRPC services on a real connection
//! (the real ingress and enrollment servers, a raw stream).
//!
//! * AgentControl decodes at most `AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE` (4 MiB) from an agent:
//!   a message of exactly that size is read like any other, one byte more ends THAT stream with
//!   the fixed status `[0x000C0018]` and is counted as an unreadable frame; the hub cleans up as
//!   for any end of a stream (registration, ingress slot) and the agent can reconnect and work.
//!   tonic cannot go on after such a message (it refuses it at the frame header and the call's
//!   framing is lost), so the stream's end is the defined outcome.
//! * AgentControl encodes at most `AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE` for an agent, and the
//!   hub refuses a tunnel frame that could not fit BEFORE queueing it, so the agent's stream is
//!   not ended by a frame it cannot read.
//! * Enrollment decodes at most `ENROLLMENT_MAX_DECODING_MESSAGE_SIZE` (1 MiB).

use super::*;
use crate::grpc_modes::{
    AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE as DECODE_LIMIT,
    AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE as ENCODE_LIMIT,
    ENROLLMENT_MAX_DECODING_MESSAGE_SIZE as ENROLLMENT_LIMIT, TUNNEL_FRAME_MAX_BYTES,
};
use grpc::agent_to_server::Payload;
use prost::Message;

const FIXED: &str = "[0x000C0018] agent message could not be read";

/// A valid `AgentToServer` of EXACTLY `len` bytes on the wire: a command result nobody waits for,
/// with an output of the size that makes it so.
fn command_result_of_len(len: usize) -> Vec<u8> {
    let build = |n: usize| {
        grpc::AgentToServer {
            payload: Some(Payload::CommandResult(grpc::CommandResult {
                command_id: "nobody-waits".to_string(),
                success: true,
                output: "o".repeat(n),
                ..Default::default()
            })),
        }
        .encode_to_vec()
    };
    let mut n = len - build(0).len();
    loop {
        let message = build(n);
        match message.len().cmp(&len) {
            std::cmp::Ordering::Equal => return message,
            std::cmp::Ordering::Less => n += len - message.len(),
            std::cmp::Ordering::Greater => n -= message.len() - len,
        }
    }
}

/// Sends a marker sample and waits for the hub to hold it: every frame before it was read.
async fn marker(stream: &OpenStream, hub: &Hub, server: Uuid, seq: u64) {
    stream.send(telemetry_frame(server, seq)).await;
    wait_sample(hub, server, seq).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_message_of_exactly_the_decode_limit_passes_and_one_byte_more_ends_that_stream_only() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = raw_agent(&world, &ingress, "s_total").await;
    // a second agent on the same ingress: what one stream's end does to the others
    let other_id = world.id("s_360");
    let other = raw_agent(&world, &ingress, "s_360").await;
    let before = hub.agent_frame_stats();

    // exactly at the limit: read, handled (nobody waits for it: counted), and the stream goes on
    let at_limit = command_result_of_len(DECODE_LIMIT);
    assert_eq!(at_limit.len(), DECODE_LIMIT);
    stream.send_raw(at_limit).await;
    marker(&stream, &hub, server, 1_000).await;
    let at = hub.agent_frame_stats();
    assert_eq!(
        (
            at.unmatched_command_results,
            at.unreadable_frames,
            at.connection_failures
        ),
        (
            before.unmatched_command_results + 1,
            before.unreadable_frames,
            before.connection_failures
        ),
        "a message of exactly the limit is an ordinary message: {at:?}"
    );
    assert!(hub.is_online(server).await);

    // a command the hub sent this agent and nobody has answered: it is in flight when the
    // stream ends (what becomes of it is recorded below, not changed by this ticket)
    let waiter = {
        let hub = hub.clone();
        tokio::spawn(async move { hub.send_command(server, 15, Default::default()).await })
    };
    within("the command to reach the agent", STEP, async {
        loop {
            if let Inbound::Message(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Command(_)),
            }) = stream.next(STEP).await
            {
                return;
            }
        }
    })
    .await;
    let streams_before = ingress.guard().stats().open_streams;
    assert_eq!(streams_before, 2);

    // one byte more: the defined refusal
    stream
        .send_raw(command_result_of_len(DECODE_LIMIT + 1))
        .await;
    let status = within("the status of the failed stream", STEP, async {
        loop {
            match stream.next(STEP).await {
                Inbound::Message(_) => continue,
                Inbound::Failed(status) => return status,
                other => panic!("the stream must fail with a status, not {other:?}"),
            }
        }
    })
    .await;
    assert_eq!(status.code(), tonic::Code::Internal);
    assert_eq!(
        status.message(),
        FIXED,
        "nothing of the decoder or the bytes"
    );

    // the hub cleaned up as for any end of a stream: registration, slot, counters
    wait_offline(&hub, server).await;
    wait_streams(&ingress, streams_before - 1).await;
    let after = hub.agent_frame_stats();
    assert_eq!(
        (after.unreadable_frames, after.connection_failures),
        (before.unreadable_frames + 1, before.connection_failures),
        "{after:?}"
    );
    assert!(
        hub.latest_telemetry(server).await.is_none(),
        "its sample left with it"
    );
    assert_eq!(hub.live_session_counts_of(server).await, Default::default());
    // what a command in flight does when its stream ends: recorded (VEZHA-248 is not in this
    // build: the waiter is not failed at once, it ends at its own 30 s bound)
    let waiter_outcome = tokio::time::timeout(Duration::from_millis(1500), waiter).await;
    eprintln!(
        "VEZHA-148 record: an in-flight command after the stream's end, 1.5 s later: {}",
        if waiter_outcome.is_ok() {
            "resolved"
        } else {
            "still waiting"
        }
    );

    // the others are untouched
    assert!(hub.is_online(other_id).await);
    marker(&other, &hub, other_id, 2_000).await;

    // and the agent that was refused can reconnect and work (the real agent does after 5 s)
    let again = raw_agent(&world, &ingress, "s_total").await;
    marker(&again, &hub, server, 3_000).await;
    assert!(hub.is_online(server).await);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_tunnel_frame_over_the_agent_limit_is_refused_by_the_hub_and_the_agent_stream_lives() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = raw_agent(&world, &ingress, "s_total").await;
    let before = hub.agent_frame_stats();
    let session = Uuid::new_v4().to_string();

    // a frame of 5 MiB (a browser may send 64): what the agent cannot read is not sent
    let refusal = hub
        .send_terminal_data(server, &session, vec![b'x'; 5 * 1024 * 1024], 1)
        .await
        .expect_err("a frame over what the agent can read");
    assert!(refusal.starts_with("Tunnel frame too large"), "{refusal}");
    let refusal = hub
        .send_vnc_data(server, &session, vec![b'x'; TUNNEL_FRAME_MAX_BYTES + 1], 2)
        .await
        .expect_err("one byte over the cap");
    assert!(refusal.starts_with("Tunnel frame too large"), "{refusal}");

    // a frame AT the cap is delivered whole and byte for byte
    let frame: Vec<u8> = (0..TUNNEL_FRAME_MAX_BYTES)
        .map(|i| (i % 251) as u8)
        .collect();
    hub.send_terminal_data(server, &session, frame.clone(), 1)
        .await
        .expect("a frame at the cap");
    within("the frame at the cap", STEP, async {
        loop {
            match stream.next(STEP).await {
                Inbound::Message(grpc::ServerToAgent {
                    payload: Some(grpc::server_to_agent::Payload::TerminalData(t)),
                }) => {
                    assert_eq!(t.session_id, session);
                    assert!(
                        t.data == frame,
                        "the frame is not byte for byte what was sent"
                    );
                    return;
                }
                Inbound::Message(_) => continue,
                other => panic!("the agent's stream must stay open, not {other:?}"),
            }
        }
    })
    .await;

    // the stream is alive both ways and nothing was counted against the agent
    assert!(hub.is_online(server).await);
    marker(&stream, &hub, server, 4_000).await;
    let after = hub.agent_frame_stats();
    assert_eq!(
        (after.unreadable_frames, after.connection_failures),
        (before.unreadable_frames, before.connection_failures)
    );
}

/// The encode limit of the service itself (the backstop behind the hub's tunnel check): a
/// message over it is refused by tonic when it is ENCODED, with the server's own status, before
/// anything of it is written. Without the limit the hub would write the message and the AGENT
/// would fail on reading it (`decoded message length too large`, a status made by the client).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_message_over_the_encode_limit_is_refused_by_the_server_before_it_is_written() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = raw_agent(&world, &ingress, "s_total").await;
    // a command with one parameter of 5 MiB: no route sends one, the limit is what refuses it
    let params = std::collections::HashMap::from([("p".to_string(), "x".repeat(5 * 1024 * 1024))]);
    hub.fire_command(server, 15, params)
        .await
        .expect("the command is queued: the refusal is made when it is encoded");
    let status = within("the end of the stream", STEP, async {
        loop {
            match stream.next(STEP).await {
                Inbound::Message(_) => continue,
                Inbound::Failed(status) => return status,
                other => panic!("the stream must fail with a status, not {other:?}"),
            }
        }
    })
    .await;
    assert_eq!(status.code(), tonic::Code::OutOfRange, "{status:?}");
    assert!(
        status
            .message()
            .contains("encoded message length too large"),
        "the SERVER refused it (not the client's decoder): {status:?}"
    );
    assert!(
        status
            .message()
            .contains(&format!("the limit is: {ENCODE_LIMIT} bytes")),
        "{status:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_enrollment_service_reads_a_request_of_its_limit_and_refuses_one_byte_more() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    // exactly at the limit: past the framing (the bytes are not a protobuf message, so the
    // decoder says so: a different status from the size refusal)
    let status = client
        .raw(
            "/vezha.v1.Enrollment/JoinWithOtp",
            vec![0xff; ENROLLMENT_LIMIT],
        )
        .await
        .expect_err("not a message");
    assert_ne!(status.code(), tonic::Code::OutOfRange, "{status:?}");
    // one byte more: refused by the size, with the one fixed text of an unreadable request
    let status = client
        .raw(
            "/vezha.v1.Enrollment/JoinWithOtp",
            vec![0xff; ENROLLMENT_LIMIT + 1],
        )
        .await
        .expect_err("over the limit");
    assert_eq!(status.code(), tonic::Code::OutOfRange, "{status:?}");
    assert_eq!(status.message(), "[0x000C0017] request could not be read");
}
