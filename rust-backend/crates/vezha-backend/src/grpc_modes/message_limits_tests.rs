//! The message-size limits of the agent gRPC services (VEZHA-148), plain tier.
//!
//! The behaviour of a message over a limit on a real connection is in the database tier
//! (`grpc_ingress_tests/message_limits_tests.rs`). Here: the values, that the services are built
//! with them, and the hub's own check of a tunnel frame, which needs no connection.

use super::*;
use prost::Message;

const GRPC_MODES_SOURCE: &str = crate::source_corpus::GRPC_MODES;

/// The values are decisions (see the comments of the constants): written out here on purpose, so
/// that a change of one is a change of this test too.
#[test]
fn the_limits_are_the_documented_values() {
    assert_eq!(AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE, 4 * 1024 * 1024);
    assert_eq!(AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE, 4 * 1024 * 1024);
    assert_eq!(ENROLLMENT_MAX_DECODING_MESSAGE_SIZE, 1024 * 1024);
    assert_eq!(ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE, 1024 * 1024);
    assert_eq!(TUNNEL_FRAME_MAX_BYTES, 4 * 1024 * 1024 - 4 * 1024);
}

/// The limit is never lower than what the agent's own caps need (VEZHA-148): the largest forensic
/// or integrity chunk (2 MiB read, base64, JSON envelope) and the docker log cap (3 MiB) as the
/// agent frames them in a `CommandResult`.
#[test]
fn the_decode_limit_holds_the_largest_message_a_capped_agent_sends() {
    let message = |output: String| {
        grpc::AgentToServer {
            payload: Some(grpc::agent_to_server::Payload::CommandResult(
                grpc::CommandResult {
                    command_id: Uuid::new_v4().to_string(),
                    success: true,
                    output,
                    ..Default::default()
                },
            )),
        }
        .encoded_len()
    };
    // a forensic chunk: 2 MiB of report, base64, in the JSON the agent builds
    let base64_len = (2 * 1024 * 1024usize).div_ceil(3) * 4;
    let chunk = format!(
        "{{\"offset\":18446744073709551615,\"bytesRead\":2097152,\"totalBytes\":18446744073709551615,\"eof\":false,\"data\":\"{}\"}}",
        "A".repeat(base64_len)
    );
    assert!(message(chunk) < AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE);
    // a docker log answer at the agent's cap
    assert!(message("x".repeat(3 * 1024 * 1024)) < AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE);
}

/// A tunnel frame at the cap, with the longest session id the backend accepts, still fits in the
/// message the encoder may write: the check in the hub and the limit of tonic agree.
#[test]
fn a_tunnel_frame_at_the_cap_fits_the_encode_limit_with_its_envelope() {
    for vnc in [false, true] {
        let session_id = "s".repeat(256);
        let data = vec![0u8; TUNNEL_FRAME_MAX_BYTES];
        let payload = if vnc {
            grpc::server_to_agent::Payload::VncData(grpc::VncData {
                session_id,
                data,
                action: 2,
            })
        } else {
            grpc::server_to_agent::Payload::TerminalData(grpc::TerminalData {
                session_id,
                data,
                action: 2,
                ..Default::default()
            })
        };
        let size = grpc::ServerToAgent {
            payload: Some(payload),
        }
        .encoded_len();
        assert!(
            size <= AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE,
            "vnc={vnc}: {size} bytes"
        );
    }
}

/// The services are BUILT with the constants: tonic keeps no readable copy of a limit, and its
/// default for a decode is the same 4 MiB, so removing the call would change no behaviour at the
/// decode limit; this is the guard for that (the database tier proves the encode side by
/// behaviour).
#[test]
fn the_services_are_built_with_their_limits() {
    for line in [
        ".max_decoding_message_size(AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE)",
        ".max_encoding_message_size(AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE)",
        ".max_decoding_message_size(ENROLLMENT_MAX_DECODING_MESSAGE_SIZE)",
        ".max_encoding_message_size(ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE)",
    ] {
        assert_eq!(
            GRPC_MODES_SOURCE.matches(line).count(),
            1,
            "the service builder must carry {line}"
        );
    }
}

async fn connected() -> (
    Arc<AgentHub>,
    Uuid,
    mpsc::Receiver<Result<grpc::ServerToAgent, Status>>,
) {
    let hub = AgentHub::new();
    let id = Uuid::new_v4();
    let (tx, rx) = mpsc::channel(8);
    hub.register(id, tx).await;
    (hub, id, rx)
}

#[tokio::test]
async fn a_tunnel_frame_over_the_cap_is_refused_and_queues_nothing() {
    let (hub, id, mut agent) = connected().await;
    let session = Uuid::new_v4().to_string();
    for vnc in [false, true] {
        let send = |len: usize| {
            let hub = hub.clone();
            let session = session.clone();
            async move {
                if vnc {
                    hub.send_vnc_data(id, &session, vec![7u8; len], 2).await
                } else {
                    hub.send_terminal_data(id, &session, vec![7u8; len], 1)
                        .await
                }
            }
        };
        // exactly at the cap: sent, byte for byte
        send(TUNNEL_FRAME_MAX_BYTES)
            .await
            .expect("a frame at the cap");
        let Ok(Ok(grpc::ServerToAgent {
            payload: Some(sent),
        })) = agent.try_recv()
        else {
            panic!("vnc={vnc}: the frame at the cap was not queued");
        };
        let data = match sent {
            grpc::server_to_agent::Payload::TerminalData(t) => t.data,
            grpc::server_to_agent::Payload::VncData(v) => v.data,
            other => panic!("{other:?}"),
        };
        assert_eq!(data, vec![7u8; TUNNEL_FRAME_MAX_BYTES], "vnc={vnc}");
        // one byte over: refused, nothing queued, the agent is still registered
        let refusal = send(TUNNEL_FRAME_MAX_BYTES + 1)
            .await
            .expect_err("a frame over the cap");
        assert!(refusal.starts_with("Tunnel frame too large"), "{refusal}");
        assert!(agent.try_recv().is_err(), "vnc={vnc}: something was queued");
        assert!(hub.is_online(id).await, "vnc={vnc}");
    }
    // a refused frame does not stop the next ordinary one
    hub.send_terminal_data(id, &session, b"ls\r".to_vec(), 1)
        .await
        .expect("an ordinary frame");
    assert!(agent.try_recv().is_ok());
}

/// The NATS path (VEZHA-148 QA): a browser on ANOTHER node publishes its frames on
/// `vezha.tunnel.<server>.to-agent.<session>.<kind>` and the node that holds the agent's stream
/// forwards them with `dispatch_tunnel_action`. That node checks the size like the local
/// WebSocket path does (the check is in `send_terminal_data` / `send_vnc_data`, which both paths
/// call), so a frame over the cap never reaches the agent's stream from a NATS publisher either.
#[tokio::test]
async fn a_nats_relayed_frame_over_the_cap_is_dropped_before_queueing() {
    let (hub, id, mut agent) = connected().await;
    let session = Uuid::new_v4().to_string();
    for kind in ["terminal-data", "terminal-resize", "vnc"] {
        dispatch_tunnel_action(
            &hub,
            id,
            &session,
            kind,
            vec![9u8; TUNNEL_FRAME_MAX_BYTES + 1],
        )
        .await;
        assert!(
            agent.try_recv().is_err(),
            "{kind}: a frame over the cap was queued for the agent"
        );
        dispatch_tunnel_action(&hub, id, &session, kind, vec![9u8; TUNNEL_FRAME_MAX_BYTES]).await;
        let Ok(Ok(grpc::ServerToAgent {
            payload: Some(sent),
        })) = agent.try_recv()
        else {
            panic!("{kind}: the frame at the cap was not queued");
        };
        let len = match sent {
            grpc::server_to_agent::Payload::TerminalData(t) => t.data.len(),
            grpc::server_to_agent::Payload::VncData(v) => v.data.len(),
            other => panic!("{kind}: {other:?}"),
        };
        assert_eq!(len, TUNNEL_FRAME_MAX_BYTES, "{kind}");
        assert!(agent.try_recv().is_err(), "{kind}: a second message");
    }
    assert!(
        hub.is_online(id).await,
        "the refused frames left the agent registered"
    );
}

/// Frames over the cap can arrive without end on paths that ignore the error (NATS frames,
/// resize-shaped WebSocket frames): the one `warn!` of the check sits behind the process-wide
/// `LogGate` (VEZHA-213), so the log gets one line per window with the count it held back,
/// not one line per frame (TL of VEZHA-148; the throttle itself is tested with the JWKS warning).
/// The refusal is not throttled: every frame over the cap is still refused.
#[test]
fn the_refusal_warning_of_the_frame_check_is_rate_limited() {
    let start = GRPC_MODES_SOURCE
        .find("fn check_tunnel_frame_size(")
        .expect("the frame check");
    let end = GRPC_MODES_SOURCE[start..]
        .find("fn extract_hello(")
        .expect("the next function after the check")
        + start;
    let check = &GRPC_MODES_SOURCE[start..end];
    assert_eq!(
        check.matches("warn!(").count(),
        1,
        "one warning in the check"
    );
    let admit = check.find("TUNNEL_FRAME_REFUSED_WARN").expect("throttled");
    assert!(
        admit < check.find("warn!(").unwrap(),
        "the warning is inside the throttle's admission"
    );
    assert!(check.contains("similar_refusals_held_back = held_back"));
    // the refusal comes after the throttled block, whatever the throttle said
    assert!(check.find("return Err(").unwrap() > check.find("warn!(").unwrap());
}

#[test]
fn every_frame_over_the_cap_is_refused_whatever_the_warning_throttle_said() {
    for _ in 0..5 {
        assert!(check_tunnel_frame_size(TUNNEL_FRAME_MAX_BYTES + 1).is_err());
    }
    assert!(check_tunnel_frame_size(TUNNEL_FRAME_MAX_BYTES).is_ok());
}
