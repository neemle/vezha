//! VEZHA-36 O1b QA, mutation round: what the ingress node's tunnel consumer hands the agent for each frame kind of
//! `vezha.tunnel.<server>.to-agent.<session>.<kind>` (plant N52: a `terminal-resize` frame sent with the action of `terminal-data`,
//! 1 instead of 2: the golden tests of the browser side and of the handler never looked at the action). `dispatch_tunnel_action` is
//! what `handle_nats_tunnel` hands every opened message to; the registered stream is the agent.

use super::*;
use tokio::sync::mpsc;

async fn payloads_after(kind: &str, data: &[u8]) -> Vec<grpc::server_to_agent::Payload> {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    dispatch_tunnel_action(&hub, server, "sess-qa", kind, data.to_vec()).await;
    let mut payloads = Vec::new();
    while let Ok(Ok(message)) = rx.try_recv() {
        if let Some(payload) = message.payload {
            payloads.push(payload);
        }
    }
    payloads
}

/// The `action` of a `TerminalData` / `VncData` tells the agent a keystroke from a resize: `terminal-data` goes out as action 1,
/// `terminal-resize` (the JSON of the new size) as action 2, `vnc` as action 2 (`dispatch_tunnel_action`).
#[tokio::test]
async fn qa_the_consumer_tells_the_agent_input_from_resize_by_the_action_of_the_frame() {
    for (kind, action) in [("terminal-data", 1), ("terminal-resize", 2)] {
        let payloads = payloads_after(kind, b"{\"cols\":80,\"rows\":24}").await;
        assert_eq!(payloads.len(), 1, "{kind}: {payloads:?}");
        match &payloads[0] {
            grpc::server_to_agent::Payload::TerminalData(td) => {
                assert_eq!(td.action, action, "{kind}");
                assert_eq!(td.session_id, "sess-qa", "{kind}");
                assert_eq!(td.data, b"{\"cols\":80,\"rows\":24}".to_vec(), "{kind}");
            }
            other => panic!("{kind}: not a TerminalData: {other:?}"),
        }
    }
    let vnc = payloads_after("vnc", b"\x01\x02").await;
    assert_eq!(vnc.len(), 1, "{vnc:?}");
    match &vnc[0] {
        grpc::server_to_agent::Payload::VncData(vd) => {
            assert_eq!(vd.action, 2, "vnc frames go out as action 2");
            assert_eq!(vd.data, vec![1u8, 2]);
        }
        other => panic!("vnc: not a VncData: {other:?}"),
    }
}
