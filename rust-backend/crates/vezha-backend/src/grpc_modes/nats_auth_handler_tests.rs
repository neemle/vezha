//! The ingress handlers against the NATS message authentication (VEZHA-210, berserk run): with a
//! key, an unsigned, wrongly signed, altered, stale or replayed command or tunnel message never
//! reaches the agent; a correctly signed one works as before and its reply is signed.
//!
//! VEZHA-36 O1b (rewritten at the seam, every assertion kept): the authentication is the BUS's now (the sealer of the adapter opens
//! the message before the handler sees it), so each message goes through a real subscription of a bus that holds the key under test
//! (`seam::drive_command` / `seam::drive_tunnel`: the stub delivers the wire bytes, the bus opens or drops them, the handler runs on
//! what survives). The key is an `Arc<NatsAuth>` shared by the bus and the test, so the replay memory and the `rejected()` counter the
//! assertions read are the bus's own (the process-wide key is never installed by a test).

use super::*;
use crate::nats_auth::NatsAuth;
use crate::nats_o1b_golden_tests::seam;
use crate::nats_stub::NatsStub;
use crate::proto::v1 as grpc;
use std::time::Duration;
use tokio::sync::mpsc;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn commands_of(
    rx: &mut mpsc::Receiver<Result<grpc::ServerToAgent, tonic::Status>>,
) -> Vec<grpc::Command> {
    let mut commands = Vec::new();
    while let Ok(Ok(message)) = rx.try_recv() {
        if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload {
            commands.push(command);
        }
    }
    commands
}

/// One tunnel message through the listener: the commands the agent behind a fresh stream got.
async fn tunnel_commands(
    auth: Option<Arc<NatsAuth>>,
    wire: impl Fn(&str) -> Vec<u8>,
) -> Vec<grpc::Command> {
    let stub = NatsStub::start().await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    let subject = format!("vezha.tunnel.{server}.to-agent.sess-1.start-docker-exec");
    seam::drive_tunnel(auth, &hub, server, &subject, wire(&subject), &stub).await;
    commands_of(&mut rx).await
}

#[tokio::test]
async fn a_signed_tunnel_message_reaches_the_agent_and_an_unsigned_one_does_not() {
    let auth = Arc::new(NatsAuth::new(vec![3u8; 32]));
    let signed = tunnel_commands(Some(auth.clone()), |subject| {
        auth.sign(subject, b"my-app_1.web")
    })
    .await;
    assert_eq!(signed.len(), 1, "{signed:?}");
    assert_eq!(signed[0].params["container_id"], "my-app_1.web");
    // unsigned
    let unsigned = tunnel_commands(Some(auth.clone()), |_| b"my-app_1.web".to_vec()).await;
    assert!(unsigned.is_empty(), "{unsigned:?}");
    // wrong key
    let other = NatsAuth::new(vec![4u8; 32]);
    let forged = tunnel_commands(Some(auth.clone()), |subject| {
        other.sign(subject, b"my-app_1.web")
    })
    .await;
    assert!(forged.is_empty(), "{forged:?}");
    // signed for another subject (another session)
    let moved = tunnel_commands(Some(auth.clone()), |_| {
        auth.sign(
            "vezha.tunnel.x.to-agent.sess-2.start-docker-exec",
            b"my-app_1.web",
        )
    })
    .await;
    assert!(moved.is_empty(), "{moved:?}");
    // stale
    let stale = tunnel_commands(Some(auth.clone()), |subject| {
        auth.sign_at(subject, b"my-app_1.web", now_ms() - 120_000, [5u8; 16])
    })
    .await;
    assert!(stale.is_empty(), "{stale:?}");
    assert!(auth.rejected() >= 4);
}

#[tokio::test]
async fn with_no_key_a_plain_tunnel_message_works_as_before() {
    let plain = tunnel_commands(None, |_| b"my-app_1.web".to_vec()).await;
    assert_eq!(plain.len(), 1, "{plain:?}");
}

#[tokio::test]
async fn a_replayed_tunnel_message_is_dropped() {
    let auth = Arc::new(NatsAuth::new(vec![3u8; 32]));
    let stub = NatsStub::start().await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    let subject = format!("vezha.tunnel.{server}.to-agent.sess-1.start-docker-exec");
    let wire = auth.sign(&subject, b"my-app_1.web");
    for _ in 0..3 {
        seam::drive_tunnel(
            Some(auth.clone()),
            &hub,
            server,
            &subject,
            wire.clone(),
            &stub,
        )
        .await;
    }
    assert_eq!(
        commands_of(&mut rx).await.len(),
        1,
        "the replays reached the agent"
    );
}

/// The reply the listener publishes for one command message, if any.
async fn command_reply(
    auth: Option<Arc<NatsAuth>>,
    wire: impl Fn(&str, &str) -> Vec<u8>,
    times: usize,
) -> Vec<Vec<u8>> {
    let stub = NatsStub::start().await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let subject = format!("vezha.cmd.{server}");
    let inbox = format!("_INBOX.{}", Uuid::new_v4().simple());
    let body = wire(&subject, &inbox);
    for _ in 0..times {
        seam::drive_command(
            auth.clone(),
            &hub,
            server,
            &subject,
            Some(&inbox),
            body.clone(),
            &stub,
        )
        .await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut replies = Vec::new();
    for reply in stub.published_on(&inbox) {
        // the reply is signed for the inbox when a key is on
        if let Some(auth) = &auth {
            let opened = auth
                .verify(&reply.subject, &reply.payload)
                .expect("the reply must be signed for the reply subject")
                .to_vec();
            replies.push(opened);
        } else {
            replies.push(reply.payload.clone());
        }
    }
    replies
}

const COMMAND: &[u8] = br#"{"command_type":1,"params":{}}"#;

#[tokio::test]
async fn a_signed_command_is_answered_with_a_signed_reply() {
    let auth = Arc::new(NatsAuth::new(vec![3u8; 32]));
    let replies = command_reply(
        Some(auth.clone()),
        |subject, inbox| auth.sign_reply(subject, Some(inbox), COMMAND),
        1,
    )
    .await;
    assert_eq!(replies.len(), 1);
    let reply: serde_json::Value = serde_json::from_slice(&replies[0]).unwrap();
    // no agent is connected: the command fails, and the answer says so
    assert_eq!(reply["success"], false);
}

#[tokio::test]
async fn an_unsigned_wrongly_signed_or_stale_command_gets_no_answer_and_reaches_no_agent() {
    let auth = Arc::new(NatsAuth::new(vec![3u8; 32]));
    assert!(
        command_reply(Some(auth.clone()), |_, _| COMMAND.to_vec(), 1)
            .await
            .is_empty()
    );
    let other = NatsAuth::new(vec![4u8; 32]);
    assert!(
        command_reply(
            Some(auth.clone()),
            |subject, inbox| other.sign_reply(subject, Some(inbox), COMMAND),
            1
        )
        .await
        .is_empty()
    );
    assert!(
        command_reply(
            Some(auth.clone()),
            |subject, inbox| auth.sign_at_reply(
                subject,
                Some(inbox),
                COMMAND,
                now_ms() - 61_000,
                [6u8; 16]
            ),
            1
        )
        .await
        .is_empty()
    );
    // F10 of the O1b QA (VEZHA-36 O1b integration): the three `is_empty()` above are also true when NOTHING arrived at all (`deliver`
    // returns `None` for a message the bus dropped AND for one that did not come within its 300 ms, as on a starved host). The bus
    // counts every message it refuses to open, so the test says that the three were REJECTED, not merely unanswered: exactly three, one
    // per case.
    crate::alert_pipeline::wait_until("the three rejections to be counted", || {
        auth.rejected() >= 3
    })
    .await;
    assert_eq!(
        auth.rejected(),
        3,
        "the unsigned, the wrongly signed and the stale command were each dropped by the authentication, once"
    );
}

#[tokio::test]
async fn a_replayed_command_is_answered_once() {
    let auth = Arc::new(NatsAuth::new(vec![3u8; 32]));
    let replies = command_reply(
        Some(auth.clone()),
        |subject, inbox| auth.sign_reply(subject, Some(inbox), COMMAND),
        3,
    )
    .await;
    assert_eq!(replies.len(), 1, "{replies:?}");
}

#[tokio::test]
async fn with_no_key_a_plain_command_is_answered_plain() {
    let replies = command_reply(None, |_, _| COMMAND.to_vec(), 1).await;
    assert_eq!(replies.len(), 1);
}

/// VEZHA-210 batch 4: the reply subject is covered by the MAC. A signed command re-published with
/// another reply subject (to send the answer to an inbox the attacker listens on), or signed
/// without a reply and delivered with one, is refused and never answered.
#[tokio::test]
async fn a_command_republished_with_another_reply_subject_is_refused() {
    let auth = Arc::new(NatsAuth::new(vec![3u8; 32]));
    assert!(
        command_reply(
            Some(auth.clone()),
            |subject, _| auth.sign_reply(subject, Some("_INBOX.attacker"), COMMAND),
            1
        )
        .await
        .is_empty(),
        "a command signed for another reply subject was answered"
    );
    assert!(
        command_reply(
            Some(auth.clone()),
            |subject, _| auth.sign(subject, COMMAND),
            1
        )
        .await
        .is_empty(),
        "a command signed without a reply subject was answered on one"
    );
    let ok = command_reply(
        Some(auth.clone()),
        |subject, inbox| auth.sign_reply(subject, Some(inbox), COMMAND),
        1,
    )
    .await;
    assert_eq!(ok.len(), 1);
}

/// The other direction: a command signed WITH a reply subject and delivered without one (the reply
/// header stripped) does not verify; with its own reply it does.
#[tokio::test]
async fn a_command_signed_with_a_reply_subject_is_refused_without_one() {
    let auth = Arc::new(NatsAuth::new(vec![3u8; 32]));
    let stub = NatsStub::start().await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let subject = format!("vezha.cmd.{server}");
    let wire = auth.sign_reply(&subject, Some("_INBOX.x"), COMMAND);
    seam::drive_command(
        Some(auth.clone()),
        &hub,
        server,
        &subject,
        None,
        wire.clone(),
        &stub,
    )
    .await;
    assert_eq!(auth.rejected(), 1, "the stripped reply header was accepted");
    seam::drive_command(
        Some(auth.clone()),
        &hub,
        server,
        &subject,
        Some("_INBOX.x"),
        wire,
        &stub,
    )
    .await;
    assert_eq!(auth.rejected(), 1);
    crate::alert_pipeline::wait_until("the answer to the genuine command", || {
        !stub.published_on("_INBOX.x").is_empty()
    })
    .await;
    assert_eq!(stub.published_on("_INBOX.x").len(), 1);
}

/// VEZHA-210 batch 4 (mixed deployment): an UNKEYED receiver never delivers the envelope of a
/// keyed sender as a payload. For a tunnel message the envelope bytes would be written into the
/// agent's terminal or VNC input; for a command the JSON parse fails silently.
#[tokio::test]
async fn an_unkeyed_receiver_drops_a_signed_message_instead_of_delivering_the_envelope() {
    let sender = NatsAuth::new(vec![3u8; 32]);
    let stub = NatsStub::start().await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    // terminal input and VNC input: what a keyed sender's envelope would be WRITTEN INTO
    for kind in ["terminal-data", "terminal-resize", "vnc"] {
        let subject = format!("vezha.tunnel.{server}.to-agent.sess-1.{kind}");
        let wire = sender.sign(&subject, b"ls -la\n");
        seam::drive_tunnel(None, &hub, server, &subject, wire, &stub).await;
    }
    let mut reached = Vec::new();
    while let Ok(Ok(message)) = rx.try_recv() {
        reached.push(message);
    }
    assert!(
        reached.is_empty(),
        "an envelope reached the agent as terminal or VNC input: {reached:?}"
    );
    // the plain message of an unkeyed peer still works
    let plain = format!("vezha.tunnel.{server}.to-agent.sess-1.terminal-data");
    seam::drive_tunnel(None, &hub, server, &plain, b"ls -la\n".to_vec(), &stub).await;
    let Ok(Ok(delivered)) = rx.try_recv() else {
        panic!("the plain terminal input of an unkeyed peer was not delivered");
    };
    match delivered.payload {
        Some(grpc::server_to_agent::Payload::TerminalData(td)) => {
            assert_eq!(td.data, b"ls -la\n".to_vec())
        }
        other => panic!("unexpected payload {other:?}"),
    }

    // a signed command is not answered (no JSON parse of the envelope either)
    let inbox = format!("_INBOX.{}", Uuid::new_v4().simple());
    let cmd = format!("vezha.cmd.{server}");
    let wire = sender.sign_reply(&cmd, Some(&inbox), br#"{"command_type":1,"params":{}}"#);
    seam::drive_command(None, &hub, server, &cmd, Some(&inbox), wire, &stub).await;
    assert!(stub.published_on(&inbox).is_empty());
}
