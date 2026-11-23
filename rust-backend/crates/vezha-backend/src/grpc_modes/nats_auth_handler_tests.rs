//! The ingress handlers against the NATS message authentication (VEZHA-210, berserk run): with a
//! key, an unsigned, wrongly signed, altered, stale or replayed command or tunnel message never
//! reaches the agent; a correctly signed one works as before and its reply is signed. The key is
//! passed to the `_with` handlers (the process-wide one is never installed by a test).

use super::*;
use crate::nats_auth::NatsAuth;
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

fn message(subject: &str, reply: Option<&str>, payload: Vec<u8>) -> async_nats::Message {
    let length = payload.len();
    async_nats::Message {
        subject: subject.into(),
        reply: reply.map(Into::into),
        payload: payload.into(),
        headers: None,
        status: None,
        description: None,
        length,
    }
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

/// One tunnel message through the handler: the commands the agent behind a fresh stream got.
async fn tunnel_commands(
    auth: Option<&NatsAuth>,
    wire: impl Fn(&str) -> Vec<u8>,
) -> Vec<grpc::Command> {
    let stub = NatsStub::start().await;
    let nats = async_nats::connect(stub.url()).await.unwrap();
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    let subject = format!("vezha.tunnel.{server}.to-agent.sess-1.start-docker-exec");
    let msg = message(&subject, None, wire(&subject));
    handle_nats_tunnel_with(auth, &hub, server, msg, &nats).await;
    commands_of(&mut rx).await
}

#[tokio::test]
async fn a_signed_tunnel_message_reaches_the_agent_and_an_unsigned_one_does_not() {
    let auth = NatsAuth::new(vec![3u8; 32]);
    let signed = tunnel_commands(Some(&auth), |subject| auth.sign(subject, b"my-app_1.web")).await;
    assert_eq!(signed.len(), 1, "{signed:?}");
    assert_eq!(signed[0].params["container_id"], "my-app_1.web");
    // unsigned
    let unsigned = tunnel_commands(Some(&auth), |_| b"my-app_1.web".to_vec()).await;
    assert!(unsigned.is_empty(), "{unsigned:?}");
    // wrong key
    let other = NatsAuth::new(vec![4u8; 32]);
    let forged = tunnel_commands(Some(&auth), |subject| other.sign(subject, b"my-app_1.web")).await;
    assert!(forged.is_empty(), "{forged:?}");
    // signed for another subject (another session)
    let moved = tunnel_commands(Some(&auth), |_| {
        auth.sign(
            "vezha.tunnel.x.to-agent.sess-2.start-docker-exec",
            b"my-app_1.web",
        )
    })
    .await;
    assert!(moved.is_empty(), "{moved:?}");
    // stale
    let stale = tunnel_commands(Some(&auth), |subject| {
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
    let auth = NatsAuth::new(vec![3u8; 32]);
    let stub = NatsStub::start().await;
    let nats = async_nats::connect(stub.url()).await.unwrap();
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    let subject = format!("vezha.tunnel.{server}.to-agent.sess-1.start-docker-exec");
    let wire = auth.sign(&subject, b"my-app_1.web");
    for _ in 0..3 {
        let msg = message(&subject, None, wire.clone());
        handle_nats_tunnel_with(Some(&auth), &hub, server, msg, &nats).await;
    }
    assert_eq!(
        commands_of(&mut rx).await.len(),
        1,
        "the replays reached the agent"
    );
}

/// The reply the handler publishes for one command message, if any.
async fn command_reply(
    auth: Option<&NatsAuth>,
    wire: impl Fn(&str) -> Vec<u8>,
    times: usize,
) -> Vec<Vec<u8>> {
    let stub = NatsStub::start().await;
    let nats = async_nats::connect(stub.url()).await.unwrap();
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let subject = format!("vezha.cmd.{server}");
    let inbox = nats.new_inbox();
    let mut sub = nats.subscribe(inbox.clone()).await.unwrap();
    nats.flush().await.unwrap();
    let body = wire(&subject);
    for _ in 0..times {
        let msg = message(&subject, Some(&inbox), body.clone());
        handle_nats_command_with(auth, &hub, server, msg, &nats).await;
    }
    let mut replies = Vec::new();
    while let Ok(Some(reply)) = tokio::time::timeout(Duration::from_millis(400), sub.next()).await {
        // the reply is signed for the inbox when a key is on
        if let Some(auth) = auth {
            let opened = auth
                .verify(reply.subject.as_str(), &reply.payload)
                .expect("the reply must be signed for the reply subject")
                .to_vec();
            replies.push(opened);
        } else {
            replies.push(reply.payload.to_vec());
        }
    }
    replies
}

const COMMAND: &[u8] = br#"{"command_type":1,"params":{}}"#;

#[tokio::test]
async fn a_signed_command_is_answered_with_a_signed_reply() {
    let auth = NatsAuth::new(vec![3u8; 32]);
    let replies = command_reply(Some(&auth), |subject| auth.sign(subject, COMMAND), 1).await;
    assert_eq!(replies.len(), 1);
    let reply: serde_json::Value = serde_json::from_slice(&replies[0]).unwrap();
    // no agent is connected: the command fails, and the answer says so
    assert_eq!(reply["success"], false);
}

#[tokio::test]
async fn an_unsigned_wrongly_signed_or_stale_command_gets_no_answer_and_reaches_no_agent() {
    let auth = NatsAuth::new(vec![3u8; 32]);
    assert!(
        command_reply(Some(&auth), |_| COMMAND.to_vec(), 1)
            .await
            .is_empty()
    );
    let other = NatsAuth::new(vec![4u8; 32]);
    assert!(
        command_reply(Some(&auth), |subject| other.sign(subject, COMMAND), 1)
            .await
            .is_empty()
    );
    assert!(
        command_reply(
            Some(&auth),
            |subject| auth.sign_at(subject, COMMAND, now_ms() - 61_000, [6u8; 16]),
            1
        )
        .await
        .is_empty()
    );
}

#[tokio::test]
async fn a_replayed_command_is_answered_once() {
    let auth = NatsAuth::new(vec![3u8; 32]);
    let replies = command_reply(Some(&auth), |subject| auth.sign(subject, COMMAND), 3).await;
    assert_eq!(replies.len(), 1, "{replies:?}");
}

#[tokio::test]
async fn with_no_key_a_plain_command_is_answered_plain() {
    let replies = command_reply(None, |_| COMMAND.to_vec(), 1).await;
    assert_eq!(replies.len(), 1);
}
