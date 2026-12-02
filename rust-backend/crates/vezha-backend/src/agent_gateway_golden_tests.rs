//! VEZHA-36 O5b: the GOLDEN of the backend's agent-command facades (`execute_agent_command`, `execute_command_via_nats`,
//! `hub_command_error`, `relay_error`, `parse_nats_command_reply`, the ingress node's `command_reply_json`).
//!
//! It was recorded FIRST, against the code of before O5b (the `if hub.is_online ... else NATS ... else 0x000D0011` of
//! `execute_agent_command` and the three answer helpers of `http/server_ops.rs`), and the file `agent_gateway_golden.txt` next to this
//! one is that recording: every row is `scenario => what the facade answered`, plus, where a call sends something, what the other
//! end SAW (the command the hub's stream received, the request the relay published). The same scenarios run, unchanged, against the
//! facades after O5b (through `Ports::agents`): a row that differs is a change of behaviour of the backend's own API.
//!
//! Recording: `VEZHA_AGENT_GATEWAY_GOLDEN_OUT=<path> cargo test ... agent_gateway_golden` writes the rows to `<path>` instead of
//! comparing them. Not set in CI; the committed file is what is compared.
//!
//! What it does NOT hold (the old answer would fail after the migration, or the scenario needs a database): the upgrade route, which
//! the database tier pins in `http_characterization_streaming_tests/qa151.rs` (`the_upgrade_dispatch_goes_to_the_hub_when_the_agent_is_
//! here_and_to_the_relay_when_not`, unchanged by O5b), and the 30 s + 30 s waits of the hub, which `agent_send_tests` and
//! `command_waiter_tests` pin and O5b leaves unchanged (the hub keeps every timer).

use std::collections::HashMap;
use std::time::Duration;

use tokio::sync::mpsc;
use uuid::Uuid;
use vezha_application::BusError;

use crate::grpc_modes::{AGENT_STUCK_ERROR, COMMAND_WAITER_DROPPED, command_reply_json};
use crate::http_harness::TestApp;
use crate::nats_stub::NatsStub;
use crate::proto::v1 as grpc;
use crate::*;

const GOLDEN: &str = include_str!("agent_gateway_golden.txt");

/// What an answer is, as one line: `status code text`, plus what the VEZHA-211 classifier reads of it (`unknown_outcome_reason`).
fn api_error_row(error: &ApiError) -> String {
    format!(
        "{} {:#010X} {:?}{}{}",
        error.status.as_u16(),
        error.code,
        error.message,
        match error.retry_after {
            Some(secs) => format!(" retry-after {secs}"),
            None => String::new(),
        },
        match unknown_outcome_reason(error) {
            Some(reason) => format!(" [outcome unknown: {reason}]"),
            None => String::new(),
        }
    )
}

fn outcome_row(outcome: &Result<axum::Json<CommandResultDto>, ApiError>) -> String {
    match outcome {
        Ok(axum::Json(result)) => format!(
            "ok success={} output={:?} error={:?}",
            result.success, result.output, result.error
        ),
        Err(error) => api_error_row(error),
    }
}

/// The table of what the three answer helpers say, row by row.
fn answer_rows() -> Vec<String> {
    let mut rows = Vec::new();

    // the hub's own words, through the local answer
    let stuck_with_tail = format!("{AGENT_STUCK_ERROR} (and more)");
    let texts: Vec<(&str, String)> = vec![
        ("not connected", "Agent not connected".into()),
        ("the stuck agent", AGENT_STUCK_ERROR.to_string()),
        (
            "not connected with a tail",
            "Agent not connected: custom".into(),
        ),
        (
            "a text that only contains it",
            "the Agent not connected".into(),
        ),
        ("timed out", "Command timed out".into()),
        ("timed out with a full stop", "Command timed out.".into()),
        ("send failed", "Send to agent failed".into()),
        ("waiter dropped", COMMAND_WAITER_DROPPED.to_string()),
        (
            "the moved tunnel",
            "The agent stream that owns the tunnel has ended".into(),
        ),
        (
            "an oversized frame",
            "Tunnel frame too large: 5 bytes, at most 4".into(),
        ),
        ("the stuck text with a tail", stuck_with_tail),
        ("an empty text", String::new()),
        ("another case", "agent not connected".into()),
        ("hostile", "<script>alert(1)</script>\n\u{0}secret".into()),
    ];
    for (name, text) in &texts {
        rows.push(format!(
            "hub error / {name} => {}",
            api_error_row(&hub_command_error(text.clone()))
        ));
    }

    // the relay's steps, through the bus error table
    let bus_errors: Vec<(&str, BusError)> = vec![
        ("no responders", BusError::NoResponders),
        ("not configured", BusError::NotConfigured),
        ("timeout", BusError::Timeout),
        ("reply lost", BusError::ReplyLost),
        ("subscribe failed", BusError::SubscribeFailed("boom".into())),
        ("flush failed", BusError::FlushFailed("boom".into())),
        ("publish failed", BusError::PublishFailed("boom".into())),
        ("payload too large", BusError::PayloadTooLarge("big".into())),
        ("down", BusError::Down("gone".into())),
        (
            "not wired",
            BusError::NotWired(vezha_application::NotWired {
                port: "event_bus",
                operation: "request",
            }),
        ),
    ];
    for (name, error) in &bus_errors {
        rows.push(format!(
            "relay error / {name} => {}",
            api_error_row(&relay_error(error))
        ));
    }

    // the replies of an ingress node, through the reply parser
    let replies: Vec<(&str, String)> = vec![
        (
            "a result",
            r#"{"success":true,"output":"out","error":""}"#.into(),
        ),
        (
            "a failure of the command",
            r#"{"success":false,"output":"","error":"it failed"}"#.into(),
        ),
        (
            "empty fields",
            r#"{"success":true,"output":"","error":""}"#.into(),
        ),
        (
            "extra fields",
            r#"{"success":true,"output":"o","error":"","node":"n","x":[1]}"#.into(),
        ),
        (
            "not connected",
            r#"{"success":false,"output":"","error":"Agent not connected","transport_error":"not_connected"}"#
                .into(),
        ),
        (
            "not connected, no text",
            r#"{"success":false,"output":"","error":"","transport_error":"not_connected"}"#.into(),
        ),
        (
            "timeout",
            r#"{"success":false,"output":"","error":"Command timed out","transport_error":"timeout"}"#
                .into(),
        ),
        (
            "timeout, no text",
            r#"{"success":false,"output":"","error":"","transport_error":"timeout"}"#.into(),
        ),
        (
            "send failed",
            r#"{"success":false,"output":"","error":"Send to agent failed","transport_error":"send_failed"}"#
                .into(),
        ),
        (
            "waiter dropped keeps the hub's text",
            r#"{"success":false,"output":"","error":"whatever the sender put","transport_error":"waiter_dropped"}"#
                .into(),
        ),
        (
            "waiter dropped, no text",
            r#"{"success":false,"output":"","error":"","transport_error":"waiter_dropped"}"#.into(),
        ),
        (
            "an unknown word",
            r#"{"success":false,"output":"","error":"from a newer node","transport_error":"from_the_future"}"#
                .into(),
        ),
        (
            "an unknown word, no text",
            r#"{"success":false,"output":"","error":"","transport_error":"from_the_future"}"#.into(),
        ),
        (
            "a typo of a word",
            r#"{"success":false,"output":"","error":"hub text","transport_error":"Timeout"}"#.into(),
        ),
        (
            "a word next to success true",
            r#"{"success":true,"output":"","error":"text","transport_error":"timeout"}"#.into(),
        ),
        (
            "a null word",
            r#"{"success":true,"output":"o","error":"","transport_error":null}"#.into(),
        ),
        ("not json", "this is not an envelope".into()),
        ("empty body", String::new()),
        (
            "a missing field",
            r#"{"success":false,"transport_error":"timeout"}"#.into(),
        ),
        (
            "a field of the wrong type",
            r#"{"success":"yes","output":"","error":""}"#.into(),
        ),
        (
            "a word of the wrong type",
            r#"{"success":false,"output":"","error":"","transport_error":1}"#.into(),
        ),
        ("an array", "[1,2]".into()),
        ("a hostile value in the wrong place", r#"{"success":"<b>x</b>","output":"","error":""}"#.into()),
    ];
    for (name, body) in &replies {
        let answer = parse_nats_command_reply(body.as_bytes());
        rows.push(format!("relay reply / {name} => {}", outcome_row(&answer)));
    }
    // a very large text is carried as it is
    let big = "x".repeat(70_000);
    let body = format!(
        r#"{{"success":false,"output":"","error":"{big}","transport_error":"send_failed"}}"#
    );
    let answer = parse_nats_command_reply(body.as_bytes());
    rows.push(format!(
        "relay reply / a 70000 byte text => {}",
        match &answer {
            Err(error) => format!(
                "{} {:#010X} len={}",
                error.status.as_u16(),
                error.code,
                error.message.len()
            ),
            Ok(_) => "ok".into(),
        }
    ));

    // what the ingress node answers (the body a business node parses)
    rows.push(format!(
        "ingress reply / the agent's result => {}",
        command_reply_json(Ok(grpc::CommandResult {
            command_id: "ignored".into(),
            success: true,
            output: "out".into(),
            error: "err".into(),
            ..Default::default()
        }))
    ));
    for (name, text) in &texts {
        rows.push(format!(
            "ingress reply / hub error {name} => {}",
            command_reply_json(Err(text.clone()))
        ));
    }
    rows
}

/// The agent's stream of a hub, as a test plays it: the messages the hub sent it.
struct Stream {
    rx: mpsc::Receiver<Result<grpc::ServerToAgent, tonic::Status>>,
    _registration: crate::grpc_modes::StreamRegistration,
}

impl Stream {
    /// The first command the hub sent: `type=<n> params=<sorted>`.
    fn command_row(&mut self) -> String {
        match self.rx.try_recv() {
            Ok(Ok(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Command(command)),
            })) => {
                let mut params: Vec<_> = command.params.iter().collect();
                params.sort();
                format!("type={} params={params:?}", command.command_type)
            }
            other => format!("not a command: {:?}", other.map(|_| ())),
        }
    }
}

async fn register(app: &TestApp, server: Uuid, room: usize) -> Stream {
    let (tx, rx) = mpsc::channel(room);
    let registration = app.state.agent_hub.register(server, tx).await;
    Stream {
        rx,
        _registration: registration,
    }
}

fn params() -> HashMap<String, String> {
    HashMap::from([("path".to_string(), "/tmp/\u{fc}ber".to_string())])
}

async fn app_with_bus(stub: &NatsStub) -> TestApp {
    TestApp::builder()
        .config_value("NATS_URL", &stub.url())
        .build()
        .await
}

fn published_row(stub: &NatsStub, server: Uuid) -> String {
    let all = stub.published_on("vezha.cmd.");
    format!(
        "published on cmd: {} [{}]",
        all.len(),
        all.iter()
            .map(|p| format!(
                "{} reply={} body={}",
                p.subject.replace(&server.to_string(), "<server>"),
                p.reply.is_some(),
                p.text()
            ))
            .collect::<Vec<_>>()
            .join(" | ")
    )
}

/// The routing decision of `execute_agent_command`, for every combination of "the hub holds the agent" and "the deployment has a bus".
async fn routing_rows() -> Vec<String> {
    let mut rows = Vec::new();
    let reply_ok = br#"{"success":true,"output":"from the relay","error":""}"#.to_vec();

    // 1. the hub holds the agent, no bus: the command is sent on its stream; nobody answers: the hub's 30 s wait ends
    {
        let app = TestApp::unconnected().await;
        let server = Uuid::new_v4();
        let mut stream = register(&app, server, 8).await;
        tokio::time::pause();
        let outcome = execute_agent_command(&app.state, server, 10, params()).await;
        rows.push(format!(
            "routing / the hub holds the agent, no bus => the stream saw {}; answer {}",
            stream.command_row(),
            outcome_row(&outcome)
        ));
    }
    tokio::time::resume();

    // 2. the hub holds the agent AND there is a bus: the hub wins, the bus sees nothing (the agent's channel is closed so the answer is quick)
    {
        let stub = NatsStub::start().await;
        stub.respond("vezha.cmd.", {
            let reply = reply_ok.clone();
            move |_| Some(reply.clone())
        });
        let app = app_with_bus(&stub).await;
        let server = Uuid::new_v4();
        let stream = register(&app, server, 8).await;
        drop(stream.rx);
        let outcome = execute_agent_command(&app.state, server, 10, params()).await;
        rows.push(format!(
            "routing / the hub holds the agent, a bus => answer {}; {}",
            outcome_row(&outcome),
            published_row(&stub, server)
        ));
    }

    // 3. nobody holds the agent here, no bus
    {
        let app = TestApp::unconnected().await;
        let outcome = execute_agent_command(&app.state, Uuid::new_v4(), 10, params()).await;
        rows.push(format!(
            "routing / no hub, no bus => answer {}",
            outcome_row(&outcome)
        ));
    }

    // 4. not here, a bus whose node answers
    {
        let stub = NatsStub::start().await;
        stub.respond("vezha.cmd.", {
            let reply = reply_ok.clone();
            move |_| Some(reply.clone())
        });
        let app = app_with_bus(&stub).await;
        let server = Uuid::new_v4();
        let outcome = execute_agent_command(&app.state, server, 10, params()).await;
        rows.push(format!(
            "routing / no hub, a bus that answers => answer {}; {}",
            outcome_row(&outcome),
            published_row(&stub, server)
        ));
    }

    // 5. not here, a bus with nobody listening for the agent (the server's 503)
    {
        let stub = NatsStub::start().await;
        stub.answer_no_responders();
        let app = app_with_bus(&stub).await;
        let server = Uuid::new_v4();
        let outcome = execute_agent_command(&app.state, server, 10, params()).await;
        rows.push(format!(
            "routing / no hub, a bus with no responders => answer {}",
            outcome_row(&outcome)
        ));
    }

    // 6. not here, a bus whose node answers with a transport error word
    {
        let stub = NatsStub::start().await;
        stub.respond("vezha.cmd.", |_| {
            Some(
                br#"{"success":false,"output":"","error":"Agent not connected","transport_error":"not_connected"}"#
                    .to_vec(),
            )
        });
        let app = app_with_bus(&stub).await;
        let outcome = execute_agent_command(&app.state, Uuid::new_v4(), 10, params()).await;
        rows.push(format!(
            "routing / no hub, a bus whose node says not connected => answer {}",
            outcome_row(&outcome)
        ));
    }

    // 7. the request the relay publishes, for an empty and a single parameter (the wire a rolling upgrade depends on)
    {
        let stub = NatsStub::start().await;
        stub.respond("vezha.cmd.", {
            let reply = reply_ok.clone();
            move |_| Some(reply.clone())
        });
        let bus = crate::nats_stub::connect_bus(&stub.url()).await;
        let server = Uuid::new_v4();
        for (name, params) in [
            ("no parameters", HashMap::new()),
            (
                "one parameter",
                HashMap::from([("k".to_string(), "v \"q\" &?#".to_string())]),
            ),
        ] {
            let answer = execute_command_via_nats(&bus, server, 14, params).await;
            rows.push(format!(
                "relay wire / {name} => answer {}",
                outcome_row(&answer)
            ));
        }
        rows.push(format!(
            "relay wire / the requests => {}",
            published_row(&stub, server)
        ));
    }

    // 8. the relay's own wait of 30 s ends: 504 with the relay's code (a silent bus on the paused clock)
    {
        let stub = NatsStub::start().await;
        let bus = crate::nats_stub::connect_bus(&stub.url()).await;
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let answer = execute_command_via_nats(&bus, Uuid::new_v4(), 5, HashMap::new()).await;
        let waited = started.elapsed();
        rows.push(format!(
            "relay wait / a silent bus => answer {}; waited 30 s: {}",
            outcome_row(&answer),
            waited >= Duration::from_secs(30) && waited < Duration::from_secs(31)
        ));
        tokio::time::resume();
    }
    rows
}

#[tokio::test]
async fn the_agent_command_facades_answer_as_they_always_did() {
    let mut rows = answer_rows();
    rows.extend(routing_rows().await);
    let text = rows.join("\n") + "\n";
    if let Ok(path) = std::env::var("VEZHA_AGENT_GATEWAY_GOLDEN_OUT") {
        std::fs::write(&path, &text).expect("write the golden");
        return;
    }
    let golden: Vec<&str> = GOLDEN.lines().collect();
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(
            Some(row.as_str()),
            golden.get(i).copied(),
            "row {i} differs from the golden"
        );
    }
    assert_eq!(
        golden.len(),
        rows.len(),
        "the golden has rows the run did not produce"
    );
}
