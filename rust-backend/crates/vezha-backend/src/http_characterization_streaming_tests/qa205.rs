//! VEZHA-205 slice 1, independent QA (run8-i205-qa), database tier: the BROWSER NODE's consumer of
//! the echo mode (`run_terminal_nats_with_audit`, the arm on `vezha.tunnel-mode.<session>.>`)
//! through the real route, a real browser WebSocket, the in-process NATS server, no agent on this
//! node (so the session is the NATS-relayed kind), and the real audit rows.
//!
//! The developer pinned this arm by a source test and by the pure `admit_mode_message` tests only
//! (their note: "not by a socket-level test"). The canary is obviously fake.

use super::super::characterization::AgentReply;
use super::*;

async fn rows(built: &Built) -> Vec<String> {
    typed_rows(built).await
}

/// Sends `line` and waits for its row; returns the text of that row.
async fn type_line(ws: &mut WsClient, built: &Built, line: &[u8]) -> String {
    let before = rows(built).await.len();
    ws.send_binary(line).await;
    wait_for_count(built, COMMAND_ROWS, &(before + 1).to_string()).await;
    rows(built).await.pop().expect("the new row")
}

const MARKER: &str = "[input not recorded: echo off]";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_browser_node_applies_only_the_mode_its_own_agent_published() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &dirs).await;
    let nats = built.nats.as_ref().expect("the NATS stub");
    let addr = built.socket().await.addr();
    let outcome = ws_connect(
        addr,
        &resolve(&built, TERMINAL_PATH),
        &auth(&built, Who::Owner),
    )
    .await;
    let WsOutcome::Open(mut ws, _) = outcome else {
        panic!("the tunnel handshake was refused");
    };

    // the start message the browser node publishes names the session and the server
    let mut found = None;
    for _ in 0..200 {
        found = nats
            .published_on("vezha.tunnel.")
            .into_iter()
            .find_map(|p| {
                p.subject
                    .strip_suffix(".start-terminal")
                    .map(str::to_string)
            });
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let subject = found.expect("a start-terminal message");
    let rest = subject.strip_prefix("vezha.tunnel.").unwrap();
    let (server, session) = rest.split_once(".to-agent.").expect("the subject shape");
    let mode_subject = format!("vezha.tunnel-mode.{session}.{server}");
    // subscribed to its own session's mode family, before the start message was seen
    let subs = nats.subscriptions();
    assert!(
        subs.contains(&format!("vezha.tunnel-mode.{session}.>")),
        "the mode subscription is made before the start message: {subs:?}"
    );

    // no mode yet: a line is recorded as typed, like an old agent's
    assert_eq!(type_line(&mut ws, &built, b"ls\r").await, "ls");

    // the agent's node says NO_ECHO: probes of ours until the browser node has it (the message
    // travels the stub and the consumer; a probe typed before it arrives is recorded, as the design says)
    nats.inject(&mode_subject, &[2]);
    let mut admitted = false;
    for _ in 0..150 {
        if type_line(&mut ws, &built, b"ZQ\r").await == MARKER {
            admitted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        admitted,
        "the NO_ECHO message of the session's agent was never applied"
    );

    // everything below is typed AFTER the mode is proven: a recorded byte of SECRETPW is a leak
    let other_server = Uuid::new_v4();
    let forged: Vec<(String, Vec<u8>)> = vec![
        // another server's agent names this session
        (
            format!("vezha.tunnel-mode.{session}.{other_server}"),
            vec![1],
        ),
        // an id spelled another way (uppercase, braces, no hyphens, a urn)
        (
            format!("vezha.tunnel-mode.{session}.{}", server.to_uppercase()),
            vec![1],
        ),
        (
            format!("vezha.tunnel-mode.{session}.{}", server.replace('-', "")),
            vec![1],
        ),
        (format!("vezha.tunnel-mode.{session}.{{{server}}}"), vec![1]),
        // no owner at all, an extra token, a trailing dot
        (format!("vezha.tunnel-mode.{session}"), vec![1]),
        (format!("vezha.tunnel-mode.{session}.{server}.x"), vec![1]),
        // the right subject, a body that is not one byte of 0..=2
        (mode_subject.clone(), vec![1, 1]),
        (mode_subject.clone(), vec![]),
        (mode_subject.clone(), vec![9]),
        (mode_subject.clone(), vec![255]),
        (mode_subject.clone(), b"1".to_vec()),
    ];
    for (subj, body) in &forged {
        nats.inject(subj, body);
    }
    // another session's mode family and the tunnel-out family: not this session's mode
    nats.inject(
        &format!("vezha.tunnel-mode.{}.{server}", Uuid::new_v4()),
        &[1],
    );
    nats.inject(&format!("vezha.tunnel-out.{session}.mode.{server}"), &[1]);
    for round in 0..12 {
        let row = type_line(&mut ws, &built, b"SECRETPW\r").await;
        assert_eq!(row, MARKER, "round {round}: a forged mode was applied");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // the real thing back to ECHO is applied (so the refusals above were not a dead consumer)
    nats.inject(&mode_subject, &[1]);
    let mut echoed = false;
    for _ in 0..150 {
        if type_line(&mut ws, &built, b"ZQ\r").await == "ZQ" {
            echoed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        echoed,
        "the ECHO message of the session's agent was never applied"
    );

    // and NO_ECHO again, applied, then no byte of SECRETPW is in the audit log at all
    nats.inject(&mode_subject, &[2]);
    let mut again = false;
    for _ in 0..150 {
        if type_line(&mut ws, &built, b"ZQ\r").await == MARKER {
            again = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(again);
    assert_eq!(type_line(&mut ws, &built, b"SECRETPW\r").await, MARKER);
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE metadata::text LIKE '%SECRETPW%'"
        )
        .await,
        "0"
    );
}

/// VEZHA-205 QA-fix batch (F4): the ingress node re-publishes the CURRENT mode every few seconds
/// (NATS is at-most-once), so the browser node gets the same message again and again. The real
/// consumer takes the repeats as they are: a repeat of NO_ECHO keeps the session redacted, a repeat
/// of ECHO keeps it recorded, and an interleaving of repeats ends on the last value. (The first
/// message of a session is "lost" here: only repeats are injected.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_browser_node_takes_repeats_of_the_mode_and_a_lost_first_message_is_repaired() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &dirs).await;
    let nats = built.nats.as_ref().expect("the NATS stub");
    let addr = built.socket().await.addr();
    let outcome = ws_connect(
        addr,
        &resolve(&built, TERMINAL_PATH),
        &auth(&built, Who::Owner),
    )
    .await;
    let WsOutcome::Open(mut ws, _) = outcome else {
        panic!("the tunnel handshake was refused");
    };
    let mut found = None;
    for _ in 0..200 {
        found = nats
            .published_on("vezha.tunnel.")
            .into_iter()
            .find_map(|p| {
                p.subject
                    .strip_suffix(".start-terminal")
                    .map(str::to_string)
            });
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let subject = found.expect("a start-terminal message");
    let rest = subject.strip_prefix("vezha.tunnel.").unwrap();
    let (server, session) = rest.split_once(".to-agent.").expect("the subject shape");
    let mode_subject = format!("vezha.tunnel-mode.{session}.{server}");

    // the message that carried NO_ECHO first was lost; its repeats arrive (several, in a row)
    for _ in 0..5 {
        nats.inject(&mode_subject, &[2]);
    }
    let mut applied = false;
    for _ in 0..150 {
        if type_line(&mut ws, &built, b"ZQ\r").await == MARKER {
            applied = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        applied,
        "a repeat of the lost NO_ECHO message was not applied"
    );
    // more repeats while the user types: still redacted, every time
    for round in 0..6 {
        nats.inject(&mode_subject, &[2]);
        let row = type_line(&mut ws, &built, b"SECRETPW\r").await;
        assert_eq!(row, MARKER, "round {round}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // the agent went back to ECHO and that message was repeated as well: recorded as typed
    for _ in 0..4 {
        nats.inject(&mode_subject, &[1]);
    }
    let mut echoed = false;
    for _ in 0..150 {
        if type_line(&mut ws, &built, b"ZQ\r").await == "ZQ" {
            echoed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(echoed, "the repeats of ECHO were not applied");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE metadata::text LIKE '%SECRETPW%'"
        )
        .await,
        "0"
    );
}
