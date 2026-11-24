//! VEZHA-206 QA (independent): the command cap through the REAL terminal path (browser
//! WebSocket, the line parser, the writer, the database, the audit read), database tier.
//!
//! The developer's tests send 399,000 characters and 1 MB; these add a 4 MB line, the lines
//! at 4095 / 4096 / 4097 characters with padding in front and behind, backspace past the cap,
//! non-ASCII and control bytes inside a long line, and ten 399,000-character lines in one frame
//! with the audit read afterwards.

use axum::http::StatusCode;

use super::*;

const CAP: usize = 4096;

fn marker(n: usize) -> String {
    format!("…[truncated {n} chars]")
}

/// A 4 MiB line (more than the 399,000 of the QA of VEZHA-138) is one row of at most 4096
/// characters and a marker that names the rest, whatever the frame size the socket takes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa206_a_4_mib_line_is_one_capped_row() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let n = 4 * 1024 * 1024;
    let mut frame = "z".repeat(n).into_bytes();
    frame.push(b'\r');
    send_and_wait(&mut ws, &built, &frame, 1).await;
    let rows = typed_rows(&built).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0], format!("{}{}", "z".repeat(CAP), marker(n - CAP)));
    // the same bytes in 64 frames of 64 KiB: the same row
    let (built2, _dirs2) = agent_app(AgentScript::Obliging).await;
    let (mut ws2, _session2) = open_tunnel(&built2, Who::Owner, TERMINAL_PATH, 8).await;
    for _ in 0..64 {
        ws2.send_binary(&vec![b'z'; 64 * 1024]).await;
    }
    send_and_wait(&mut ws2, &built2, b"\r", 1).await;
    let rows = typed_rows(&built2).await;
    assert_eq!(
        rows,
        vec![format!("{}{}", "z".repeat(CAP), marker(n - CAP))]
    );
}

/// The edges of the cap, one line each, in ONE frame: 4095, 4096, 4097 characters; padding in
/// front (not counted, trimmed anyway); blanks behind a full line (counted by the parser, which
/// does not know they are trailing: a marker for blanks only, recorded as a cosmetic finding);
/// backspace past the cap; Ctrl+C after it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa206_the_lines_at_the_edges_of_the_cap_through_the_terminal() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let mut frame: Vec<u8> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    let mut line = |frame: &mut Vec<u8>, bytes: Vec<u8>, stored: Option<String>| {
        frame.extend_from_slice(&bytes);
        frame.push(b'\r');
        if let Some(s) = stored {
            expected.push(s);
        }
    };
    let a = |n: usize| "a".repeat(n);
    line(&mut frame, a(CAP - 1).into_bytes(), Some(a(CAP - 1)));
    line(&mut frame, a(CAP).into_bytes(), Some(a(CAP)));
    line(
        &mut frame,
        a(CAP + 1).into_bytes(),
        Some(format!("{}{}", a(CAP), marker(1))),
    );
    // 300 blanks in front of a full line: the blanks use none of the budget
    line(
        &mut frame,
        format!("{}{}", " ".repeat(300), a(CAP)).into_bytes(),
        Some(a(CAP)),
    );
    // blanks behind a full line: counted (the parser cannot know they are the last ones)
    line(
        &mut frame,
        format!("{}   ", a(CAP)).into_bytes(),
        Some(format!("{}{}", a(CAP), marker(3))),
    );
    // 4097 characters and one DEL: the counted one goes first, the line is 4096 whole
    let mut v = a(CAP + 1).into_bytes();
    v.push(0x7f);
    line(&mut frame, v, Some(a(CAP)));
    // 4097 and two DELs: the second takes a character that was kept
    let mut v = a(CAP + 1).into_bytes();
    v.extend_from_slice(&[0x7f, 0x7f]);
    line(&mut frame, v, Some(a(CAP - 1)));
    // 5000 characters, Ctrl+C, then "ok": the counter is cleared with the buffer
    let mut v = a(5000).into_bytes();
    v.push(0x03);
    v.extend_from_slice(b"ok");
    line(&mut frame, v, Some("ok".to_string()));
    // an empty line and a line of only blanks store nothing
    line(&mut frame, Vec::new(), None);
    line(&mut frame, " ".repeat(10_000).into_bytes(), None);
    // a final barrier row
    line(&mut frame, b"barrier".to_vec(), Some("barrier".to_string()));
    send_and_wait(&mut ws, &built, &frame, expected.len()).await;
    assert_eq!(typed_rows(&built).await, expected);
}

/// Non-ASCII and control bytes inside a long line are dropped by the parser BEFORE the cap and
/// do not count: 4090 characters, a two-byte letter, a NUL, a four-byte emoji, an ESC, then ten
/// more characters is a line of 4100 stored characters (4096 kept, 4 counted).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa206_non_ascii_and_control_bytes_in_a_long_line_do_not_reach_the_row() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let mut frame = "x".repeat(CAP - 6).into_bytes();
    frame.extend_from_slice("é".as_bytes());
    frame.push(0);
    frame.extend_from_slice("😀".as_bytes());
    frame.push(0x1b); // a bare ESC: swallows the next character as an escape sequence
    frame.extend_from_slice(b"[A"); // finishes the sequence
    frame.extend_from_slice("日本語".as_bytes());
    frame.extend_from_slice(b"yyyyyyyyyy\r");
    send_and_wait(&mut ws, &built, &frame, 1).await;
    let rows = typed_rows(&built).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0],
        format!("{}{}{}", "x".repeat(CAP - 6), "y".repeat(6), marker(4))
    );
    assert!(rows[0].is_ascii() || rows[0].ends_with(&marker(4)));
    // the JSON of the row is valid and holds no NUL
    let nul: String = scalar(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand' \
         AND position(chr(1) in metadata::text) > 0",
    )
    .await;
    assert_eq!(nul, "0");
}

/// Ten 399,000-character lines in one frame (about 4 MB): ten rows of at most 4096 characters
/// plus the marker, and the audit read of the cluster (an Owner, `pageSize=200`) is small.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa206_ten_399000_character_lines_in_one_frame_and_the_audit_read_stays_small() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let mut frame: Vec<u8> = Vec::new();
    for i in 0..10u8 {
        frame.extend(std::iter::repeat_n(b'a' + i, 399_000));
        frame.push(b'\r');
    }
    send_and_wait(&mut ws, &built, &frame, 10).await;
    let rows = typed_rows(&built).await;
    assert_eq!(rows.len(), 10);
    for (i, row) in rows.iter().enumerate() {
        let letter = char::from(b'a' + u8::try_from(i).unwrap());
        assert_eq!(
            *row,
            format!(
                "{}{}",
                letter.to_string().repeat(CAP),
                marker(399_000 - CAP)
            )
        );
    }
    let read = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit?pageSize=200",
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK);
    assert!(
        read.body.len() < 60_000,
        "the audit read of ten pasted lines is {} bytes (the old code: ~4 MB)",
        read.body.len()
    );
}
