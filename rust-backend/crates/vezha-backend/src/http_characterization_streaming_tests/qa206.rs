//! VEZHA-206 QA (independent): the command cap through the REAL terminal path (browser
//! WebSocket, the line parser, the writer, the database, the audit read), database tier.
//!
//! The developer's tests send 399,000 characters and 1 MB; these add a 4 MB line, the lines
//! at 4095 / 4096 / 4097 characters with padding in front and behind, backspace past the cap,
//! non-ASCII and control bytes inside a long line, and ten 399,000-character lines in one frame
//! with the audit read afterwards.
//!
//! INTEGRATION (run4-206-int): the QA wrote these against the first design of the parser (ONE
//! row per line, `…[truncated N chars]`). The TL review restored the VEZHA-156 cut-and-continue
//! (rows of at most 4096 characters, a line budget of `TERMINAL_AUDIT_LINE_ROWS` = 16 rows =
//! 64 KiB, the 16th row ends with the truncation marker), so these tests now pin THAT behaviour:
//! the intent is the same (a bounded number of rows per line, a bounded total stored, nothing
//! hidden below the budget, a marker that names the dropped count, a bounded audit read), the
//! expected rows are not. See rust-backend/TESTING.md, "VEZHA-206 integration", flipped rows.

use axum::http::StatusCode;

use super::*;

const CAP: usize = TERMINAL_AUDIT_LINE_CAP;
const ROWS: usize = TERMINAL_AUDIT_LINE_ROWS;

fn marker(n: usize) -> String {
    format!("…[truncated {n} chars]")
}

/// The rows the parser stores for ONE line of `n` non-blank characters `ch`: cap-sized rows, each
/// but the last of the budget ends with the cut marker, the last row of the budget names the
/// characters beyond it, a line that fits the budget has no truncation marker.
fn rows_of_line(ch: char, n: usize) -> Vec<String> {
    let part = |len: usize| ch.to_string().repeat(len);
    if n <= CAP {
        return vec![part(n)];
    }
    let k = n.div_ceil(CAP).min(ROWS);
    let mut rows: Vec<String> = (0..k - 1)
        .map(|_| format!("{}{TERMINAL_AUDIT_CUT_MARKER}", part(CAP)))
        .collect();
    rows.push(if n > ROWS * CAP {
        format!("{}{}", part(CAP), marker(n - ROWS * CAP))
    } else {
        part(n - (k - 1) * CAP)
    });
    rows
}

/// The bytes the stored `metadata` of the command rows add up to.
async fn stored_bytes(built: &Built) -> i64 {
    scalar(
        built,
        "SELECT COALESCE(sum(length(metadata::text)), 0)::text FROM audit_log \
         WHERE action = 'TerminalCommand'",
    )
    .await
    .parse()
    .unwrap()
}

/// A 4 MiB line (more than the 399,000 of the QA of VEZHA-138) is the 16 rows of its budget: 15
/// cut rows and a last one that names the characters not stored, whatever the frame size the
/// socket takes. The rows of the paste are bounded (16), so is what is stored (about 64 KiB).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa206_a_4_mib_line_is_the_rows_of_its_budget() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let n = 4 * 1024 * 1024;
    let mut frame = "z".repeat(n).into_bytes();
    frame.push(b'\r');
    send_and_wait(&mut ws, &built, &frame, ROWS).await;
    let rows = typed_rows(&built).await;
    assert_eq!(rows.len(), ROWS);
    assert_eq!(rows, rows_of_line('z', n));
    assert!(rows[ROWS - 1].ends_with(&marker(n - ROWS * CAP)));
    let total = stored_bytes(&built).await;
    assert!(total < 70_000, "the paste is {total} bytes in all");
    // the same bytes in 64 frames of 64 KiB: the same rows
    let (built2, _dirs2) = agent_app(AgentScript::Obliging).await;
    let (mut ws2, _session2) = open_tunnel(&built2, Who::Owner, TERMINAL_PATH, 8).await;
    for _ in 0..64 {
        ws2.send_binary(&vec![b'z'; 64 * 1024]).await;
    }
    send_and_wait(&mut ws2, &built2, b"\r", ROWS).await;
    assert_eq!(typed_rows(&built2).await, rows_of_line('z', n));
}

/// The edges of the cap and of the budget, one line each, in ONE frame: 4095, 4096, 4097
/// characters; padding in front (not counted, trimmed anyway); blanks behind a full line (held
/// back, so a line that ends in blanks at the cap is neither cut nor marked: the cosmetic F6a of
/// the QA is gone); backspace and Ctrl+C past the cap (a row that was already cut stays on the
/// record: nothing typed is hidden); the edges of the budget of 16 rows.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa206_the_lines_at_the_edges_of_the_cap_through_the_terminal() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let mut frame: Vec<u8> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    let mut line = |frame: &mut Vec<u8>, bytes: Vec<u8>, stored: Vec<String>| {
        frame.extend_from_slice(&bytes);
        frame.push(b'\r');
        expected.extend(stored);
    };
    let a = |n: usize| "a".repeat(n);
    let cut = |text: String| format!("{text}{TERMINAL_AUDIT_CUT_MARKER}");
    line(&mut frame, a(CAP - 1).into_bytes(), vec![a(CAP - 1)]);
    line(&mut frame, a(CAP).into_bytes(), vec![a(CAP)]);
    // one over: a cut row and a row of the one character (VEZHA-156), no truncation marker
    line(&mut frame, a(CAP + 1).into_bytes(), vec![cut(a(CAP)), a(1)]);
    // 300 blanks in front of a full line: the blanks use none of the budget
    line(
        &mut frame,
        format!("{}{}", " ".repeat(300), a(CAP)).into_bytes(),
        vec![a(CAP)],
    );
    // blanks behind a full line: held, then trimmed with the line (before: a marker for blanks)
    line(
        &mut frame,
        format!("{}   ", a(CAP)).into_bytes(),
        vec![a(CAP)],
    );
    // 4097 characters and one DEL: the 4096 are cut as a row when the 4097th comes (it is on the
    // record), the DEL takes the 4097th; the line ends empty. Before: one row of 4096 whole.
    let mut v = a(CAP + 1).into_bytes();
    v.push(0x7f);
    line(&mut frame, v, vec![cut(a(CAP))]);
    // 4097 and two DELs: the second DEL has nothing of the line left to take (the cut row stays)
    let mut v = a(CAP + 1).into_bytes();
    v.extend_from_slice(&[0x7f, 0x7f]);
    line(&mut frame, v, vec![cut(a(CAP))]);
    // 5000 characters, Ctrl+C, then "ok": the cut row stays, the rest of the line is gone
    let mut v = a(5000).into_bytes();
    v.push(0x03);
    v.extend_from_slice(b"ok");
    line(&mut frame, v, vec![cut(a(CAP)), "ok".to_string()]);
    // past the budget: 17 rows of characters, Ctrl+C, then "ok": the counter is cleared with the
    // buffer, so "ok" is a row of its own and carries no marker
    let mut v = a((ROWS + 1) * CAP).into_bytes();
    v.push(0x03);
    v.extend_from_slice(b"ok");
    let mut stored: Vec<String> = (0..ROWS - 1).map(|_| cut(a(CAP))).collect();
    stored.push("ok".to_string());
    line(&mut frame, v, stored);
    // the edges of the budget: exactly 16 rows has no marker, one character more has the count
    line(
        &mut frame,
        a(ROWS * CAP).into_bytes(),
        rows_of_line('a', ROWS * CAP),
    );
    line(
        &mut frame,
        a(ROWS * CAP + 1).into_bytes(),
        rows_of_line('a', ROWS * CAP + 1),
    );
    assert!(rows_of_line('a', ROWS * CAP + 1)[ROWS - 1].ends_with(&marker(1)));
    // an empty line and a line of only blanks store nothing
    line(&mut frame, Vec::new(), Vec::new());
    line(&mut frame, " ".repeat(10_000).into_bytes(), Vec::new());
    // a final barrier row
    line(&mut frame, b"barrier".to_vec(), vec!["barrier".to_string()]);
    send_and_wait(&mut ws, &built, &frame, expected.len()).await;
    assert_eq!(typed_rows(&built).await, expected);
}

/// Non-ASCII and control bytes inside a long line are dropped by the parser BEFORE the cap and
/// do not count: 4090 characters, a two-byte letter, a NUL, a four-byte emoji, an ESC, then ten
/// more characters is a line of 4100 stored characters: a cut row of 4096 and a row of 4.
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
    send_and_wait(&mut ws, &built, &frame, 2).await;
    let rows = typed_rows(&built).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0],
        format!(
            "{}{}{TERMINAL_AUDIT_CUT_MARKER}",
            "x".repeat(CAP - 6),
            "y".repeat(6)
        )
    );
    assert_eq!(rows[1], "y".repeat(4));
    assert!(rows.iter().all(|r| r.is_ascii()));
    // the JSON of the row is valid and holds no NUL
    let nul: String = scalar(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand' \
         AND position(chr(1) in metadata::text) > 0",
    )
    .await;
    assert_eq!(nul, "0");
}

/// Ten 399,000-character lines in one frame (about 4 MB): ten times the 16 rows of the budget (15
/// cut rows, a last row that names 333,464 characters), each row at most 4096 characters plus a
/// marker, and the audit read of the cluster (an Owner, `pageSize=200`) is bounded by the rows
/// stored (the old code: ~4 MB; the single-row design: 45 KB; this one: about 700 KB for 160 rows).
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
    send_and_wait(&mut ws, &built, &frame, 10 * ROWS).await;
    let rows = typed_rows(&built).await;
    assert_eq!(rows.len(), 10 * ROWS);
    for i in 0..10u8 {
        let want = rows_of_line(char::from(b'a' + i), 399_000);
        assert_eq!(want.len(), ROWS);
        assert!(want[ROWS - 1].ends_with(&marker(399_000 - ROWS * CAP)));
        let at = usize::from(i) * ROWS;
        assert_eq!(rows[at..at + ROWS], want[..], "line {i}");
    }
    // what is stored: at most 16 rows x (4096 + the longer marker + the JSON around it) per line
    let total = stored_bytes(&built).await;
    let per_row_max = i64::try_from(CAP + TERMINAL_AUDIT_CUT_MARKER.len() + 64).unwrap();
    assert!(
        total <= 10 * i64::try_from(ROWS).unwrap() * per_row_max,
        "the ten pasted lines are {total} bytes in all"
    );
    let read = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit?pageSize=200",
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK);
    // far below what the paste holds (3.99 MB) and bounded by the 160 rows stored plus the
    // envelope of each entry
    assert!(
        read.body.len() < 1_000_000,
        "the audit read of ten pasted lines is {} bytes (the old code: ~4 MB)",
        read.body.len()
    );
}
