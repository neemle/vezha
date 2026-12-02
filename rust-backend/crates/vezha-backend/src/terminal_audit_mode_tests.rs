//! VEZHA-205 slice 1: the typed-input audit policy (`terminal_audit_mode`) and its use by the
//! terminal audit parser (`TerminalAuditCtx::ingest_rows`).
//!
//! No database: the parser is pure and returns the rows it completed. The rows written through the
//! real relay are in the database tier (`http_characterization_streaming_tests.rs`, the
//! `tunnel_terminal_audit_echo_mode_*` tests), the hub and NATS side in
//! `grpc_modes/input_mode_tests.rs`.
//!
//! The tests below hold the policy to the decision of VEZHA-203: input typed while the PTY is in
//! echo-off mode is NEVER stored (not in the row, not in the buffer, not in a log line), the row
//! stays with the marker and a coarse length class, and while no agent reports a mode the parser
//! is exactly the parser of before.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use super::terminal_audit_mode::{
    AuditRow, InputAudit, InputMode, InputPolicy, MARKER_ECHO_OFF, MARKER_MODE_UNKNOWN,
    MARKER_POLICY, ModeRefusal, RedactReason, admit_mode_message, len_class, policy_from_lookup,
    policy_from_value,
};
use super::*;
use crate::nats_stub::mode_subject;

const ECHO: u8 = 1;
const NO_ECHO: u8 = 2;
const UNKNOWN: u8 = 0;

/// A parser under `policy` and the cell the agent side writes the mode into.
fn audit(policy: InputPolicy) -> (TerminalAuditCtx, Arc<AtomicU8>) {
    let cell = Arc::new(AtomicU8::new(UNKNOWN));
    let mut input = InputAudit::new(policy);
    input.bind_mode(cell.clone());
    let ctx = TerminalAuditCtx {
        pool: None,
        cluster_id: Uuid::nil(),
        user_id: Uuid::nil(),
        server_id: Uuid::nil(),
        ip: None,
        user_email: "u@vezha.test".to_string(),
        cmd_buf: String::new(),
        cmd_over: Default::default(),
        in_escape: false,
        writer: None,
        input,
    };
    (ctx, cell)
}

/// Feeds `chunk` while the mode is `mode`.
fn feed(ctx: &mut TerminalAuditCtx, cell: &AtomicU8, mode: u8, chunk: &[u8]) -> Vec<AuditRow> {
    cell.store(mode, Ordering::SeqCst);
    ctx.ingest_rows(chunk)
}

fn texts(rows: &[AuditRow]) -> Vec<String> {
    rows.iter().map(AuditRow::command_text).collect()
}

fn classes(rows: &[AuditRow]) -> Vec<Option<&'static str>> {
    rows.iter()
        .map(|r| r.redaction.map(|redaction| redaction.len_class))
        .collect()
}

// ---- the setting ------------------------------------------------------------------------------

#[test]
fn the_policy_unset_is_echo_aware_and_each_value_parses() {
    assert_eq!(policy_from_value(None), Ok(InputPolicy::EchoAware));
    assert_eq!(policy_from_value(Some("full")), Ok(InputPolicy::Full));
    assert_eq!(
        policy_from_value(Some("echo-aware")),
        Ok(InputPolicy::EchoAware)
    );
    assert_eq!(
        policy_from_value(Some("echo-strict")),
        Ok(InputPolicy::EchoStrict)
    );
    assert_eq!(policy_from_value(Some("off")), Ok(InputPolicy::Off));
    assert_eq!(InputPolicy::default(), InputPolicy::EchoAware);
}

#[test]
fn the_policy_value_ignores_case_and_blanks() {
    assert_eq!(policy_from_value(Some("  FULL ")), Ok(InputPolicy::Full));
    assert_eq!(
        policy_from_value(Some("Echo-Strict\n")),
        Ok(InputPolicy::EchoStrict)
    );
    assert_eq!(policy_from_value(Some("OFF")), Ok(InputPolicy::Off));
}

#[test]
fn an_unknown_blank_or_mistyped_policy_is_an_error_never_a_policy() {
    for bad in [
        "",
        " ",
        "ful",
        "fulll",
        "on",
        "yes",
        "true",
        "1",
        "0",
        "echo",
        "echo_aware",
        "echo-aware ,",
        "none",
        "disabled",
        "echoaware",
        "echo-strict;full",
        "full off",
    ] {
        assert!(
            policy_from_value(Some(bad)).is_err(),
            "{bad:?} must not be accepted"
        );
    }
}

#[test]
fn an_invalid_value_at_start_falls_to_echo_aware_never_to_full() {
    for bad in ["", "ful", "yes", "FULL!", "none"] {
        let lookup = |_: &str| Some(bad.to_string());
        assert_eq!(
            policy_from_lookup(&lookup),
            InputPolicy::EchoAware,
            "{bad:?}"
        );
    }
    // the variable that is read is AUDIT_TERMINAL_INPUT and nothing else
    let only_ours = |key: &str| (key == "AUDIT_TERMINAL_INPUT").then(|| "echo-strict".to_string());
    assert_eq!(policy_from_lookup(&only_ours), InputPolicy::EchoStrict);
    let unset = |_: &str| None;
    assert_eq!(policy_from_lookup(&unset), InputPolicy::EchoAware);
}

#[test]
fn the_policy_is_read_once_at_start_into_the_app_state() {
    // `build_app_state` calls `policy_from_lookup(&env_lookup)` once; the session copies it
    let source = crate::source_corpus::MAIN;
    let reads = source
        .matches("terminal_audit_mode::policy_from_lookup")
        .count();
    assert_eq!(reads, 1, "the environment is read once, at start");
    assert!(
        source.contains("let audit_input_policy = state.audit_input_policy;"),
        "a session takes the policy from the state"
    );
}

/// TL note of the VEZHA-205 review: the two relay paths (the local tunnel and the NATS one) are the
/// only places that bind the agent-reported echo mode to a session's audit parser. A third relay
/// path that forgot it, or a removed bind, would audit with an unknown mode (typed secrets stored
/// as commands), so the count is pinned: a change to it is a decision.
#[test]
fn the_echo_mode_is_bound_once_in_main_rs_from_the_tunnel_of_either_shape() {
    // (VEZHA-36 O5c: the two relay paths are ONE loop over the gateway's tunnel; the local tunnel and the relay's keep the mode in their
    // `TunnelWatch`, and the loop binds that watch to the audit parser once. A removed bind, or a second path that forgot it, would audit with an
    // unknown mode: the count is still pinned)
    let source = crate::source_corpus::MAIN;
    assert_eq!(
        source.matches("bind_watch(").count(),
        1,
        "the session loop binds the tunnel's echo mode to the audit parser once, for the local tunnel and the relayed one alike"
    );
    assert_eq!(
        source.matches("bind_mode(").count(),
        0,
        "no path binds a bare mode cell any more"
    );
}

// ---- the length class -------------------------------------------------------------------------

#[test]
fn len_class_buckets_and_their_boundaries() {
    for (len, class) in [
        (1, "1-8"),
        (2, "1-8"),
        (8, "1-8"),
        (9, "9-16"),
        (16, "9-16"),
        (17, "17-32"),
        (32, "17-32"),
        (33, "33+"),
        (34, "33+"),
        (4096, "33+"),
        (usize::MAX, "33+"),
    ] {
        assert_eq!(len_class(len), class, "length {len}");
    }
}

#[test]
fn a_row_carries_the_class_never_the_exact_length() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    for len in [5usize, 6, 7] {
        let line = format!("{}\r", "x".repeat(len));
        let rows = feed(&mut ctx, &cell, NO_ECHO, line.as_bytes());
        let meta = rows[0].metadata(&rows[0].command_text(), "u");
        assert!(meta.contains("\"len_class\":\"1-8\""), "{meta}");
        assert!(!meta.contains(&len.to_string()), "an exact length: {meta}");
    }
}

// ---- the mode of the wire and of the cell -----------------------------------------------------

#[test]
fn the_mode_values_of_the_wire_and_of_the_byte_round_trip() {
    use crate::proto::v1::TerminalInputMode as Wire;
    assert_eq!(
        InputMode::from_wire(Wire::Unspecified as i32),
        InputMode::Unknown
    );
    assert_eq!(InputMode::from_wire(Wire::Echo as i32), InputMode::Echo);
    assert_eq!(InputMode::from_wire(Wire::NoEcho as i32), InputMode::NoEcho);
    assert_eq!(InputMode::from_wire(3), InputMode::Unknown);
    assert_eq!(InputMode::from_wire(-5), InputMode::Unknown);
    for mode in [InputMode::Unknown, InputMode::Echo, InputMode::NoEcho] {
        assert_eq!(InputMode::from_u8(mode.as_u8()), mode);
    }
    assert_eq!(InputMode::from_u8(200), InputMode::Unknown);
    // the numbers of the wire are the ones the decision fixed
    assert_eq!(Wire::Echo as i32, 1);
    assert_eq!(Wire::NoEcho as i32, 2);
}

// ---- a parser that is told nothing is the parser of before -----------------------------------

#[test]
fn while_no_agent_reports_a_mode_every_line_is_recorded_as_typed() {
    let (mut ctx, _cell) = audit(InputPolicy::EchoAware);
    let rows = ctx.ingest_rows(b"ls -la\rsudo -S\rhunter2\rid\r");
    assert_eq!(texts(&rows), ["ls -la", "sudo -S", "hunter2", "id"]);
    assert!(rows.iter().all(|r| r.redaction.is_none()));
    assert!(rows.iter().all(|r| r.input_mode == InputMode::Unknown));
}

#[test]
fn the_row_of_an_unknown_mode_is_byte_for_byte_the_row_of_before() {
    // CHARACTERIZATION of today's row: `{command, user_email}` and nothing else
    let (mut ctx, _cell) = audit(InputPolicy::EchoAware);
    let rows = ctx.ingest_rows(b"ls\r");
    let row = rows[0].clone().capped();
    assert_eq!(
        row.metadata(&row.command_text(), "op@vezha.test"),
        serde_json::json!({"command": "ls", "user_email": "op@vezha.test"}).to_string()
    );
}

#[test]
fn the_default_context_policy_is_echo_aware() {
    assert_eq!(InputAudit::default().policy(), InputPolicy::EchoAware);
    assert_eq!(InputAudit::default().mode(), InputMode::Unknown);
}

#[test]
fn ingest_of_an_unknown_mode_matches_the_lines_of_the_plain_parser_for_every_old_case() {
    // the characterization of the lines: the same inputs, once through `ingest` (what the
    // 80-odd tests of terminal_audit_tests.rs use), once through `ingest_rows`
    let chunks: [&[u8]; 8] = [
        b"ls\rrm -rf /tmp/x\r",
        b"a\nb\n",
        b"c\r\nd\r\n",
        b"ab\x7fc\rx\x03y\r\x1b[Az\r",
        b"\x1b[200~p\rq\r\x1b[201~",
        b"   \r\xc3\xa9\r",
        b"par",
        b"tial\r",
    ];
    let (mut a, _) = audit(InputPolicy::EchoAware);
    let (mut b, _) = audit(InputPolicy::EchoAware);
    for chunk in chunks {
        assert_eq!(a.ingest(chunk), texts(&b.ingest_rows(chunk)));
    }
}

// ---- echo off: nothing typed is stored --------------------------------------------------------

#[test]
fn a_line_typed_in_echo_off_is_not_stored_and_the_row_says_so() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"hunter2\r");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].command_text(), MARKER_ECHO_OFF);
    assert_eq!(rows[0].command_text(), "[input not recorded: echo off]");
    assert_eq!(classes(&rows), [Some("1-8")]);
    assert_eq!(rows[0].input_mode, InputMode::NoEcho);
    // no byte of the secret is anywhere: not in the row, not in the buffers, not in a rendering
    assert!(!format!("{rows:?}").contains("hunter"));
    let meta = rows[0].metadata(&rows[0].command_text(), "u@vezha.test");
    assert!(!meta.contains("hunter"), "{meta}");
    assert!(ctx.cmd_buf.is_empty());
    assert_eq!(ctx.cmd_over, LineOverflow::default());
    assert_eq!(ctx.input.secret_len(), 0, "the line is over");
}

#[test]
fn the_metadata_of_a_redacted_row_is_the_documented_one() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"0123456789abcdefghijk\r");
    let row = rows[0].clone().capped();
    let meta: serde_json::Value =
        serde_json::from_str(&row.metadata(&row.command_text(), "op@vezha.test")).unwrap();
    assert_eq!(
        meta,
        serde_json::json!({
            "command": "[input not recorded: echo off]",
            "redacted": "echo_off",
            "len_class": "17-32",
            "input_mode": "no_echo",
            "user_email": "op@vezha.test",
        })
    );
}

#[test]
fn a_line_typed_in_echo_on_is_stored_as_before_and_labelled() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, ECHO, b"ls -l\r");
    assert_eq!(texts(&rows), ["ls -l"]);
    assert_eq!(rows[0].input_mode, InputMode::Echo);
    let meta = rows[0].metadata(&rows[0].command_text(), "u");
    assert!(meta.contains("\"input_mode\":\"echo\""), "{meta}");
    assert!(!meta.contains("redacted"), "{meta}");
}

#[test]
fn echo_on_then_off_then_on_each_line_follows_the_mode_of_its_frame() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let mut all = Vec::new();
    all.extend(feed(&mut ctx, &cell, ECHO, b"sudo ls\r"));
    all.extend(feed(&mut ctx, &cell, NO_ECHO, b"correct horse\r"));
    all.extend(feed(&mut ctx, &cell, ECHO, b"id\r"));
    all.extend(feed(&mut ctx, &cell, NO_ECHO, b"again\r"));
    all.extend(feed(&mut ctx, &cell, ECHO, b"exit\r"));
    assert_eq!(
        texts(&all),
        ["sudo ls", MARKER_ECHO_OFF, "id", MARKER_ECHO_OFF, "exit"]
    );
    assert_eq!(classes(&all), [None, Some("9-16"), None, Some("1-8"), None]);
}

#[test]
fn the_mode_flipping_between_two_frames_with_a_paste_gives_two_rows_first_redacted() {
    // VEZHA-156 overlap: 'pw\nls\n' style input, the mode flips between the frames
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let mut all = feed(&mut ctx, &cell, NO_ECHO, b"pw\n");
    all.extend(feed(&mut ctx, &cell, ECHO, b"ls\n"));
    assert_eq!(texts(&all), [MARKER_ECHO_OFF, "ls"]);
}

#[test]
fn a_block_pasted_in_one_frame_while_the_mode_is_echo_off_is_redacted_whole() {
    // the mode is read ONCE per frame: a paste that straddles a flip is judged as the frame it
    // arrived in, so the whole of it is redacted (fail closed), line after line
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"pw\nls\nid\n");
    assert_eq!(
        texts(&rows),
        [MARKER_ECHO_OFF, MARKER_ECHO_OFF, MARKER_ECHO_OFF]
    );
    assert_eq!(classes(&rows), [Some("1-8"), Some("1-8"), Some("1-8")]);
}

#[test]
fn the_type_ahead_of_a_line_that_ends_in_a_secret_is_redacted_with_it() {
    // VEZHA-205 F2 (flipped from "type-ahead is kept and followed by the marker"): a no-echo
    // reader reads the SAME kernel line the type-ahead went into, so the head of a password typed
    // before the prompt reached the backend is part of the secret
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let mut rows = feed(&mut ctx, &cell, ECHO, b"su -");
    assert!(rows.is_empty());
    rows.extend(feed(&mut ctx, &cell, NO_ECHO, b"secret\r"));
    assert_eq!(texts(&rows), [MARKER_ECHO_OFF]);
    assert_eq!(
        rows[0].command, "",
        "no byte of the type-ahead is in the row"
    );
    assert!(!format!("{rows:?}").contains("su -"));
    assert_eq!(
        classes(&rows),
        [Some("9-16")],
        "the length class is of the WHOLE line (4 + 6)"
    );
}

#[test]
fn an_enter_that_arrives_in_no_echo_redacts_a_line_typed_before_the_flip() {
    // the line was typed entirely with the echo on, the prompt turned it off before the Enter
    // arrived: the Enter is read by the no-echo reader together with everything before it
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    assert!(feed(&mut ctx, &cell, ECHO, b"hunter2").is_empty());
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"\r");
    assert_eq!(texts(&rows), [MARKER_ECHO_OFF]);
    assert_eq!(classes(&rows), [Some("1-8")]);
    assert!(!format!("{rows:?}").contains("hunter2"));
    // an Enter alone, nothing typed: no row (as before)
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"\r").is_empty());
    // the next line typed in echo mode is an ordinary row again
    assert_eq!(texts(&feed(&mut ctx, &cell, ECHO, b"ls\r")), ["ls"]);
}

#[test]
fn a_line_that_ended_in_echo_mode_before_the_flip_is_recorded_as_typed() {
    // the residual of VEZHA-203 point 8: bytes that already left as ROWS cannot be taken back
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, ECHO, b"ssh host\rhunter2\r");
    assert_eq!(texts(&rows), ["ssh host", "hunter2"]);
    // ... but the Enter of the first line is what ends it: a line still open is not a row
    assert!(feed(&mut ctx, &cell, ECHO, b"hunter3").is_empty());
}

#[test]
fn echo_strict_and_off_redact_the_type_ahead_of_a_line_whose_enter_they_redact() {
    let (mut ctx, cell) = audit(InputPolicy::EchoStrict);
    assert!(feed(&mut ctx, &cell, ECHO, b"abc").is_empty());
    let rows = feed(&mut ctx, &cell, UNKNOWN, b"\r");
    assert_eq!(texts(&rows), [MARKER_MODE_UNKNOWN]);
    let (mut ctx, cell) = audit(InputPolicy::Off);
    let rows = feed(&mut ctx, &cell, ECHO, b"abc\r");
    assert_eq!(texts(&rows), [MARKER_POLICY]);
    assert_eq!(rows[0].command, "");
}

// ---- VEZHA-205 F6: the unknown-mode rows are a counter family of the scrape --------------------

#[test]
fn unknown_mode_rows_are_exposed_as_the_counter_family_of_the_scrape() {
    let metrics = crate::metrics::VezhaMetrics::new(Default::default());
    let scrape = metrics.encode();
    assert!(
        scrape.contains("# TYPE vezha_terminal_audit_unknown_mode_rows counter"),
        "the family is registered: {scrape}"
    );
    assert!(
        !scrape.contains("vezha_terminal_audit_unknown_mode_rows_total"),
        "no series before a row was counted"
    );
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    ctx.input
        .bind_unknown_counter(metrics.unknown_mode_rows.clone());
    // rows of a known mode, and a redacted one, count nothing
    feed(&mut ctx, &cell, ECHO, b"ls\r");
    feed(&mut ctx, &cell, NO_ECHO, b"pw\r");
    assert_eq!(metrics.unknown_mode_rows.get(), 0);
    // two rows in an unknown mode
    feed(&mut ctx, &cell, UNKNOWN, b"id\rwho\r");
    assert_eq!(metrics.unknown_mode_rows.get(), 2);
    assert!(
        metrics
            .encode()
            .contains("vezha_terminal_audit_unknown_mode_rows_total{policy=\"echo-aware\"} 2"),
        "{}",
        metrics.encode()
    );
    // the other policies never record an unknown mode as typed
    for policy in [InputPolicy::EchoStrict, InputPolicy::Off] {
        let (mut ctx, cell) = audit(policy);
        ctx.input
            .bind_unknown_counter(metrics.unknown_mode_rows.clone());
        feed(&mut ctx, &cell, UNKNOWN, b"id\r");
    }
    assert_eq!(metrics.unknown_mode_rows.get(), 2);
}

#[test]
fn once_a_line_holds_a_secret_the_rest_of_the_line_stays_redacted_whatever_the_mode_says_later() {
    // the mode flips back to ECHO in the middle of a line: fail closed, the rest of it is
    // counted, never kept (a password must not leak through a late flip)
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let mut rows = feed(&mut ctx, &cell, NO_ECHO, b"sec");
    assert!(rows.is_empty(), "no Enter yet");
    assert_eq!(ctx.input.secret_len(), 3);
    rows.extend(feed(&mut ctx, &cell, ECHO, b"ret\r"));
    assert_eq!(texts(&rows), [MARKER_ECHO_OFF]);
    assert_eq!(rows[0].command, "", "nothing of 'sec' or 'ret' is stored");
    assert!(!format!("{rows:?}").contains("ret"));
    // the next line is a line again
    rows = feed(&mut ctx, &cell, ECHO, b"ls\r");
    assert_eq!(texts(&rows), ["ls"]);
}

#[test]
fn a_partial_secret_waits_for_the_enter_and_no_row_exists_before_it() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"abc").is_empty());
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"def").is_empty());
    assert_eq!(ctx.input.secret_len(), 6);
    assert!(ctx.cmd_buf.is_empty(), "the secret was never buffered");
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"\r");
    assert_eq!(classes(&rows), [Some("1-8")]);
}

#[test]
fn enter_during_echo_off_with_nothing_typed_stores_no_row() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"\r").is_empty());
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"\n").is_empty());
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"\r\n").is_empty());
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"\x1b[A\t").is_empty());
}

#[test]
fn enter_ends_the_secret_line_and_a_crlf_is_one_terminator() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"pw\r\n");
    assert_eq!(
        texts(&rows),
        [MARKER_ECHO_OFF],
        "the LF of the CRLF is an empty line"
    );
    // a CRLF cut between two frames is one terminator as well
    let mut rows = feed(&mut ctx, &cell, NO_ECHO, b"pw\r");
    rows.extend(feed(&mut ctx, &cell, NO_ECHO, b"\n"));
    assert_eq!(texts(&rows), [MARKER_ECHO_OFF]);
    // a bare CR and a bare LF each end it
    assert_eq!(feed(&mut ctx, &cell, NO_ECHO, b"a\rb\n").len(), 2);
}

#[test]
fn backspace_erases_the_secret_first_and_a_fully_erased_secret_stores_no_row() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"abc\x7f\x7f\x7f\r").is_empty());
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"abc\x08\x08\x08\r").is_empty());
    // erased down to one character: the row is still there
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"abc\x7f\x7f\r");
    assert_eq!(classes(&rows), [Some("1-8")]);
    // erased by more than was typed: no row, no underflow
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"ab\x7f\x7f\x7f\x7f\r").is_empty());
}

#[test]
fn backspace_moves_the_length_class_across_its_boundary() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    // 9 typed, one erased: 8
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"123456789\x7f\r");
    assert_eq!(classes(&rows), [Some("1-8")]);
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"123456789\r");
    assert_eq!(classes(&rows), [Some("9-16")]);
}

#[test]
fn backspace_with_no_secret_edits_the_type_ahead_as_before() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"\x7f\r");
    assert!(rows.is_empty());
    let mut rows = feed(&mut ctx, &cell, ECHO, b"ab");
    rows.extend(feed(&mut ctx, &cell, ECHO, b"\x7f\r"));
    assert_eq!(
        texts(&rows),
        ["a"],
        "the type-ahead lost its last character, no secret held"
    );
    // (VEZHA-205 F2: an Enter that arrives in NO_ECHO redacts what is left of it as well)
    let mut rows = feed(&mut ctx, &cell, ECHO, b"ab");
    rows.extend(feed(&mut ctx, &cell, NO_ECHO, b"\x7f\r"));
    assert_eq!(texts(&rows), [MARKER_ECHO_OFF]);
    assert_eq!(classes(&rows), [Some("1-8")]);
}

#[test]
fn ctrl_c_inside_a_secret_drops_it_and_the_next_text_is_counted_afresh() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    // ten characters, Ctrl+C, three: the class is of the three
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"0123456789\x03abc\r");
    assert_eq!(classes(&rows), [Some("1-8")]);
    // Ctrl+C with nothing after it: no row
    assert!(feed(&mut ctx, &cell, NO_ECHO, b"secret\x03\r").is_empty());
    // and the line after a Ctrl+C is a normal line of its frame
    let rows = feed(&mut ctx, &cell, ECHO, b"abc\x03ls\r");
    assert_eq!(texts(&rows), ["ls"]);
}

#[test]
fn escape_sequences_and_tabs_are_not_counted_as_secret_characters() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"\x1b[A\x1b[1;5Cab\t\x1bOP\r");
    assert_eq!(classes(&rows), [Some("1-8")]);
    // exactly two characters: crossing 8 needs 8 printable ones, not escape bytes
    assert!(
        ctx.input.secret_len() == 0 && rows.len() == 1,
        "the line ended"
    );
}

#[test]
fn spaces_inside_a_secret_are_counted_leading_ones_too() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"        \r");
    assert_eq!(
        classes(&rows),
        [Some("1-8")],
        "a password of blanks is a password: it has a row"
    );
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"a b c d e f g h i\r");
    assert_eq!(
        classes(&rows),
        [Some("17-32")],
        "17 characters, blanks included"
    );
}

#[test]
fn multi_byte_characters_are_counted_once_each_and_never_kept() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    // a 2-byte, a 3-byte and a 4-byte character, and one ASCII: 4 characters
    let rows = feed(
        &mut ctx,
        &cell,
        NO_ECHO,
        "p\u{e9}\u{20ac}\u{1f511}\r".as_bytes(),
    );
    assert_eq!(classes(&rows), [Some("1-8")]);
    assert_eq!(texts(&rows), [MARKER_ECHO_OFF]);
    // only non-ASCII: in echo-off it is a row (a password of accents), in echo-on it is, as
    // before, no row at all
    let rows = feed(&mut ctx, &cell, NO_ECHO, "\u{e9}\r".as_bytes());
    assert_eq!(classes(&rows), [Some("1-8")]);
    let rows = feed(&mut ctx, &cell, ECHO, "\u{e9}\r".as_bytes());
    assert!(
        rows.is_empty(),
        "as before: nothing the parser keeps was typed"
    );
    // 17 two-byte characters are 17 characters, not 34 bytes' worth
    let rows = feed(
        &mut ctx,
        &cell,
        NO_ECHO,
        format!("{}\r", "\u{e9}".repeat(17)).as_bytes(),
    );
    assert_eq!(classes(&rows), [Some("17-32")]);
    // a backspace erases one character, not one byte
    let rows = feed(&mut ctx, &cell, NO_ECHO, "\u{e9}\u{e9}\x7f\r".as_bytes());
    assert_eq!(classes(&rows), [Some("1-8")]);
    assert!(feed(&mut ctx, &cell, NO_ECHO, "\u{e9}\x7f\r".as_bytes()).is_empty());
}

#[test]
fn a_multi_byte_character_split_across_frames_is_counted_once() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let bytes = "\u{20ac}".as_bytes(); // E2 82 AC
    assert!(feed(&mut ctx, &cell, NO_ECHO, &bytes[..1]).is_empty());
    assert!(feed(&mut ctx, &cell, NO_ECHO, &bytes[1..]).is_empty());
    assert_eq!(ctx.input.secret_len(), 1);
}

// ---- the 4096 cap and the 16-row budget of VEZHA-206 ------------------------------------------

#[test]
fn a_hostile_secret_line_costs_no_memory_but_a_counter() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let hostile = vec![b'x'; 5_000_000];
    assert!(feed(&mut ctx, &cell, NO_ECHO, &hostile).is_empty());
    assert_eq!(ctx.input.secret_len(), 5_000_000);
    assert_eq!(ctx.cmd_buf.capacity(), 0, "the buffer never grew");
    assert_eq!(
        ctx.cmd_over,
        LineOverflow::default(),
        "no row was cut, nothing dropped"
    );
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"\r");
    assert_eq!(
        texts(&rows),
        [MARKER_ECHO_OFF],
        "one row, no matter the length"
    );
    assert_eq!(classes(&rows), [Some("33+")]);
}

#[test]
fn a_long_type_ahead_is_cut_by_the_cap_as_before_and_the_marker_survives_the_cap() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    // 4096 + 904 typed with echo on: one row cut at the cap, 904 pending
    let typed = "a".repeat(TERMINAL_AUDIT_LINE_CAP + 904);
    let mut rows = feed(&mut ctx, &cell, ECHO, typed.as_bytes());
    assert_eq!(rows.len(), 1);
    assert!(rows[0].command.ends_with(TERMINAL_AUDIT_CUT_MARKER));
    assert!(rows[0].redaction.is_none(), "an ordinary row of the cut");
    rows.extend(feed(&mut ctx, &cell, NO_ECHO, b"pw\r"));
    assert_eq!(rows.len(), 2);
    // the 904 characters still pending are the head of a line that ends in a secret: redacted
    // with it (VEZHA-205 F2); the row that was already cut stays an ordinary row
    assert_eq!(rows[1].command, "");
    assert_eq!(rows[1].command_text(), MARKER_ECHO_OFF);
    assert_eq!(rows[1].redaction.map(|r| r.len_class), Some("33+"));
}

#[test]
fn a_type_ahead_at_the_cap_with_a_secret_after_it_keeps_the_marker_after_the_writers_cap() {
    // the writer caps the type-ahead BEFORE it adds the marker: the cap never cuts it off
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let mut rows = feed(
        &mut ctx,
        &cell,
        ECHO,
        "b".repeat(TERMINAL_AUDIT_LINE_CAP).as_bytes(),
    );
    assert!(rows.is_empty(), "exactly the cap is not cut");
    rows.extend(feed(&mut ctx, &cell, NO_ECHO, b"pw\r"));
    // (VEZHA-205 F2: the type-ahead goes into the redaction; the row is the marker alone)
    let stored = rows[0].clone().capped();
    let text = stored.command_text();
    assert_eq!(text, MARKER_ECHO_OFF);
    assert_eq!(rows[0].redaction.map(|r| r.len_class), Some("33+"));
    // a command text longer than the cap given to the writer is still cut BEFORE the marker
    let long = AuditRow {
        command: "c".repeat(TERMINAL_AUDIT_LINE_CAP + 50),
        redaction: rows[0].redaction,
        input_mode: InputMode::NoEcho,
    };
    let text = long.capped().command_text();
    assert!(text.ends_with(MARKER_ECHO_OFF));
    assert!(
        text.contains("[truncated 50 chars]"),
        "{}",
        &text[TERMINAL_AUDIT_LINE_CAP..]
    );
}

#[test]
fn a_type_ahead_past_the_row_budget_keeps_its_truncation_marker_and_gets_the_secret_marker() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let over = TERMINAL_AUDIT_LINE_CAP * TERMINAL_AUDIT_LINE_ROWS + 100;
    let mut rows = feed(&mut ctx, &cell, ECHO, "d".repeat(over).as_bytes());
    // 15 rows were cut, the 16th is the pending buffer, 100 characters are only counted
    assert_eq!(rows.len(), TERMINAL_AUDIT_LINE_ROWS - 1);
    rows.extend(feed(&mut ctx, &cell, NO_ECHO, b"pw\r"));
    let last = rows.last().unwrap();
    // (VEZHA-205 F2: the pending part of the line, with the 100 counted characters, is redacted
    // with the secret: the last row is the marker alone, of the class of the whole remainder)
    assert_eq!(last.command_text(), MARKER_ECHO_OFF);
    assert_eq!(last.redaction.map(|r| r.len_class), Some("33+"));
    assert_eq!(rows.len(), TERMINAL_AUDIT_LINE_ROWS);
}

#[test]
fn a_secret_typed_after_the_budget_is_full_adds_no_row_and_no_memory() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let over = TERMINAL_AUDIT_LINE_CAP * TERMINAL_AUDIT_LINE_ROWS + 100;
    let rows = feed(&mut ctx, &cell, ECHO, "e".repeat(over).as_bytes());
    assert_eq!(rows.len(), TERMINAL_AUDIT_LINE_ROWS - 1);
    // a hostile secret on top of a full line: counted only
    assert!(feed(&mut ctx, &cell, NO_ECHO, &vec![b'z'; 1_000_000]).is_empty());
    assert!(ctx.cmd_buf.len() <= TERMINAL_AUDIT_LINE_CAP);
    assert_eq!(
        ctx.cmd_over.dropped, 100,
        "the budget's counter is untouched"
    );
}

// ---- the policies -----------------------------------------------------------------------------

#[test]
fn full_records_everything_as_before_whatever_the_mode() {
    let (mut ctx, cell) = audit(InputPolicy::Full);
    for mode in [UNKNOWN, ECHO, NO_ECHO] {
        let rows = feed(&mut ctx, &cell, mode, b"hunter2\r");
        assert_eq!(texts(&rows), ["hunter2"], "mode {mode}");
        assert!(rows[0].redaction.is_none());
    }
}

#[test]
fn echo_aware_records_unknown_and_echo_and_redacts_no_echo() {
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    assert_eq!(texts(&feed(&mut ctx, &cell, UNKNOWN, b"a1\r")), ["a1"]);
    assert_eq!(texts(&feed(&mut ctx, &cell, ECHO, b"a2\r")), ["a2"]);
    assert_eq!(
        texts(&feed(&mut ctx, &cell, NO_ECHO, b"a3\r")),
        [MARKER_ECHO_OFF]
    );
}

#[test]
fn echo_strict_records_only_what_was_typed_with_echo_on() {
    let (mut ctx, cell) = audit(InputPolicy::EchoStrict);
    assert_eq!(texts(&feed(&mut ctx, &cell, ECHO, b"ls\r")), ["ls"]);
    let rows = feed(&mut ctx, &cell, UNKNOWN, b"unknown mode\r");
    assert_eq!(texts(&rows), [MARKER_MODE_UNKNOWN]);
    assert_eq!(
        MARKER_MODE_UNKNOWN,
        "[input not recorded: echo mode unknown]"
    );
    assert_eq!(rows[0].input_mode, InputMode::Unknown);
    assert_eq!(classes(&rows), [Some("9-16")], "12 characters");
    let meta = rows[0].metadata(&rows[0].command_text(), "u");
    assert!(meta.contains("\"redacted\":\"mode_unknown\""), "{meta}");
    assert!(meta.contains("\"input_mode\":\"unknown\""), "{meta}");
    assert!(!meta.contains("unknown mode\""), "{meta}");
    let rows = feed(&mut ctx, &cell, NO_ECHO, b"pw\r");
    assert_eq!(texts(&rows), [MARKER_ECHO_OFF]);
}

#[test]
fn off_records_no_typed_text_at_all_only_a_row_with_a_marker_and_a_class() {
    let (mut ctx, cell) = audit(InputPolicy::Off);
    for mode in [UNKNOWN, ECHO, NO_ECHO] {
        let rows = feed(&mut ctx, &cell, mode, b"rm -rf /important\r");
        assert_eq!(texts(&rows), [MARKER_POLICY], "mode {mode}");
        assert_eq!(MARKER_POLICY, "[input not recorded: policy]");
        assert_eq!(classes(&rows), [Some("17-32")], "17 characters");
        let meta = rows[0].metadata(&rows[0].command_text(), "u");
        assert!(meta.contains("\"redacted\":\"policy\""), "{meta}");
        assert!(!meta.contains("rm"), "{meta}");
    }
    assert!(ctx.cmd_buf.is_empty());
}

#[test]
fn the_decision_table_of_policy_and_mode() {
    use InputMode::{Echo, NoEcho, Unknown};
    use InputPolicy::{EchoAware, EchoStrict, Full, Off};
    let table = [
        (Full, Unknown, None),
        (Full, Echo, None),
        (Full, NoEcho, None),
        (EchoAware, Unknown, None),
        (EchoAware, Echo, None),
        (EchoAware, NoEcho, Some(RedactReason::EchoOff)),
        (EchoStrict, Unknown, Some(RedactReason::ModeUnknown)),
        (EchoStrict, Echo, None),
        (EchoStrict, NoEcho, Some(RedactReason::EchoOff)),
        (Off, Unknown, Some(RedactReason::Policy)),
        (Off, Echo, Some(RedactReason::Policy)),
        (Off, NoEcho, Some(RedactReason::Policy)),
    ];
    for (policy, mode, expected) in table {
        assert_eq!(
            policy.redaction_for(mode),
            expected,
            "{policy:?} / {mode:?}"
        );
    }
}

// ---- unknown-mode accounting ------------------------------------------------------------------

#[test]
fn rows_recorded_in_an_unknown_mode_are_counted_and_warned_once_per_session() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let total_before = crate::terminal_audit_mode::unknown_mode_rows_total();
    feed(&mut ctx, &cell, UNKNOWN, b"one\rtwo\r");
    feed(&mut ctx, &cell, UNKNOWN, b"three\r");
    assert_eq!(ctx.input.unknown_rows(), 3);
    assert!(crate::terminal_audit_mode::unknown_mode_rows_total() >= total_before + 3);
    let warns = log
        .text()
        .lines()
        .filter(|line| line.contains("echo mode of the session is unknown"))
        .count();
    assert_eq!(warns, 1, "one WARN per session: {}", log.text());
    for secret in ["one", "two", "three"] {
        assert!(!log.text().contains(secret), "no typed text in a log line");
    }
    // a known mode is not counted
    feed(&mut ctx, &cell, ECHO, b"four\r");
    feed(&mut ctx, &cell, NO_ECHO, b"five\r");
    assert_eq!(ctx.input.unknown_rows(), 3);
}

#[test]
fn an_unknown_mode_under_a_policy_other_than_echo_aware_is_not_counted_as_exposure() {
    let (mut ctx, cell) = audit(InputPolicy::EchoStrict);
    feed(&mut ctx, &cell, UNKNOWN, b"x\r");
    assert_eq!(ctx.input.unknown_rows(), 0, "strict does not record it");
    let (mut ctx, cell) = audit(InputPolicy::Full);
    feed(&mut ctx, &cell, UNKNOWN, b"x\r");
    assert_eq!(
        ctx.input.unknown_rows(),
        0,
        "the owner chose to record everything"
    );
}

#[test]
fn no_redacted_byte_reaches_a_log_line() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    feed(&mut ctx, &cell, NO_ECHO, b"correct-horse-battery\r");
    feed(&mut ctx, &cell, UNKNOWN, b"visible-in-unknown\r");
    assert!(!log.text().contains("correct-horse"), "{}", log.text());
    assert!(!log.text().contains("battery"), "{}", log.text());
}

// ---- who can set the mode ---------------------------------------------------------------------

#[test]
fn a_browser_frame_cannot_set_the_mode_of_its_own_session() {
    // everything a browser can send is `feed`/`ingest_rows` input: every byte value, escape
    // sequences, text that names the field. None of it touches the cell the agent side writes.
    let (mut ctx, cell) = audit(InputPolicy::EchoAware);
    let every_byte: Vec<u8> = (0..=255u8).collect();
    for chunk in [
        &every_byte[..],
        b"input_mode=2\r",
        b"\x1b]0;input_mode\x07\r",
        b"\x02\x01\x00\r",
        b"{\"input_mode\":2}\r",
        b"TERMINAL_INPUT_MODE_NO_ECHO\r",
        b"vezha.tunnel-mode.x.y\r",
    ] {
        ctx.feed(chunk);
        assert_eq!(cell.load(Ordering::SeqCst), UNKNOWN);
        assert_eq!(ctx.input.mode(), InputMode::Unknown);
    }
    // and the mode the AGENT side stored is not changed by a browser frame either
    cell.store(NO_ECHO, Ordering::SeqCst);
    ctx.feed(&every_byte);
    ctx.feed(b"input_mode=1\r");
    assert_eq!(cell.load(Ordering::SeqCst), NO_ECHO);
}

#[test]
fn the_audit_context_has_no_way_to_write_the_mode() {
    // pinned by the source: the only writers of a mode cell are the hub (the agent's frames,
    // `note_input_mode`) and the NATS consumer (`admit_mode_message`); the parser only reads
    let module = include_str!("terminal_audit_mode.rs");
    // (VEZHA-205 F4: the one write of the module is `apply_mode_message`, the consumer's; the
    // parser, `InputAudit`, only reads)
    let writes = module.matches(".store(").count() + module.matches(".swap(").count();
    assert_eq!(
        writes, 1,
        "terminal_audit_mode.rs writes a mode cell in apply_mode_message only"
    );
    let apply = module
        .split("pub(crate) fn apply_mode_message")
        .nth(1)
        .unwrap();
    assert!(apply.contains(".store("), "the one write is the consumer's");
    // (VEZHA-36 O5c: the NATS consumer is the relay's tunnel, `agent_relay/tunnel.rs`: it writes the cell in `drain_mode`, once for an admitted
    // message and once, with 0, when its subscription is lost; nothing in `main.rs`'s corpus writes it any more)
    let main = crate::source_corpus::MAIN;
    assert_eq!(
        main.lines()
            .filter(|l| l.contains("mode_cell.store("))
            .count(),
        0,
        "the browser node's session loop writes no mode cell"
    );
    let tunnel = include_str!("agent_relay/tunnel.rs");
    let drain = tunnel
        .split("fn drain_mode(&self)")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("drain_mode");
    assert_eq!(
        drain.matches("self.mode.store(").count(),
        2,
        "the relay's consumer writes it for an admitted message and, with 0, when its subscription is lost"
    );
    assert_eq!(
        tunnel.matches(".mode.store(").count(),
        2,
        "no other write of the relay's mode cell"
    );
}

// ---- the subject family -----------------------------------------------------------------------

#[test]
fn a_mode_message_is_admitted_only_from_the_sessions_own_agent_with_a_one_byte_body() {
    let session = Uuid::new_v4().to_string();
    let server = Uuid::new_v4();
    let subject = mode_subject(&session, server);
    assert_eq!(subject, format!("vezha.tunnel-mode.{session}.{server}"));
    assert_eq!(
        admit_mode_message(&subject, &session, server, &[0]),
        Ok(InputMode::Unknown)
    );
    assert_eq!(
        admit_mode_message(&subject, &session, server, &[1]),
        Ok(InputMode::Echo)
    );
    assert_eq!(
        admit_mode_message(&subject, &session, server, &[2]),
        Ok(InputMode::NoEcho)
    );
    // a body that is not one byte of 0..=2
    for body in [&[][..], &[3], &[255], &[1, 1], &[2, 0], b"no_echo"] {
        assert_eq!(
            admit_mode_message(&subject, &session, server, body),
            Err(ModeRefusal::Payload),
            "{body:?}"
        );
    }
}

#[test]
fn a_mode_message_of_another_server_or_session_or_shape_is_refused() {
    let session = Uuid::new_v4().to_string();
    let server = Uuid::new_v4();
    let other = Uuid::new_v4();
    // another server named as the owner
    assert_eq!(
        admit_mode_message(&mode_subject(&session, other), &session, server, &[2]),
        Err(ModeRefusal::WrongOwner)
    );
    // another session
    let other_session = Uuid::new_v4().to_string();
    assert_eq!(
        admit_mode_message(
            &mode_subject(&other_session, server),
            &session,
            server,
            &[1]
        ),
        Err(ModeRefusal::Subject)
    );
    // no owner (tunnel-out tolerates a legacy owner-less subject, the mode never does)
    assert_eq!(
        admit_mode_message(
            &format!("vezha.tunnel-mode.{session}"),
            &session,
            server,
            &[1]
        ),
        Err(ModeRefusal::Subject)
    );
    assert_eq!(
        admit_mode_message(
            &format!("vezha.tunnel-mode.{session}."),
            &session,
            server,
            &[1]
        ),
        Err(ModeRefusal::Subject)
    );
    // an owner that is not a server id, or another spelling of one, or with more tokens
    for owner in [
        "not-a-uuid".to_string(),
        server.simple().to_string(),
        server.braced().to_string(),
        server.urn().to_string(),
        server.to_string().to_uppercase(),
        format!("{server}.extra"),
        format!("{server}.>"),
        "*".to_string(),
    ] {
        assert_eq!(
            admit_mode_message(
                &format!("vezha.tunnel-mode.{session}.{owner}"),
                &session,
                server,
                &[2]
            ),
            Err(ModeRefusal::Subject),
            "{owner}"
        );
    }
    // the payload subject families are not mode messages
    for family in [
        "vezha.tunnel-out",
        "vezha.tunnel",
        "vezha.tunnel-modes",
        "vezha.mode",
    ] {
        assert_eq!(
            admit_mode_message(
                &format!("{family}.{session}.{server}"),
                &session,
                server,
                &[2]
            ),
            Err(ModeRefusal::Subject),
            "{family}"
        );
    }
    assert_eq!(
        admit_mode_message(
            &format!("vezha.tunnel-out.{session}.terminal.{server}"),
            &session,
            server,
            &[2]
        ),
        Err(ModeRefusal::Subject),
        "a tunnel-out frame is not a mode"
    );
}

#[test]
fn the_browser_node_subscribes_to_its_session_on_the_mode_family_only() {
    // (O1b: the family's spelling is the registry's; the browser node subscribes through `nats_calls::subscribe_tunnel_mode`)
    assert_eq!(
        vezha_application::Subjects::tunnel_mode_session("abc")
            .unwrap()
            .as_str(),
        "vezha.tunnel-mode.abc.>"
    );
    // the wiring of the NATS relay (VEZHA-36 O5c: the relay's tunnel, `agent_relay/tunnel.rs`, which is no part of the corpus of `main.rs`): the
    // mode family is subscribed before the start message is published, the admission is the one function, and nothing reads a mode off
    // the tunnel-out family
    let tunnel = include_str!("agent_relay/tunnel.rs");
    let open = tunnel
        .split("pub(super) async fn open(")
        .nth(1)
        .expect("the open of the relay's tunnel");
    let subscribe_at = open.find("nats_calls::subscribe_tunnel_mode").unwrap();
    let start_at = open.find("nats_calls::publish_to_agent").unwrap();
    assert!(
        subscribe_at < start_at,
        "the mode is heard from the first frame"
    );
    assert!(tunnel.contains("admit_mode_message("));
    assert!(!tunnel.contains("tunnel-out.{session_id}.mode"));
}

// ---- the wire: `TerminalData.input_mode = 4` is additive ----------------------------------------

mod wire {
    use crate::proto::v1 as grpc;
    use prost::Message;

    /// `TerminalData` as every deployed peer (and this backend before VEZHA-205) knows it: no
    /// field 4.
    #[derive(Clone, PartialEq, Message)]
    struct OldTerminalData {
        #[prost(string, tag = "1")]
        session_id: String,
        #[prost(bytes = "vec", tag = "2")]
        data: Vec<u8>,
        #[prost(enumeration = "grpc::TerminalAction", tag = "3")]
        action: i32,
    }

    fn new_frame(input_mode: i32) -> grpc::TerminalData {
        grpc::TerminalData {
            session_id: "term-1".to_string(),
            data: b"[sudo] password: \xff\x00".to_vec(),
            action: grpc::TerminalAction::Data as i32,
            input_mode,
        }
    }

    fn old_frame() -> OldTerminalData {
        OldTerminalData {
            session_id: "term-1".to_string(),
            data: b"[sudo] password: \xff\x00".to_vec(),
            action: grpc::TerminalAction::Data as i32,
        }
    }

    /// The bytes the AGENT's encoder produces for its frames (VEZHA-205 slice 2): the agent crate
    /// pins the same literals in `terminal::echo_mode::tests::the_agents_frames_are_the_bytes_the_backend_pins`.
    /// An output frame (session `sess`, data `p`, action DATA, mode NO_ECHO) and a heartbeat or
    /// mode-change frame (no data). Field 4 is tag `0x20`.
    const AGENT_OUTPUT_FRAME: &[u8] = b"\x0a\x04sess\x12\x01p\x18\x01\x20\x02";
    const AGENT_MODE_ONLY_FRAME: &[u8] = b"\x0a\x04sess\x18\x01\x20\x02";

    #[test]
    fn the_frames_the_agent_encodes_decode_to_the_mode_it_reported() {
        let frame = grpc::TerminalData::decode(AGENT_OUTPUT_FRAME).expect("decodes");
        assert_eq!(frame.session_id, "sess");
        assert_eq!(frame.data, b"p");
        assert_eq!(frame.action, grpc::TerminalAction::Data as i32);
        assert_eq!(
            super::InputMode::from_wire(frame.input_mode),
            super::InputMode::NoEcho
        );
        let mode_only = grpc::TerminalData::decode(AGENT_MODE_ONLY_FRAME).expect("decodes");
        assert!(mode_only.data.is_empty(), "the mode travels alone");
        assert_eq!(
            super::InputMode::from_wire(mode_only.input_mode),
            super::InputMode::NoEcho
        );
        // and the backend's own encoder writes the same bytes
        assert_eq!(frame.encode_to_vec(), AGENT_OUTPUT_FRAME);
        assert_eq!(mode_only.encode_to_vec(), AGENT_MODE_ONLY_FRAME);
    }

    #[test]
    fn a_frame_with_the_mode_is_read_by_the_old_shape_which_skips_the_field() {
        // new agent -> a backend built before VEZHA-205
        for mode in [1, 2, 3, 200] {
            let bytes = new_frame(mode).encode_to_vec();
            let old = OldTerminalData::decode(bytes.as_slice()).expect("the old shape reads it");
            assert_eq!(old, old_frame(), "mode {mode}");
        }
    }

    #[test]
    fn a_frame_of_the_old_shape_decodes_with_the_mode_absent() {
        // old agent -> this backend: the field is absent = unspecified = unknown
        let new = grpc::TerminalData::decode(old_frame().encode_to_vec().as_slice()).unwrap();
        assert_eq!(new.input_mode, grpc::TerminalInputMode::Unspecified as i32);
        assert_eq!(new.input_mode, 0);
        assert_eq!(new.data, b"[sudo] password: \xff\x00");
    }

    #[test]
    fn an_unspecified_mode_is_not_on_the_wire_so_every_recorded_frame_is_unchanged() {
        assert_eq!(new_frame(0).encode_to_vec(), old_frame().encode_to_vec());
    }

    #[test]
    fn the_field_is_number_4_a_varint_and_the_enum_numbers_are_the_decided_ones() {
        let mut expected = old_frame().encode_to_vec();
        // key (4 << 3) | 0 = 0x20, then the value
        expected.extend_from_slice(&[0x20, 0x02]);
        assert_eq!(
            new_frame(grpc::TerminalInputMode::NoEcho as i32).encode_to_vec(),
            expected
        );
        let mut echo = expected.clone();
        *echo.last_mut().unwrap() = 1;
        assert_eq!(
            new_frame(grpc::TerminalInputMode::Echo as i32).encode_to_vec(),
            echo,
            "ECHO = 1"
        );
    }

    #[test]
    fn the_whole_agent_message_carries_the_field_and_a_value_of_a_later_version_is_kept() {
        let message = grpc::AgentToServer {
            payload: Some(grpc::agent_to_server::Payload::TerminalData(new_frame(2))),
        };
        let back = grpc::AgentToServer::decode(message.encode_to_vec().as_slice()).unwrap();
        let Some(grpc::agent_to_server::Payload::TerminalData(td)) = back.payload else {
            panic!("terminal data")
        };
        assert_eq!(td.input_mode, 2);
        // a value this build does not know is decoded (prost keeps the i32), and the backend
        // reads it as unknown, never as a mode
        let later = grpc::TerminalData::decode(new_frame(9).encode_to_vec().as_slice()).unwrap();
        assert_eq!(later.input_mode, 9);
        assert_eq!(
            crate::terminal_audit_mode::InputMode::from_wire(later.input_mode),
            crate::terminal_audit_mode::InputMode::Unknown
        );
    }

    #[test]
    fn the_server_to_agent_direction_does_not_carry_the_field() {
        // the backend builds `TerminalData` for the agent with no mode: nothing the browser typed
        // can ride in it
        let source = crate::source_corpus::GRPC_MODES;
        let at = source
            .find("let td = grpc::TerminalData {")
            .expect("send_terminal_data builds the frame");
        let build = &source[at..at + 200];
        assert!(build.contains("..Default::default()"), "{build}");
        assert!(!build.contains("input_mode"), "{build}");
    }
}
