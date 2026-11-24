//! VEZHA-156: the terminal audit parser (`TerminalAuditCtx::ingest`) splits a chunk, a block
//! pasted in ONE WebSocket frame, into one line per terminator (CR, LF or CRLF), in order. The
//! unterminated tail stays pending for the next chunk, an empty line gives no row, and the edit
//! rules of the parser (backspace, Ctrl+C, escape sequences) apply inside every line.
//!
//! No database here: `ingest` is the pure part and returns the lines it completed. The rows
//! themselves, written through the real relay, are counted in the database tier
//! (`http_characterization_streaming_tests.rs`,
//! `tunnel_terminal_audit_stores_one_row_per_line_of_a_pasted_block`).
//!
//! What is NOT here: a redaction rule (a typed secret is the open VEZHA-138 policy question).
//! The parser has a cap (QA of VEZHA-156, changed by VEZHA-206): a line over
//! `TERMINAL_AUDIT_LINE_CAP` (4096) is stored as its first 4096 characters and a
//! `…[truncated N chars]` marker, ONE row; the tests of the cap are at the end.

use super::*;

fn ctx() -> TerminalAuditCtx {
    TerminalAuditCtx {
        pool: None,
        cluster_id: Uuid::nil(),
        user_id: Uuid::nil(),
        server_id: Uuid::nil(),
        ip: None,
        user_email: String::new(),
        cmd_buf: String::new(),
        cmd_dropped: 0,
        in_escape: false,
        writer: None,
    }
}

/// The lines completed by feeding the chunks one after the other to ONE context.
fn lines_of(chunks: &[&[u8]]) -> Vec<Vec<String>> {
    let mut audit = ctx();
    chunks.iter().map(|chunk| audit.ingest(chunk)).collect()
}

fn strings(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| l.to_string()).collect()
}

#[test]
fn a_block_pasted_with_cr_gives_one_line_per_cr() {
    assert_eq!(
        ctx().ingest(b"ls\rrm -rf /tmp/x\r"),
        strings(&["ls", "rm -rf /tmp/x"])
    );
}

#[test]
fn a_block_pasted_with_lf_gives_one_line_per_lf() {
    assert_eq!(
        ctx().ingest(b"ls\nrm -rf /tmp/x\n"),
        strings(&["ls", "rm -rf /tmp/x"])
    );
}

#[test]
fn a_block_pasted_with_crlf_gives_one_line_per_crlf() {
    assert_eq!(
        ctx().ingest(b"ls\r\nrm -rf /tmp/x\r\n"),
        strings(&["ls", "rm -rf /tmp/x"])
    );
}

#[test]
fn mixed_terminators_in_one_chunk_keep_the_order_of_the_lines() {
    assert_eq!(
        ctx().ingest(b"a\rb\nc\r\nd\n\re\r"),
        strings(&["a", "b", "c", "d", "e"])
    );
}

#[test]
fn a_single_typed_line_is_still_one_line() {
    assert_eq!(ctx().ingest(b"ls -l\r"), strings(&["ls -l"]));
}

#[test]
fn the_unterminated_tail_stays_pending_and_joins_the_next_chunk() {
    let mut audit = ctx();
    assert_eq!(audit.ingest(b"one\rtwo\rthr"), strings(&["one", "two"]));
    assert_eq!(audit.cmd_buf, "thr");
    assert_eq!(audit.ingest(b"ee\rfour"), strings(&["three"]));
    assert_eq!(audit.cmd_buf, "four");
    assert_eq!(audit.ingest(b"\r"), strings(&["four"]));
    assert_eq!(audit.cmd_buf, "");
}

#[test]
fn a_chunk_without_a_terminator_completes_nothing() {
    let mut audit = ctx();
    assert!(audit.ingest(b"typing").is_empty());
    assert_eq!(audit.cmd_buf, "typing");
}

#[test]
fn empty_and_blank_lines_give_no_line() {
    let mut audit = ctx();
    assert!(audit.ingest(b"\r\n\r\r\n\n").is_empty());
    assert!(audit.ingest(b"   \r\t\r  \t \n").is_empty());
    assert_eq!(
        audit.ingest(b"\r\na\r\n\r\n   \r\nb\r\n\r\n"),
        strings(&["a", "b"])
    );
}

#[test]
fn a_crlf_cut_between_two_chunks_is_one_terminator() {
    // the CR completes the line at once (no waiting for an LF that may never come), the LF at the
    // start of the next chunk is an empty line and gives nothing: no extra line, no merged line
    assert_eq!(
        lines_of(&[b"ls\r", b"\nrm x\r", b"\n"]),
        vec![strings(&["ls"]), strings(&["rm x"]), strings(&[])]
    );
    assert_eq!(
        lines_of(&[b"a\r\nb\r", b"\n", b"\nc\r", b"\n"]),
        vec![
            strings(&["a", "b"]),
            strings(&[]),
            strings(&["c"]),
            strings(&[])
        ]
    );
}

#[test]
fn a_cr_ending_a_chunk_completes_its_line_without_waiting() {
    let mut audit = ctx();
    assert_eq!(audit.ingest(b"x\r"), strings(&["x"]));
    assert_eq!(audit.cmd_buf, "");
}

#[test]
fn a_line_split_across_chunks_joins_when_the_terminator_comes() {
    assert_eq!(
        lines_of(&[b"ec", b"ho ", b"hi\r"]),
        vec![strings(&[]), strings(&[]), strings(&["echo hi"])]
    );
}

#[test]
fn backspace_edits_each_line_of_a_pasted_block_only() {
    // DEL and BS erase the last character of THEIR line; an erase at the start of a line has
    // nothing to erase and never reaches into the line before
    assert_eq!(
        ctx().ingest(b"ab\x7fc\rxy\x08z\r\x7f\x7fq\r"),
        strings(&["ac", "xz", "q"])
    );
}

#[test]
fn backspace_at_the_start_of_a_chunk_edits_the_pending_tail() {
    let mut audit = ctx();
    assert!(audit.ingest(b"abc").is_empty());
    assert_eq!(audit.ingest(b"\x7f\x7fd\re\r"), strings(&["ad", "e"]));
}

#[test]
fn ctrl_c_clears_only_the_line_it_is_in() {
    assert_eq!(
        ctx().ingest(b"keep\rdrop\x03ok\rlast\r"),
        strings(&["keep", "ok", "last"])
    );
}

#[test]
fn escape_sequences_and_tabs_are_dropped_inside_every_line() {
    assert_eq!(
        ctx().ingest(b"\x1b[Als\r\x1b[1;5Cpwd\r\x1bOPid\ra\tb\r"),
        strings(&["ls", "pwd", "id", "ab"])
    );
}

#[test]
fn bracketed_paste_markers_are_stripped_around_a_block() {
    assert_eq!(
        ctx().ingest(b"\x1b[200~echo a\recho b\r\x1b[201~"),
        strings(&["echo a", "echo b"])
    );
    // the markers of a paste that ends without a final Enter: the last line stays pending
    let mut audit = ctx();
    assert_eq!(
        audit.ingest(b"\x1b[200~echo a\recho b\x1b[201~"),
        strings(&["echo a"])
    );
    assert_eq!(audit.cmd_buf, "echo b");
    assert_eq!(audit.ingest(b"\r"), strings(&["echo b"]));
}

#[test]
fn an_escape_sequence_split_across_chunks_does_not_leak_into_the_next_line() {
    assert_eq!(
        lines_of(&[b"a\r\x1b[1", b";5Cb\r"]),
        vec![strings(&["a"]), strings(&["b"])]
    );
}

#[test]
fn non_ascii_bytes_inside_a_block_are_dropped_per_line() {
    assert_eq!(
        ctx().ingest(b"a\xc3\xa9b\r\xc3\xa9\rc\r"),
        strings(&["ab", "c"])
    );
}

#[test]
fn a_very_long_line_in_a_block_is_truncated_to_one_row_and_its_neighbours_are_untouched() {
    // VEZHA-206: a line over the cap is ONE row of the first 4096 characters and the marker with
    // the number of characters not stored; nothing spills into the line before or after it
    let long = "x".repeat(100_000);
    let mut block = b"first\r".to_vec();
    block.extend_from_slice(long.as_bytes());
    block.extend_from_slice(b"\nlast\r\n");
    let lines = ctx().ingest(&block);
    assert_eq!(
        lines,
        vec![
            "first".to_string(),
            format!("{}…[truncated {} chars]", "x".repeat(4096), 100_000 - 4096),
            "last".to_string()
        ]
    );
}

#[test]
fn lines_are_trimmed_like_before() {
    assert_eq!(
        ctx().ingest(b"  ls -l  \r\n\t rm x \r"),
        strings(&["ls -l", "rm x"])
    );
}

#[tokio::test]
async fn feed_without_a_pool_writes_nothing_and_keeps_the_pending_tail() {
    // `feed` is the entry of the relay: with no pool (the relay test rigs) no task is spawned
    // and no row is written, but the tail is kept exactly as `ingest` keeps it
    let mut audit = ctx();
    audit.feed(b"ls\rrm -rf /tmp/x\rpend");
    assert_eq!(audit.cmd_buf, "pend");
    assert!(audit.writer.is_none());
}

// ---- the line cap (memory safety QA of VEZHA-156; the 4096-character cap of VEZHA-206) -----------

/// The row of a line of `typed` characters of one letter that went over the cap.
fn capped_row(letter: char, typed: usize) -> String {
    format!(
        "{}…[truncated {} chars]",
        letter.to_string().repeat(TERMINAL_AUDIT_LINE_CAP),
        typed - TERMINAL_AUDIT_LINE_CAP
    )
}

#[test]
fn the_cap_is_4096_characters() {
    assert_eq!(TERMINAL_AUDIT_LINE_CAP, 4096);
    assert_eq!(
        TERMINAL_AUDIT_LINE_CAP,
        audit_command::AUDIT_COMMAND_MAX_CHARS
    );
}

#[test]
fn a_line_of_exactly_the_cap_is_stored_whole_without_a_marker() {
    let line = "a".repeat(TERMINAL_AUDIT_LINE_CAP);
    let mut audit = ctx();
    assert!(audit.ingest(line.as_bytes()).is_empty());
    assert_eq!(audit.cmd_buf.len(), TERMINAL_AUDIT_LINE_CAP);
    assert_eq!(audit.cmd_dropped, 0);
    assert_eq!(audit.ingest(b"\r"), vec![line]);
}

#[test]
fn a_line_one_character_over_the_cap_is_one_row_with_the_marker_for_one_character() {
    let mut audit = ctx();
    let mut input = "a".repeat(TERMINAL_AUDIT_LINE_CAP + 1).into_bytes();
    input.push(b'\r');
    assert_eq!(
        audit.ingest(&input),
        vec![capped_row('a', TERMINAL_AUDIT_LINE_CAP + 1)]
    );
    assert_eq!(audit.cmd_dropped, 0, "the counter is the line's own");
}

#[test]
fn a_line_one_character_under_the_cap_is_stored_whole() {
    let line = "a".repeat(TERMINAL_AUDIT_LINE_CAP - 1);
    assert_eq!(ctx().ingest(format!("{line}\r").as_bytes()), vec![line]);
}

#[test]
fn a_399000_character_line_is_one_row_of_at_most_the_cap_and_the_marker() {
    // the row of the VEZHA-138 QA
    let mut input = "c".repeat(399_000).into_bytes();
    input.push(b'\r');
    let rows = ctx().ingest(&input);
    assert_eq!(rows, vec![capped_row('c', 399_000)]);
    assert!(rows[0].ends_with("…[truncated 394904 chars]"));
    assert!(
        rows[0].chars().count()
            <= TERMINAL_AUDIT_LINE_CAP + "…[truncated 394904 chars]".chars().count()
    );
}

#[test]
fn a_paste_without_a_newline_keeps_the_pending_buffer_at_the_cap() {
    // 4 MB in 1000-byte frames and no terminator: the buffer never grows past the cap (the rest
    // is a counter), and the end of the line is ONE row
    let mut audit = ctx();
    let frame = [b'z'; 1000];
    let mut rows = Vec::new();
    for _ in 0..4096 {
        rows.extend(audit.ingest(&frame));
        assert!(audit.cmd_buf.len() <= TERMINAL_AUDIT_LINE_CAP);
    }
    assert!(rows.is_empty(), "no row before the Enter");
    rows.extend(audit.ingest(b"\r"));
    assert_eq!(rows, vec![capped_row('z', 4096 * 1000)]);
}

#[test]
fn blanks_before_a_command_do_not_use_the_budget() {
    // padding in front is trimmed anyway: it is not kept, so it cannot push the command out
    let mut input = vec![b' '; 3 * TERMINAL_AUDIT_LINE_CAP];
    input.extend_from_slice(b"rm -rf /\r");
    assert_eq!(ctx().ingest(&input), strings(&["rm -rf /"]));
}

#[test]
fn a_blank_run_over_the_cap_stores_nothing() {
    let mut audit = ctx();
    let mut input = vec![b' '; 3 * TERMINAL_AUDIT_LINE_CAP];
    input.extend_from_slice(b"\r");
    assert!(audit.ingest(&input).is_empty());
    assert!(audit.cmd_buf.is_empty());
    assert_eq!(audit.cmd_dropped, 0);
}

#[test]
fn a_long_line_does_not_carry_its_count_into_the_next_line() {
    let mut input = "q".repeat(TERMINAL_AUDIT_LINE_CAP + 10).into_bytes();
    input.extend_from_slice(b"\rls\r");
    assert_eq!(
        ctx().ingest(&input),
        vec![
            capped_row('q', TERMINAL_AUDIT_LINE_CAP + 10),
            "ls".to_string()
        ]
    );
}

#[test]
fn backspace_edits_the_counted_characters_first_and_ctrl_c_clears_the_count() {
    let mut audit = ctx();
    // 3 characters over the cap, then one backspace: 2 over
    let mut input = "q".repeat(TERMINAL_AUDIT_LINE_CAP + 3).into_bytes();
    input.extend_from_slice(b"\x7f");
    assert!(audit.ingest(&input).is_empty());
    assert_eq!(audit.cmd_buf.len(), TERMINAL_AUDIT_LINE_CAP);
    assert_eq!(audit.cmd_dropped, 2);
    // two more: exactly the cap again, no marker
    assert!(audit.ingest(b"\x7f\x7f").is_empty());
    assert_eq!(audit.cmd_dropped, 0);
    assert_eq!(
        audit.ingest(b"\r"),
        vec!["q".repeat(TERMINAL_AUDIT_LINE_CAP)]
    );
    // Ctrl+C clears the buffer and the count
    let over = "w".repeat(TERMINAL_AUDIT_LINE_CAP + 5);
    assert!(audit.ingest(over.as_bytes()).is_empty());
    assert!(audit.ingest(b"\x03").is_empty());
    assert!(audit.cmd_buf.is_empty());
    assert_eq!(audit.cmd_dropped, 0);
    assert_eq!(audit.ingest(b"ok\r"), strings(&["ok"]));
}

// ---- an escape sequence cut by a line terminator (QA of VEZHA-156) -----------------------------

#[test]
fn esc_then_enter_alt_enter_still_ends_the_line() {
    // a bare ESC followed by CR or LF: the escape ends and the Enter ends the line (the swallowed
    // Enter merged "ls" into the next line before)
    assert_eq!(ctx().ingest(b"ls\x1b\r"), strings(&["ls"]));
    assert_eq!(ctx().ingest(b"ls\x1b\n"), strings(&["ls"]));
    assert_eq!(ctx().ingest(b"ls\x1b\r\n"), strings(&["ls"]));
    assert_eq!(
        ctx().ingest(b"ls\x1b\rrm x\x1b\nid\r"),
        strings(&["ls", "rm x", "id"])
    );
}

#[test]
fn an_unfinished_csi_or_ss3_sequence_is_ended_by_a_newline() {
    assert_eq!(ctx().ingest(b"a\x1b[\rb\r"), strings(&["a", "b"]));
    assert_eq!(ctx().ingest(b"a\x1b[1;5\rb\r"), strings(&["a", "b"]));
    assert_eq!(ctx().ingest(b"a\x1b[200\nb\r"), strings(&["a", "b"]));
    assert_eq!(ctx().ingest(b"a\x1bO\rb\r"), strings(&["a", "b"]));
    assert_eq!(ctx().ingest(b"a\x1b[?\r\nb\r"), strings(&["a", "b"]));
}

#[test]
fn the_escape_state_is_over_after_the_newline_so_the_next_line_is_not_swallowed() {
    let mut audit = ctx();
    assert_eq!(audit.ingest(b"x\x1b\r"), strings(&["x"]));
    assert!(!audit.in_escape);
    // the first byte of the next line is kept (it was eaten as the final byte before)
    assert_eq!(
        audit.ingest(b"rm -rf /tmp/x\r"),
        strings(&["rm -rf /tmp/x"])
    );
}

#[test]
fn esc_at_the_end_of_a_frame_and_the_enter_in_the_next_frame_ends_the_line() {
    assert_eq!(
        lines_of(&[b"ls\x1b", b"\rpwd\r"]),
        vec![strings(&[]), strings(&["ls", "pwd"])]
    );
    assert_eq!(
        lines_of(&[b"ls\x1b[1;", b"\npwd\r"]),
        vec![strings(&[]), strings(&["ls", "pwd"])]
    );
}

#[test]
fn ctrl_c_inside_an_escape_sequence_still_clears_the_line() {
    // the terminal driver turns Ctrl+C into SIGINT whatever precedes it
    assert_eq!(ctx().ingest(b"secret\x1b\x03ok\r"), strings(&["ok"]));
}

#[test]
fn esc_esc_and_alt_letters_keep_their_old_meaning() {
    // ESC ESC [ A is one arrow key, ESC x (Alt+x) swallows the x, ESC [ A is the arrow
    assert_eq!(ctx().ingest(b"a\x1b\x1b[Ab\r"), strings(&["ab"]));
    assert_eq!(ctx().ingest(b"a\x1bxb\r"), strings(&["ab"]));
    assert_eq!(ctx().ingest(b"a\x1b[Ab\r"), strings(&["ab"]));
}

#[test]
fn a_terminated_sequence_before_a_newline_is_unchanged() {
    assert_eq!(
        ctx().ingest(b"ls\x1b[A\rpwd\x1b[1;5C\r"),
        strings(&["ls", "pwd"])
    );
}
