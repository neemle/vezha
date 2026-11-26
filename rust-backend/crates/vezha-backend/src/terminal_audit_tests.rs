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
//! The parser has a memory cap only (QA of VEZHA-156): a line over `TERMINAL_AUDIT_LINE_CAP`
//! (4096 characters since VEZHA-206) is cut there, with a marker, and goes on in the next row;
//! VEZHA-206 adds a budget of `TERMINAL_AUDIT_LINE_ROWS` rows per line, the last of which names
//! what was not stored; the tests of the cap and the budget are at the end.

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
        cmd_over: Default::default(),
        in_escape: false,
        writer: None,
        input: Default::default(),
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
fn a_very_long_line_in_a_block_is_cut_at_the_cap_and_its_neighbours_are_untouched() {
    // a line over the cap is cut into rows of at most the cap (each but the last one marked), no
    // byte is lost and nothing spills into the line before or after it
    // (60,000 characters: 15 rows, inside the 16-row budget of a line, VEZHA-206)
    let long = "x".repeat(60_000);
    let mut block = b"first\r".to_vec();
    block.extend_from_slice(long.as_bytes());
    block.extend_from_slice(b"\nlast\r\n");
    let lines = ctx().ingest(&block);
    let parts = 60_000usize.div_ceil(TERMINAL_AUDIT_LINE_CAP);
    assert!(parts < TERMINAL_AUDIT_LINE_ROWS);
    assert_eq!(lines.len(), parts + 2);
    assert_eq!(lines[0], "first");
    assert_eq!(lines[parts + 1], "last");
    assert_eq!(unmarked(&lines[1..=parts]), long);
    for part in &lines[1..parts] {
        assert!(part.ends_with(TERMINAL_AUDIT_CUT_MARKER));
    }
    assert!(!lines[parts].ends_with(TERMINAL_AUDIT_CUT_MARKER));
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

// ---- the line cap (memory safety, QA of VEZHA-156) ---------------------------------------------

/// The rows of a cut line glued back: every marker removed.
fn unmarked(lines: &[String]) -> String {
    lines
        .iter()
        .map(|l| l.strip_suffix(TERMINAL_AUDIT_CUT_MARKER).unwrap_or(l))
        .collect()
}

#[test]
fn the_cap_is_4096_and_the_marker_names_it() {
    assert_eq!(TERMINAL_AUDIT_LINE_CAP, 4096);
    assert!(TERMINAL_AUDIT_CUT_MARKER.contains(&TERMINAL_AUDIT_LINE_CAP.to_string()));
}

#[test]
fn a_line_of_exactly_the_cap_is_not_cut() {
    let line = "a".repeat(TERMINAL_AUDIT_LINE_CAP);
    let mut audit = ctx();
    assert!(audit.ingest(line.as_bytes()).is_empty());
    assert_eq!(audit.cmd_buf.len(), TERMINAL_AUDIT_LINE_CAP);
    assert_eq!(audit.ingest(b"\r"), vec![line]);
}

#[test]
fn a_line_one_byte_over_the_cap_is_cut_once_with_the_marker() {
    let mut audit = ctx();
    let mut input = "a".repeat(TERMINAL_AUDIT_LINE_CAP + 1).into_bytes();
    input.push(b'\r');
    assert_eq!(
        audit.ingest(&input),
        vec![
            format!(
                "{}{TERMINAL_AUDIT_CUT_MARKER}",
                "a".repeat(TERMINAL_AUDIT_LINE_CAP)
            ),
            "a".to_string()
        ]
    );
}

#[test]
fn a_paste_without_a_newline_keeps_the_pending_buffer_at_the_cap() {
    // 4 MB in 1000-byte frames and no terminator: the buffer never grows past the cap and the
    // rows are the cut parts, every byte accounted for (VEZHA-206: the parts of the budget, and
    // the characters beyond it counted in the marker of the last row)
    let mut audit = ctx();
    let frame = [b'z'; 1000];
    let mut rows = Vec::new();
    for _ in 0..4096 {
        rows.extend(audit.ingest(&frame));
        assert!(audit.cmd_buf.len() <= TERMINAL_AUDIT_LINE_CAP);
    }
    rows.extend(audit.ingest(b"\r"));
    assert_eq!(rows.len(), TERMINAL_AUDIT_LINE_ROWS);
    let last = rows.pop().unwrap();
    let dropped_text = last
        .strip_prefix(&"z".repeat(TERMINAL_AUDIT_LINE_CAP))
        .unwrap();
    let dropped: usize = dropped_text
        .strip_prefix("…[truncated ")
        .and_then(|t| t.strip_suffix(" chars]"))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        unmarked(&rows).len() + TERMINAL_AUDIT_LINE_CAP + dropped,
        4096 * 1000
    );
    assert!(
        rows.iter()
            .all(|r| r.len() <= TERMINAL_AUDIT_LINE_CAP + TERMINAL_AUDIT_CUT_MARKER.len())
    );
}

#[test]
fn a_cut_line_still_audits_a_command_behind_a_long_benign_prefix() {
    // the hiding place the cap must not create: a command after 10 KB of padding is on the record
    let mut input = "#".repeat(10_000).into_bytes();
    input.extend_from_slice(b" ; rm -rf /\r");
    let rows = ctx().ingest(&input);
    assert!(rows.len() >= 2);
    assert!(rows.last().unwrap().ends_with("rm -rf /"));
    assert!(rows[0].starts_with('#'));
}

#[test]
fn a_blank_run_over_the_cap_stores_nothing() {
    let mut audit = ctx();
    let mut input = vec![b' '; 3 * TERMINAL_AUDIT_LINE_CAP];
    input.extend_from_slice(b"\r");
    assert!(audit.ingest(&input).is_empty());
    assert!(audit.cmd_buf.is_empty());
}

#[test]
fn backspace_and_ctrl_c_still_edit_the_tail_after_a_cut() {
    let mut audit = ctx();
    let mut input = "q".repeat(TERMINAL_AUDIT_LINE_CAP + 3).into_bytes();
    input.extend_from_slice(b"\x7f");
    let rows = audit.ingest(&input);
    assert_eq!(rows.len(), 1);
    assert_eq!(audit.cmd_buf, "qq");
    assert!(audit.ingest(b"\x03").is_empty());
    assert!(audit.cmd_buf.is_empty());
}

// ---- the budget of a line, the trailing blanks (VEZHA-206) -------------------------------------

const CAP: usize = TERMINAL_AUDIT_LINE_CAP;
const BUDGET: usize = TERMINAL_AUDIT_LINE_ROWS;

fn cut_row(letter: char) -> String {
    format!(
        "{}{TERMINAL_AUDIT_CUT_MARKER}",
        letter.to_string().repeat(CAP)
    )
}

/// The last row of a line that went beyond the budget: a full row and the count.
fn truncated_row(letter: char, dropped: usize) -> String {
    format!(
        "{}…[truncated {dropped} chars]",
        letter.to_string().repeat(CAP)
    )
}

#[test]
fn the_budget_is_16_rows_of_4096_characters() {
    assert_eq!(BUDGET, 16);
    assert_eq!(BUDGET * CAP, 64 * 1024);
}

#[test]
fn a_line_of_exactly_the_budget_is_16_rows_and_the_last_has_no_marker() {
    let mut input = "e".repeat(BUDGET * CAP).into_bytes();
    input.push(b'\r');
    let rows = ctx().ingest(&input);
    assert_eq!(rows.len(), BUDGET);
    for row in &rows[..BUDGET - 1] {
        assert_eq!(row, &cut_row('e'));
    }
    assert_eq!(rows[BUDGET - 1], "e".repeat(CAP));
}

#[test]
fn a_line_one_character_over_the_budget_ends_with_the_truncation_marker_for_one() {
    let mut input = "e".repeat(BUDGET * CAP + 1).into_bytes();
    input.push(b'\r');
    let rows = ctx().ingest(&input);
    assert_eq!(rows.len(), BUDGET);
    for row in &rows[..BUDGET - 1] {
        assert_eq!(row, &cut_row('e'));
    }
    assert_eq!(rows[BUDGET - 1], truncated_row('e', 1));
}

#[test]
fn a_399000_character_line_is_the_budget_in_rows_and_the_rest_is_counted() {
    // the row of the VEZHA-138 QA: 15 cut rows and one that names the 333,464 characters not stored
    let mut input = "c".repeat(399_000).into_bytes();
    input.push(b'\r');
    let rows = ctx().ingest(&input);
    assert_eq!(rows.len(), BUDGET);
    assert_eq!(rows[BUDGET - 1], truncated_row('c', 399_000 - BUDGET * CAP));
    assert!(rows[BUDGET - 1].ends_with("…[truncated 333464 chars]"));
    // every row is at most the cap and a marker, the whole paste is bounded
    let widest = CAP + TERMINAL_AUDIT_CUT_MARKER.len();
    assert!(rows.iter().all(|r| r.chars().count() <= widest));
    assert!(rows.iter().map(|r| r.len()).sum::<usize>() <= BUDGET * widest);
}

#[test]
fn a_command_behind_more_padding_than_the_budget_is_not_stored_but_the_marker_says_so() {
    // the limit of the hiding place, stated: 70,000 characters of padding exhaust the 64 KiB
    // budget and the command behind them is counted, not stored; the last row names how many
    let mut input = "#".repeat(70_000).into_bytes();
    input.extend_from_slice(b" ; rm -rf /\r");
    let rows = ctx().ingest(&input);
    assert_eq!(rows.len(), BUDGET);
    assert!(!rows.iter().any(|r| r.contains("rm -rf")));
    assert_eq!(
        rows[BUDGET - 1],
        truncated_row('#', 70_000 + " ; rm -rf /".len() - BUDGET * CAP)
    );
    // ... while the same command behind padding INSIDE the budget is on the record
    let mut input = "#".repeat(BUDGET * CAP - 20).into_bytes();
    input.extend_from_slice(b" ; rm -rf /\r");
    let rows = ctx().ingest(&input);
    assert_eq!(rows.len(), BUDGET);
    assert!(rows.last().unwrap().ends_with("; rm -rf /"));
}

#[test]
fn a_paste_without_a_newline_is_at_most_the_budget_in_rows_and_keeps_the_buffer_at_the_cap() {
    let mut audit = ctx();
    let frame = [b'z'; 1000];
    let mut written = 0;
    for _ in 0..4096 {
        written += audit.ingest(&frame).len();
        assert!(audit.cmd_buf.len() <= CAP);
        assert!(audit.cmd_over.rows < BUDGET);
    }
    // 15 rows were cut while the paste came; the 16th is the buffer and the count
    assert_eq!(written, BUDGET - 1);
    assert_eq!(audit.cmd_over.dropped, 4096 * 1000 - BUDGET * CAP);
    assert_eq!(audit.ingest(b"\r").len(), 1);
    assert_eq!(audit.cmd_over, LineOverflow::default());
}

#[test]
fn trailing_blanks_at_the_cap_do_not_cut_the_line_nor_mark_it() {
    // F11: a line of exactly the cap and blanks behind it is the line, not a cut one
    let mut input = "a".repeat(CAP).into_bytes();
    input.extend_from_slice(b"   \r");
    assert_eq!(ctx().ingest(&input), vec!["a".repeat(CAP)]);
    // the same at the end of the budget: no truncation marker for blanks
    let mut input = "b".repeat(BUDGET * CAP).into_bytes();
    input.extend_from_slice(b"          \r");
    let rows = ctx().ingest(&input);
    assert_eq!(rows.len(), BUDGET);
    assert_eq!(rows[BUDGET - 1], "b".repeat(CAP));
}

#[test]
fn blanks_between_two_rows_of_a_cut_line_are_leading_blanks_of_the_next_row() {
    let mut input = "a".repeat(CAP).into_bytes();
    input.extend_from_slice(b"     tail\r");
    assert_eq!(ctx().ingest(&input), vec![cut_row('a'), "tail".to_string()]);
    // and past the budget they count with what follows them
    let mut input = "a".repeat(BUDGET * CAP).into_bytes();
    input.extend_from_slice(b"   x\r");
    let rows = ctx().ingest(&input);
    assert_eq!(rows[BUDGET - 1], truncated_row('a', 4));
}

#[test]
fn blanks_before_a_command_do_not_use_the_budget_or_the_buffer() {
    // padding in front is trimmed anyway: it is not kept, so it cannot push the command out of
    // its rows, however much of it there is
    let mut input = vec![b' '; 3 * BUDGET * CAP];
    input.extend_from_slice(b"rm -rf /\r");
    assert_eq!(ctx().ingest(&input), strings(&["rm -rf /"]));
    let mut audit = ctx();
    assert!(audit.ingest(&vec![b' '; 2 * CAP]).is_empty());
    assert!(audit.cmd_buf.is_empty());
}

#[test]
fn a_blank_row_does_not_use_the_budget_of_the_line() {
    // 3 rows' worth of blanks in the middle of a line stores no row and spends no budget
    let mut input = "a".repeat(CAP).into_bytes();
    input.extend_from_slice(&vec![b' '; 3 * CAP]);
    input.extend_from_slice(b"b\r");
    assert_eq!(ctx().ingest(&input), vec![cut_row('a'), "b".to_string()]);
}

#[test]
fn backspace_edits_held_blanks_then_counted_characters_then_the_buffer() {
    let mut audit = ctx();
    // a full buffer of the last row of the budget, then 2 counted characters
    let mut input = "q".repeat(BUDGET * CAP + 2).into_bytes();
    assert!(audit.ingest(&input).len() == BUDGET - 1);
    assert_eq!(audit.cmd_over.dropped, 2);
    // two blanks are held; backspace takes them first
    assert!(audit.ingest(b"  ").is_empty());
    assert_eq!(audit.cmd_over.blanks, 2);
    assert!(audit.ingest(b"\x7f\x7f").is_empty());
    assert_eq!(audit.cmd_over.blanks, 0);
    // then the counted characters
    assert!(audit.ingest(b"\x7f\x7f").is_empty());
    assert_eq!(audit.cmd_over.dropped, 0);
    // the line is the 16 rows with no marker now; one more backspace eats the buffer
    assert!(audit.ingest(b"\x7f").is_empty());
    assert_eq!(audit.cmd_buf.len(), CAP - 1);
    // Ctrl+C clears everything, the count and the rows too
    input = "w".repeat(BUDGET * CAP).into_bytes();
    let _ = audit.ingest(&input);
    assert!(audit.ingest(b"\x03").is_empty());
    assert_eq!(audit.cmd_over, LineOverflow::default());
    assert_eq!(audit.ingest(b"ok\r"), strings(&["ok"]));
}

#[test]
fn the_state_of_a_long_line_does_not_leak_into_the_next_line() {
    let mut input = "q".repeat(BUDGET * CAP + 50).into_bytes();
    input.extend_from_slice(b"\rls\r");
    let rows = ctx().ingest(&input);
    assert_eq!(rows.len(), BUDGET + 1);
    assert_eq!(rows[BUDGET - 1], truncated_row('q', 50));
    assert_eq!(rows[BUDGET], "ls");
    // a second long line gets a full budget of its own
    let mut audit = ctx();
    let mut twice = "m".repeat(2 * CAP).into_bytes();
    twice.extend_from_slice(b"\r");
    twice.extend_from_slice("n".repeat(2 * CAP).as_bytes());
    twice.extend_from_slice(b"\r");
    assert_eq!(
        audit.ingest(&twice),
        vec![cut_row('m'), "m".repeat(CAP), cut_row('n'), "n".repeat(CAP)]
    );
}

#[test]
fn every_row_of_a_long_line_survives_the_writers_own_cap_unchanged() {
    // the writer task applies `cap_audit_command` again right before the INSERT: a cut row and
    // the last row of the budget are both recognised as already capped, so none of them is cut
    // a second time
    let mut input = "k".repeat(BUDGET * CAP + 10).into_bytes();
    input.push(b'\r');
    for row in ctx().ingest(&input) {
        assert_eq!(audit_command::cap_audit_command(&row), row.as_str());
    }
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

#[test]
fn a_cut_row_trimmed_below_the_cap_survives_the_writers_own_cap_unchanged() {
    // integration fix 1 (TL re-review): `take_buffer` trims the blanks at the end of a row before
    // `cut_line` appends the cut marker, so a cut row holds FEWER than 4096 characters when the
    // buffer ended in blanks. The writer's `cap_audit_command` must leave it as it is (it cut
    // such a row again and appended a false `…[truncated ~49 chars]`). 4090 characters, six
    // blanks and a `b`: the first row is 4090 characters and the cut marker, the second is "b".
    let mut input = "a".repeat(CAP - 6).into_bytes();
    input.extend_from_slice(b"      b\r");
    let rows = ctx().ingest(&input);
    assert_eq!(
        rows,
        vec![
            format!("{}{TERMINAL_AUDIT_CUT_MARKER}", "a".repeat(CAP - 6)),
            "b".to_string()
        ]
    );
    for row in &rows {
        assert_eq!(
            audit_command::cap_audit_command(row),
            row.as_str(),
            "{row:?}"
        );
    }
    // the same for every number of trailing blanks that makes the cut row longer than the cap
    // (the row is 4096 - blanks characters and the marker)
    for blanks in 1..=60usize {
        let mut input = "k".repeat(CAP - blanks).into_bytes();
        input.extend_from_slice(" ".repeat(blanks).as_bytes());
        input.extend_from_slice(b"z\r");
        let rows = ctx().ingest(&input);
        assert_eq!(rows.len(), 2, "{blanks} blanks");
        assert_eq!(
            rows[0].chars().count(),
            CAP - blanks + TERMINAL_AUDIT_CUT_MARKER.chars().count()
        );
        for row in &rows {
            assert_eq!(
                audit_command::cap_audit_command(row),
                row.as_str(),
                "{blanks} blanks"
            );
        }
    }
    // every row of a long line whose rows end in blanks, past its budget, is whole as well
    let mut input = Vec::new();
    for _ in 0..=BUDGET {
        input.extend_from_slice("q".repeat(CAP - 6).as_bytes());
        input.extend_from_slice(b"      ");
    }
    input.extend_from_slice(b"tail\r");
    let rows = ctx().ingest(&input);
    assert_eq!(rows.len(), BUDGET);
    for row in &rows {
        assert_eq!(audit_command::cap_audit_command(row), row.as_str());
    }
    assert!(
        rows[BUDGET - 1].ends_with(" chars]"),
        "{:?}",
        rows[BUDGET - 1]
    );
}
