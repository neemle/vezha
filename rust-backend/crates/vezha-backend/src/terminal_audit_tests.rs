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
//! What is NOT here: a redaction rule or a length cap. The parser has neither (a typed secret is
//! the open VEZHA-138 policy question); the test of the long line below pins that a line is never
//! cut, and never leaks into its neighbours.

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
        in_escape: false,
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
fn a_very_long_line_in_a_block_is_one_whole_line_and_its_neighbours_are_untouched() {
    // the parser has no length cap (nor does the row writer): a line is never cut and never
    // spills into the line before or after it
    let long = "x".repeat(100_000);
    let mut block = b"first\r".to_vec();
    block.extend_from_slice(long.as_bytes());
    block.extend_from_slice(b"\nlast\r\n");
    let lines = ctx().ingest(&block);
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0], "first");
    assert_eq!(lines[1], long);
    assert_eq!(lines[2], "last");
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
}
