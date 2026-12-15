use bytes::Bytes;
use vezha_application::{AgentGateway, TunnelKind};

use crate::*;

// ───── Terminal command audit ─────

pub(crate) struct TerminalAuditCtx {
    /// The audit port the rows of the session are written through (VEZHA-29 S-RAW-13; it was the in-tree pool, and the name is kept so
    /// that the constructions of this struct in the tests do not change: the closing slice of the program renames it with the pool).
    pub(crate) pool: Option<Arc<dyn vezha_application::AuditLog>>,
    pub(crate) cluster_id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) server_id: Uuid,
    pub(crate) ip: Option<String>,
    pub(crate) user_email: String,
    pub(crate) cmd_buf: String,
    /// What the pending line did past the cap of `cmd_buf` (VEZHA-206): rows already cut, blanks
    /// held back, characters dropped past the budget.
    pub(crate) cmd_over: LineOverflow,
    pub(crate) in_escape: bool,
    /// The one writer task of this session (VEZHA-156 QA), started with the first audited line.
    pub(crate) writer: Option<TerminalAuditWriter>,
    /// The typed-input policy of the session and what the agent reported about the echo mode of
    /// its PTY (VEZHA-205, `terminal_audit_mode`).
    pub(crate) input: terminal_audit_mode::InputAudit,
}

/// Hard cap of ONE stored row of a typed line and of the pending `cmd_buf` (VEZHA-156 QA): memory
/// safety only, not a secrets policy. It is `AUDIT_COMMAND_MAX_CHARS`, 4096 (the canonical line
/// limit of a Linux tty; VEZHA-206 set it, it was 8 KiB). A line longer than this is not truncated
/// to one row: it is CUT here, the part so far is audited with `TERMINAL_AUDIT_CUT_MARKER`
/// appended and the rest goes on in the next row, so everything typed stays on the record (a
/// destructive command behind a long benign prefix is still audited) while the buffer, and each
/// row, stay bounded. A line of exactly the cap is not cut. The parser only keeps printable
/// ASCII, so the cap is in bytes and in chars.
pub(crate) const TERMINAL_AUDIT_LINE_CAP: usize = audit_command::AUDIT_COMMAND_MAX_CHARS;

pub(crate) const TERMINAL_AUDIT_CUT_MARKER: &str = audit_command::CUT_MARKER;

/// The budget of ONE line (VEZHA-206): at most this many rows (16 x 4096 = 64 KiB). The last of
/// them ends with the truncation marker (`audit_command::truncation_marker`) instead of the cut
/// marker and names how many characters of the line were not stored, so a paste beyond the budget
/// is never silent and the row count of one paste is bounded.
pub(crate) const TERMINAL_AUDIT_LINE_ROWS: usize = 16;

/// What the pending line has done past the cap of `cmd_buf` (VEZHA-206).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LineOverflow {
    /// Rows of this line already cut and queued (at most `TERMINAL_AUDIT_LINE_ROWS - 1`).
    pub(crate) rows: usize,
    /// Blanks that came while `cmd_buf` was full, not yet known to be inside the line: held back
    /// so a line that ends in blanks right at the cap is not cut (nor marked) for nothing.
    pub(crate) blanks: usize,
    /// Characters of the line beyond the last row of the budget: counted, not kept.
    pub(crate) dropped: usize,
}

/// How long the end of a session waits for its queued command rows (`TerminalAuditCtx::finish`).
pub(crate) const TERMINAL_AUDIT_DRAIN_LIMIT: StdDuration = StdDuration::from_secs(30);

/// The queue and the task that write the audit rows of one terminal session. ONE task per
/// session, fed in order, so the rows of a session are written in typing order across frames
/// (a task per frame raced: two quick frames could write their rows in either order).
pub(crate) struct TerminalAuditWriter {
    pub(crate) tx: tokio::sync::mpsc::UnboundedSender<Vec<terminal_audit_mode::AuditRow>>,
    pub(crate) done: tokio::task::JoinHandle<()>,
}

impl TerminalAuditCtx {
    /// The buffer as a row: trimmed, `None` when it is empty (an empty row stores nothing).
    pub(crate) fn take_buffer(&mut self) -> Option<String> {
        let cmd = self.cmd_buf.trim().to_string();
        self.cmd_buf.clear();
        if cmd.is_empty() { None } else { Some(cmd) }
    }

    /// The end of the line (Enter): its last row, `None` when it is empty (an empty line stores
    /// no row). A line that went beyond the budget ends with the truncation marker that names
    /// the characters not stored (`audit_command::cap_audit_command_counted`).
    pub(crate) fn take_line(&mut self) -> Option<String> {
        let over = std::mem::take(&mut self.cmd_over);
        if over.dropped == 0 {
            return self.take_buffer();
        }
        let kept = std::mem::take(&mut self.cmd_buf);
        Some(audit_command::cap_audit_command_counted(&kept, over.dropped).into_owned())
    }

    /// The buffer reached the cap and more printable input follows: the part so far is audited
    /// with the cut marker and the line goes on in an empty buffer (`TERMINAL_AUDIT_LINE_CAP`). A
    /// row of blanks only stores nothing and does not count against the budget of the line.
    pub(crate) fn cut_line(&mut self) -> Option<String> {
        self.take_buffer().map(|mut cmd| {
            self.cmd_over.rows += 1;
            cmd.push_str(TERMINAL_AUDIT_CUT_MARKER);
            cmd
        })
    }

    /// One frame of typed or pasted input: feed it to the line parser and queue one audit row per
    /// completed line, in order, for the ONE writer task of the session (non-blocking; one task
    /// so that the rows of a pasted block, and of successive frames, keep their order).
    pub(crate) fn feed(&mut self, data: &[u8]) {
        let rows = self.ingest_rows(data);
        self.audit_rows(rows);
    }

    /// Queue ordinary rows for the completed lines `cmds` (the lines of a caller that has no
    /// policy of its own to apply). Used by the tests that queue a line the parser did not cap.
    #[cfg(test)]
    pub(crate) fn audit_lines(&mut self, cmds: Vec<String>) {
        let mode = self.input.mode();
        let rows = cmds
            .into_iter()
            .map(|cmd| terminal_audit_mode::AuditRow::plain(cmd, mode))
            .collect();
        self.audit_rows(rows);
    }

    /// Queue the audit rows of completed lines for the session's writer task (non-blocking).
    pub(crate) fn audit_rows(&mut self, cmds: Vec<terminal_audit_mode::AuditRow>) {
        if cmds.is_empty() {
            return;
        }
        let Some(ref pool) = self.pool else { return };
        if self.writer.is_none() {
            let pool = pool.clone();
            let cluster_id = self.cluster_id;
            let user_id = self.user_id;
            let server_id = self.server_id;
            let ip = self.ip.clone();
            let email = self.user_email.clone();
            let (tx, mut rx) =
                tokio::sync::mpsc::unbounded_channel::<Vec<terminal_audit_mode::AuditRow>>();
            // Fire-and-forget for the relay loop. The task writes what is queued and ends when
            // the sender is dropped (the session is over)
            let done = tokio::spawn(async move {
                while let Some(cmds) = rx.recv().await {
                    for cmd in cmds {
                        // VEZHA-206: the stored text is capped HERE too, the one place every
                        // typed line passes before its INSERT (the parser already caps it; the
                        // helper leaves a capped line as it is)
                        // (VEZHA-205: the marker of a redacted row is added AFTER the cap of its
                        // type-ahead, so the cap never cuts the marker off)
                        let cmd = cmd.capped();
                        let metadata = cmd.metadata(&cmd.command_text(), &email);

                        // Row by row through the counting helper (VEZHA-214): a pool that
                        // cannot connect, or a failed insert, is counted and logged for
                        // every row, never a silent skip of the whole batch
                        write_audit_log_on_pool(
                            &*pool,
                            cluster_id,
                            user_id,
                            "TerminalCommand",
                            "Server",
                            Some(server_id),
                            Some(&metadata),
                            ip.as_deref(),
                        )
                        .await;
                    }
                }
            });
            self.writer = Some(TerminalAuditWriter { tx, done });
        }
        if let Some(ref writer) = self.writer {
            let _ = writer.tx.send(cmds);
        }
    }

    /// The session is over: wait until every queued row is written, so that the `TerminalClose`
    /// row that follows is the last row of the session. A tail typed without Enter is not
    /// audited: the shell never ran it.
    pub(crate) async fn finish(&mut self) {
        self.finish_within(TERMINAL_AUDIT_DRAIN_LIMIT).await;
    }

    /// `finish` with its own bound. A writer that does not finish in time (a database that takes
    /// the statement and never answers it; a healthy one drains a queue in milliseconds) is
    /// stopped: the session's handler must not hang behind it, the `TerminalClose` row must
    /// still be written, and the queue must not outlive the session. The rows still queued are
    /// lost, COUNTED and logged like every other audit row that is not written (VEZHA-214).
    pub(crate) async fn finish_within(&mut self, limit: StdDuration) {
        let Some(writer) = self.writer.take() else {
            return;
        };
        drop(writer.tx);
        let mut done = writer.done;
        if tokio::time::timeout(limit, &mut done).await.is_err() {
            done.abort();
            record_audit_write_failure(
                "TerminalCommand",
                "the queued rows were not written in time, the rest of the queue is dropped",
            );
        }
    }

    /// The line parser. Returns the lines COMPLETED by this chunk, in order: CR, LF and CRLF each
    /// end a line (a CRLF, or a CR and an LF in two chunks, gives an empty line, which stores
    /// nothing), the unterminated tail stays in `cmd_buf` for the next chunk, and the edit rules
    /// (backspace, Ctrl+C, escape sequences) apply inside every line. The text of each row, a
    /// redacted one with its marker (the tests read the lines of the parser through it; the relay
    /// uses [`TerminalAuditCtx::ingest_rows`]).
    #[cfg(test)]
    pub(crate) fn ingest(&mut self, data: &[u8]) -> Vec<String> {
        self.ingest_rows(data)
            .iter()
            .map(terminal_audit_mode::AuditRow::command_text)
            .collect()
    }

    /// [`TerminalAuditCtx::ingest`] with the policy of `terminal_audit_mode` applied (VEZHA-205):
    /// the echo mode is read ONCE for the whole chunk; a typed character of a redacted line is
    /// counted and never kept, and its row says so.
    pub(crate) fn ingest_rows(&mut self, data: &[u8]) -> Vec<terminal_audit_mode::AuditRow> {
        let frame = self.input.begin_frame();
        let mut lines = Vec::new();
        for &b in data {
            // Skip ESC sequences: ESC [ ... letter, ESC O letter, CSI mouse etc.
            if b == 0x1b {
                self.in_escape = true;
                continue;
            }
            if self.in_escape && b < 0x20 {
                // A C0 control (CR, LF, Ctrl+C, BS, Tab...) is no part of an escape sequence: a
                // bare ESC followed by Enter (Alt+Enter), or an unfinished `ESC [ 1 ;` cut by a
                // newline, ends the sequence and the byte counts as typed, so the Enter still
                // ends the line (it was swallowed as the sequence's final byte before, and the
                // line it ended merged into the next one: the hole of the paste again)
                self.in_escape = false;
            }
            if self.in_escape {
                // ESC O <letter> — arrow keys etc
                if b == b'O' || b == b'[' {
                    continue;
                }
                // Still in params (digits, ;, ?, <, >, =)
                if b.is_ascii_digit()
                    || b == b';'
                    || b == b'?'
                    || b == b'<'
                    || b == b'>'
                    || b == b'='
                {
                    continue;
                }
                // Final byte ends the sequence
                self.in_escape = false;
                continue; // discard the final byte too
            }
            if b == b'\r' || b == b'\n' {
                // Enter: the line so far is complete. `held`: what of it was typed with the echo
                // on (VEZHA-205: an Enter that arrives while the policy redacts redacts the whole
                // line, the type-ahead too)
                let held = self.cmd_buf.len() + self.cmd_over.blanks + self.cmd_over.dropped;
                let prefix = self.take_line();
                lines.extend(self.input.end_line(&frame, prefix, held));
            } else if b == 0x7f || b == 0x08 {
                // the last character of the line: a redacted one first (VEZHA-205), a held blank,
                // then a counted one (past the budget), then the buffer's
                if self.input.erase() {
                    continue;
                }
                if self.cmd_over.blanks > 0 {
                    self.cmd_over.blanks -= 1;
                } else if self.cmd_over.dropped > 0 {
                    self.cmd_over.dropped -= 1;
                } else {
                    self.cmd_buf.pop();
                }
            } else if b == 0x03 {
                // Ctrl+C
                self.cmd_buf.clear();
                self.cmd_over = LineOverflow::default();
                self.input.reset_line();
            } else if b == 0x09 {
                // Tab — ignore (completion)
            } else if b >= 0x20 && b < 0x7f {
                if self.input.take_typed(&frame) {
                    // typed while nothing is echoed (VEZHA-205): counted, never kept
                    continue;
                }
                if b == b' ' && self.cmd_buf.is_empty() {
                    // leading blanks are trimmed anyway: not kept, so padding in front of a
                    // command (or of the rest of a cut line) uses neither the buffer nor the
                    // budget, and a full buffer always holds something that is not a blank
                    continue;
                }
                if self.cmd_buf.len() >= TERMINAL_AUDIT_LINE_CAP {
                    if b == b' ' {
                        // maybe trailing: held until something that is not a blank follows
                        self.cmd_over.blanks = self.cmd_over.blanks.saturating_add(1);
                        continue;
                    }
                    if self.cmd_over.rows + 1 >= TERMINAL_AUDIT_LINE_ROWS {
                        // the last row of the budget is full: the rest is counted, not kept
                        let held = std::mem::take(&mut self.cmd_over.blanks);
                        self.cmd_over.dropped =
                            self.cmd_over.dropped.saturating_add(held).saturating_add(1);
                        continue;
                    }
                    if let Some(cut) = self.cut_line() {
                        lines.push(self.input.plain_row(&frame, cut));
                    }
                    // blanks held between two rows are the leading blanks of the next: trimmed
                    self.cmd_over.blanks = 0;
                }
                self.cmd_buf.push(b as char);
            } else if b >= 0xC0 {
                // the lead byte of a multi-byte character: never kept (the parser keeps printable
                // ASCII only), but a character typed in a redacted line is counted (VEZHA-205)
                self.input.take_typed(&frame);
            }
            // else ignore control chars and continuation bytes
        }
        lines
    }
}

/// The terminal session of a browser. VEZHA-36 O5c: the way to the agent is the gateway's (`AgentGateway::open_tunnel`: the local hub or the relay
/// over the bus, chosen there), and the loop between the socket and the tunnel is the ONE of `run_browser_session` (`http/ws.rs`); what is the
/// terminal's own is the command audit: every typed frame goes through `audit` before it is sent, and the parser reads the echo mode of the PTY
/// from the tunnel (VEZHA-205). An owned socket (the tests) or a borrowed one (the handler keeps it to tell the browser why a session ended at
/// its maximum age, VEZHA-22 fix batch 2).
pub(crate) async fn run_terminal_session_with_audit(
    gateway: Arc<dyn AgentGateway>,
    server_id: Uuid,
    socket: impl std::borrow::BorrowMut<WebSocket>,
    audit: &mut TerminalAuditCtx,
) {
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    run_browser_session(
        gateway,
        server_id,
        socket,
        TunnelKind::Terminal,
        Bytes::new(),
        Some(audit),
    )
    .await;
    // the queued command rows are drained by the caller (`ws_terminal`, `finish`), after the
    // watchdog: this future is dropped when the watchdog ends the session
}
