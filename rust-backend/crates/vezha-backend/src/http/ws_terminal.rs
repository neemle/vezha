use crate::*;

// ───── Terminal command audit ─────

pub(crate) struct TerminalAuditCtx {
    pub(crate) pool: Option<PgPool>,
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
                            &pool,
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

/// Sends the agent the STOP command of a tunnel session (terminal, VNC, docker exec) when it
/// is dropped still armed. The relay functions send the stop after their loop; when the
/// session watchdog ends a session it cancels the whole future, which never reaches that tail,
/// and the agent kept the shell, the desktop capture or the exec process of a revoked user.
/// The normal path sends the stop itself and calls `disarm`.
pub(crate) struct AgentStopOnDrop {
    pub(crate) stop: Option<Box<dyn FnOnce() + Send>>,
}

impl AgentStopOnDrop {
    pub(crate) fn new(stop: impl FnOnce() + Send + 'static) -> Self {
        Self {
            stop: Some(Box::new(stop)),
        }
    }

    /// The caller sent the stop itself.
    pub(crate) fn disarm(&mut self) {
        self.stop = None;
    }

    /// Over the local gRPC stream: `stop_cmd` with the session id.
    pub(crate) fn local(
        hub: &Arc<grpc_modes::AgentHub>,
        server_id: Uuid,
        stop_cmd: i32,
        session_id: &str,
    ) -> Self {
        let hub = hub.clone();
        let session_id = session_id.to_string();
        Self::new(move || {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let params = HashMap::from([("session_id".to_string(), session_id)]);
                    let _ = hub.fire_command(server_id, stop_cmd, params).await;
                });
            }
        })
    }

    /// Over NATS: an empty `stop_kind` message of the session `session_id` for the agent behind `server_id`
    /// (`vezha.tunnel.<server>.to-agent.<session>.<stop kind>`, built by the registry when the guard fires).
    pub(crate) fn nats(
        nats: &SharedBus,
        server_id: Uuid,
        session_id: &str,
        stop_kind: &str,
    ) -> Self {
        let nats = nats.clone();
        let session_id = session_id.to_string();
        let stop_kind = stop_kind.to_string();
        Self::new(move || {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = nats_calls::publish_to_agent(
                        &*nats,
                        server_id,
                        &session_id,
                        &stop_kind,
                        Vec::new(),
                    )
                    .await;
                });
            }
        })
    }
}

impl Drop for AgentStopOnDrop {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop();
        }
    }
}

pub(crate) async fn run_terminal_session_with_audit(
    hub: Arc<grpc_modes::AgentHub>,
    nats: Option<SharedBus>,
    server_id: Uuid,
    socket: impl std::borrow::BorrowMut<WebSocket>,
    audit: &mut TerminalAuditCtx,
) {
    // an owned socket (the tests) or a borrowed one (the handler keeps it to tell the browser why
    // a session ended at its maximum age, VEZHA-22 fix batch 2)
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    let online = hub.is_online(server_id).await;
    let nats_available = nats.is_some();
    tracing::info!(
        %server_id, online, nats_available,
        "ws_terminal: dispatching session",
    );
    if online {
        run_terminal_local_with_audit(&hub, server_id, socket, audit).await;
    } else if let Some(nats) = nats {
        run_terminal_nats_with_audit(&hub, &nats, server_id, socket, audit).await;
    } else {
        // No live agent and no NATS fallback. The FE will see this as a
        // very-fast WS close. Log so we can correlate user reports of
        // the "[disconnected, reconnecting in Ns…]" loop with backend
        // hub state.
        tracing::warn!(
            %server_id,
            "ws_terminal: closing socket — agent offline, no NATS fallback",
        );
        let _ = socket.close().await;
    }
    // the queued command rows are drained by the caller (`ws_terminal`, `finish`), after the
    // watchdog: this future is dropped when the watchdog ends the session
}

pub(crate) async fn run_terminal_local_with_audit(
    hub: &Arc<grpc_modes::AgentHub>,
    server_id: Uuid,
    socket: &mut WebSocket,
    audit: &mut TerminalAuditCtx,
) {
    let session_id = Uuid::new_v4().to_string();
    // 16 was too small under sustained high-throughput agent →
    // browser traffic (e.g. `tail -f` on a busy access log emitting
    // many KB/s). Each agent send is up to ~4 KiB, the channel
    // filled in ~1 second, agent's send blocked, PTY blocked, the
    // user's command appeared to "freeze" while still showing
    // Connected. Bump to 256 (~1 MB worst-case headroom) to absorb
    // bursts without changing the steady-state memory footprint.
    // Sized for sustained high-throughput streams (tail -f on a busy
    // access log, tcpdump, etc.) — at ~200 bytes/line average that's
    // ~2000+ lines of headroom before the agent's gRPC send blocks
    // and the PTY backpressures. 2048 × 4 KiB worst case = 8 MiB
    // ceiling, which is acceptable per terminal session. The buffer
    // only absorbs bursts; steady state holds whatever the WS->
    // browser pipeline currently has in flight.
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel::<Vec<u8>>(2048);
    // RAII guard: clears tunnel_senders on drop (normal return OR panic
    // unwind). Replaces the explicit deregister_tunnel call below so a
    // panic in the relay loop can't leak the session entry.
    // (the stop command 9 is the one the hub sends to the old stream when a newer stream replaces
    // it, VEZHA-175)
    let tunnel_guard = hub
        .register_tunnel_with_stop(server_id, session_id.clone(), tunnel_tx, Some(9))
        .await;
    // the echo mode of the PTY as the AGENT reports it (VEZHA-205): the audit parser reads it
    audit.input.bind_mode(tunnel_guard.input_mode());
    let mut stop_guard = AgentStopOnDrop::local(hub, server_id, 9, &session_id);
    let params = HashMap::from([("session_id".to_string(), session_id.clone())]);
    // sent to the stream the tunnel was recorded on, or to nobody: when that stream ended or
    // was replaced since (or no stream was registered at all) nothing is started, so
    // nothing is stopped below
    let fire_result = hub.fire_command_on_tunnel(&tunnel_guard, 8, params).await;
    if let Err(ref err) = fire_result {
        tracing::warn!(
            %server_id, %session_id, error = %err,
            "ws_terminal: closing socket — fire_command(StartTerminal) failed",
        );
    }
    if fire_result.is_err() {
        let _ = socket.close().await;
    } else {
        tracing::debug!(
            %server_id, %session_id,
            "ws_terminal: StartTerminal dispatched, entering relay loop",
        );
        // 10 s keeps us comfortably under the 60 s idle-timeout that
        // many L7 ingresses default to. Browsers auto-Pong these, so
        // it doesn't surface to the user — it just resets the
        // middle-box read timer on both legs of the hop.
        let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
        ping_interval.tick().await;
        // Reason that broke us out of the relay loop. Set right before
        // each `break` and logged once at loop exit. Avoids 5+ separate
        // log sites and gives a single, greppable cause line.
        // Reason that broke us out of the relay loop. We always assign
        // before each `break`, but the compiler can't prove that
        // statically — initialise to a placeholder so the warning stays
        // off and any future code path that breaks without setting one
        // is still greppable as "(unset)".
        #[allow(unused_assignments)]
        let mut break_reason: &'static str = "(unset)";
        // the channel of the tunnel was closed by the hub: the agent's stream ended, or the agent
        // reported the session over (VEZHA-147); the browser is told, see below
        let mut agent_side_over = false;
        loop {
            tokio::select! {
                data = tunnel_rx.recv() => {
                    match data {
                        Some(bytes) => {
                            match relay_send(socket, Message::Binary(bytes.into()), &tunnel_guard).await {
                                RelaySend::Sent => {}
                                RelaySend::Failed(e) => {
                                    tracing::debug!(
                                        %server_id, %session_id, error = %e,
                                        "ws_terminal: socket.send to client failed",
                                    );
                                    break_reason = "socket.send-failed";
                                    break;
                                }
                                RelaySend::Stalled => {
                                    break_reason = "tunnel-stalled";
                                    break;
                                }
                            }
                        }
                        None => {
                            break_reason = "tunnel_rx-closed";
                            agent_side_over = true;
                            break;
                        }
                    }
                }
                msg = socket.next() => {
                    match msg {
                        Some(Ok(Message::Binary(data))) => {
                            if is_resize_json(&data) {
                                let _ = hub.send_terminal_data(
                                    server_id, &session_id, data.to_vec(), 2,
                                ).await;
                            } else {
                                audit.feed(&data);
                                if let Err(e) = hub.send_terminal_data(
                                    server_id, &session_id, data.to_vec(), 1,
                                ).await {
                                    tracing::debug!(
                                        %server_id, %session_id, error = %e,
                                        "ws_terminal: send_terminal_data to agent failed",
                                    );
                                    break_reason = "send_terminal_data-failed";
                                    break;
                                }
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            if let Ok(r) = serde_json::from_str::<ResizeCommand>(&text) {
                                if r.action == "resize" {
                                    let _ = hub.send_terminal_data(
                                        server_id, &session_id, text.as_bytes().to_vec(), 2,
                                    ).await;
                                }
                            }
                        }
                        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(c))) => {
                            tracing::debug!(
                                %server_id, %session_id, close_frame = ?c,
                                "ws_terminal: client sent Close frame",
                            );
                            break_reason = "client-close";
                            break;
                        }
                        None => {
                            break_reason = "client-stream-end";
                            break;
                        }
                        Some(Err(e)) => {
                            tracing::debug!(
                                %server_id, %session_id, error = %e,
                                "ws_terminal: socket.next yielded error",
                            );
                            break_reason = "socket-next-error";
                            break;
                        }
                    }
                }
                _ = ping_interval.tick() => {
                    match relay_send(socket, Message::Ping(Vec::new().into()), &tunnel_guard).await {
                        RelaySend::Sent => {}
                        RelaySend::Failed(e) => {
                            tracing::debug!(
                                %server_id, %session_id, error = %e,
                                "ws_terminal: ping send failed",
                            );
                            break_reason = "ping-send-failed";
                            break;
                        }
                        RelaySend::Stalled => {
                            break_reason = "tunnel-stalled";
                            break;
                        }
                    }
                }
            }
        }
        tracing::info!(
            %server_id, %session_id, reason = break_reason,
            "ws_terminal: relay loop exited",
        );
        // the hub closed the tunnel because this browser stopped reading (VEZHA-241): tell it
        if tunnel_guard.closed_for_stall() {
            tell_stalled_browser(socket).await;
        } else if agent_side_over {
            // (VEZHA-147) a normal close frame, as for a relayed tunnel (VEZHA-240); the bytes
            // queued before the channel closed were relayed above. The reason tells a session
            // the agent ended (no reconnect) from an ended stream (reconnect).
            tell_browser_agent_side_over(socket, tunnel_guard.agent_ended_session()).await;
        }
    }
    // The stream that owned the session ended (the hub closed the tunnel, VEZHA-199): the
    // agent stopped its sessions with it, and a stop sent now would go to a newer stream
    // that never ran this one. Otherwise tell the agent to stop.
    if !tunnel_guard.agent_stream_ended() {
        let stop_params = HashMap::from([("session_id".to_string(), session_id.clone())]);
        let _ = hub.fire_command(server_id, 9, stop_params).await;
    }
    stop_guard.disarm();
    // tunnel_guard's Drop deregisters the tunnel as it goes out of scope.
}

pub(crate) async fn run_terminal_nats_with_audit(
    hub: &grpc_modes::AgentHub,
    nats: &SharedBus,
    server_id: Uuid,
    socket: &mut WebSocket,
    audit: &mut TerminalAuditCtx,
) {
    let session_id = Uuid::new_v4().to_string();
    let Ok(mut sub) = nats_calls::subscribe_tunnel_out(&**nats, &session_id).await else {
        let _ = socket.close().await;
        return;
    };
    // VEZHA-205: the echo mode of the PTY comes from the agent's node on its own subject family,
    // NEVER on tunnel-out (the payload loop below relays everything there to the browser). The
    // subscription is made before the start message, so the mode of the first frame is heard.
    let mode_cell = Arc::new(std::sync::atomic::AtomicU8::new(0));
    audit.input.bind_mode(mode_cell.clone());
    let Ok(mut mode_sub) = nats_calls::subscribe_tunnel_mode(&**nats, &session_id).await else {
        let _ = sub.unsubscribe().await;
        let _ = socket.close().await;
        return;
    };
    let mut mode_sub_live = true;
    if nats_calls::publish_to_agent(
        &**nats,
        server_id,
        &session_id,
        "start-terminal",
        Vec::new(),
    )
    .await
    .is_err()
    {
        let _ = sub.unsubscribe().await;
        let _ = mode_sub.unsubscribe().await;
        let _ = socket.close().await;
        return;
    }
    let mut stop_guard = AgentStopOnDrop::nats(nats, server_id, &session_id, "stop-terminal");
    // counted by the dashboard until this function returns, however it ends (VEZHA-149)
    let _live_session = hub.track_remote_session(server_id, grpc_modes::TunnelKind::Terminal);
    // Relay loop with command capture. 10 s keeps us under the 60 s
    // idle-timeout used by typical L7 ingresses.
    let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    ping_interval.tick().await;
    // Sub-refresh watchdog. NATS auto-reconnects but messages
    // published *during* a reconnect window are lost (non-JetStream
    // subjects). Agents heartbeat every 15 s, so anything more than
    // ~25 s of silence on the tunnel-out subject means we're
    // downstream of a NATS hiccup — unsubscribe + re-subscribe
    // unconditionally so any queued activity we can see reaches us.
    let mut refresh_interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
    refresh_interval.tick().await;
    let mut last_rx_at = std::time::Instant::now();
    let silence_threshold = std::time::Duration::from_secs(25);
    // Exponential backoff for consecutive resubscribe attempts. Resets
    // to 0 whenever we successfully receive a message. Without this a
    // wedged NATS connection where each new subscription fires None on
    // its first poll would tight-loop us into ~100% CPU.
    let mut resub_attempts: u32 = 0;
    const RESUB_MAX_ATTEMPTS: u32 = 6;
    loop {
        tokio::select! {
            // VEZHA-205: the mode of the session's PTY, from the node that holds the agent's
            // stream: verified like every NATS message and admitted only when it names the
            // server this session was opened for. A browser has no way to publish here.
            mode_msg = mode_sub.next(), if mode_sub_live => {
                match mode_msg {
                    Some(msg) => {
                        // (a message that does not verify never gets here: the bus drops it, one bounded warn, counted)
                        // (the ingress node re-publishes the current mode every few seconds,
                        // VEZHA-205 F4: a repeat stores the same value)
                        match terminal_audit_mode::apply_mode_message(
                            &mode_cell, msg.subject.as_str(), &session_id, server_id, &msg.payload,
                        ) {
                            Ok(_) => {}
                            Err(why) => tracing::debug!(
                                %session_id, ?why,
                                "ws_terminal: tunnel-mode message refused",
                            ),
                        }
                    }
                    None => {
                        // the subscription ended: what the agent said last can no longer be
                        // trusted to be current, the mode is unknown from here on
                        mode_sub_live = false;
                        mode_cell.store(0, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }
            msg = sub.next() => {
                match msg {
                    Some(msg) => {
                        // VEZHA-174: only a frame the agent this session was opened for
                        // sent; a refused one does not count as traffic for the watchdog
                        // VEZHA-210: a frame that does not verify never gets here (the bus drops it, one bounded warn, counted)
                        let payload = &msg.payload;
                        match hub.classify_tunnel_out(
                            msg.subject.as_str(), &session_id, server_id, payload.len(),
                        ) {
                            grpc_modes::TunnelOutVerdict::Refused => continue,
                            // VEZHA-240: the node that held the agent's stream says it ended
                            grpc_modes::TunnelOutVerdict::Closed => {
                                tell_browser_agent_gone(socket).await;
                                break;
                            }
                            // VEZHA-147: the agent reported the session over: the close
                            // reason the frontend does not reconnect on
                            grpc_modes::TunnelOutVerdict::Ended => {
                                tell_browser_session_ended(socket).await;
                                break;
                            }
                            grpc_modes::TunnelOutVerdict::Payload => {}
                        }
                        last_rx_at = std::time::Instant::now();
                        resub_attempts = 0;
                        if socket.send(Message::Binary(payload.to_vec().into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        // Subscription stream ended — client shutdown or
                        // explicit unsubscribe. Try to re-establish with
                        // exponential backoff; give up after a few hops.
                        if resub_attempts >= RESUB_MAX_ATTEMPTS { break; }
                        let delay = resub_backoff(resub_attempts);
                        resub_attempts += 1;
                        tokio::time::sleep(delay).await;
                        match nats_calls::subscribe_tunnel_out(&**nats, &session_id).await {
                            Ok(new_sub) => {
                                sub = new_sub;
                                last_rx_at = std::time::Instant::now();
                            }
                            Err(_) => continue,
                        }
                    }
                }
            }
            ws_msg = socket.next() => {
                match ws_msg {
                    Some(Ok(Message::Binary(data))) => {
                        let suffix = if is_resize_json(&data) {
                            "terminal-resize"
                        } else {
                            audit.feed(&data);
                            "terminal-data"
                        };
                        if nats_calls::publish_to_agent(&**nats, server_id, &session_id, suffix, data.to_vec())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(r) = serde_json::from_str::<ResizeCommand>(&text) {
                            if r.action == "resize" {
                                let _ = nats_calls::publish_to_agent(
                                    &**nats,
                                    server_id,
                                    &session_id,
                                    "terminal-resize",
                                    text.as_bytes().to_vec(),
                                )
                                .await;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
            _ = ping_interval.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
            }
            _ = refresh_interval.tick() => {
                if last_rx_at.elapsed() > silence_threshold {
                    // Silence longer than the agent's heartbeat cycle —
                    // the sub probably missed messages across a NATS
                    // reconnect. Drop and re-subscribe; any in-flight
                    // agent heartbeat will land on the new sub.
                    if resub_attempts >= RESUB_MAX_ATTEMPTS { break; }
                    let _ = sub.unsubscribe().await;
                    let delay = resub_backoff(resub_attempts);
                    resub_attempts += 1;
                    tokio::time::sleep(delay).await;
                    match nats_calls::subscribe_tunnel_out(&**nats, &session_id).await {
                        Ok(new_sub) => {
                            sub = new_sub;
                            last_rx_at = std::time::Instant::now();
                            tracing::warn!(
                                %session_id,
                                "terminal NATS sub re-subscribed after {}s silence",
                                silence_threshold.as_secs()
                            );
                        }
                        Err(e) => {
                            tracing::warn!(%session_id, %e, "terminal NATS re-subscribe failed");
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ =
        nats_calls::publish_to_agent(&**nats, server_id, &session_id, "stop-terminal", Vec::new())
            .await;
    stop_guard.disarm();
    let _ = sub.unsubscribe().await;
    let _ = mode_sub.unsubscribe().await;
}
