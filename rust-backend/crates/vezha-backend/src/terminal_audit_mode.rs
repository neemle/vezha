//! The typed-input audit policy of a terminal session (VEZHA-203 decision, VEZHA-205 slice 1).
//!
//! The audit parser (`TerminalAuditCtx`) used to store every typed line, a password typed at a
//! `sudo` / `ssh` / `su` prompt included, because the backend could not tell it from a command.
//! The AGENT can: it reads the echo mode of its PTY (termios ECHO off AND ICANON on = a
//! secret-style prompt) and reports it in the additive `TerminalData.input_mode` field
//! (`TerminalInputMode`). This module is the backend half, the pure part of it:
//!
//! * [`InputMode`]: what the agent reported (`Unknown` when it reports nothing: a fielded agent,
//!   Windows, a failed `tcgetattr`).
//! * [`InputPolicy`]: `AUDIT_TERMINAL_INPUT` = `full` | `echo-aware` | `echo-strict` | `off`,
//!   read ONCE at start, UNSET = `echo-aware`, an invalid value = `echo-aware` and an ERROR line
//!   (never `full`, retention's convention). `echo-aware` redacts input typed in `NoEcho` and
//!   records everything else as before (an old agent's sessions are recorded as today and labelled
//!   `unknown`); `echo-strict` records only input typed in `Echo`; `off` records no typed text.
//! * [`InputAudit`]: the state the line parser keeps (how many bytes of the pending line were
//!   redacted, why). A redacted byte is COUNTED, never kept, never logged, never a label.
//! * [`AuditRow`]: one `TerminalCommand` row as the writer stores it: a redacted row is the marker
//!   ALONE (no text of the line, not even what was typed before the mode flipped: the whole line
//!   is the secret, VEZHA-205 F2), plus `redacted`, a coarse `len_class` of the whole line (never
//!   the exact length: it would narrow a password guess) and `input_mode`.
//! * the `vezha.tunnel-mode.<session>.<server id>` subject family that carries the mode between
//!   nodes ([`mode_subject`], [`admit_mode_message`]). It is NEVER under `vezha.tunnel-out.*`: an
//!   older browser node relays every message there to the browser as terminal output.
//!
//! The mode reaches the parser only from the agent side of the tunnel (the hub records it after
//! the same server and stream-generation checks as the bytes of the session, or a node that
//! verified the message and its owner): a browser's frames are only ever input, `feed` has no
//! way to set it. The mode is read ONCE per frame of input, so a paste that straddles a flip is
//! judged as the frame it arrived in, and once a line holds a redacted byte the REST of that line
//! stays redacted (fail closed).

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[cfg(test)]
use uuid::Uuid;

use crate::proto::v1 as grpc;

/// The environment variable of the policy.
pub(crate) const ENV_AUDIT_TERMINAL_INPUT: &str = "AUDIT_TERMINAL_INPUT";

/// The text of a row whose typed text was not recorded because the PTY echoed nothing.
pub(crate) const MARKER_ECHO_OFF: &str = "[input not recorded: echo off]";
/// ... because the mode of the PTY is unknown and the policy is `echo-strict`.
pub(crate) const MARKER_MODE_UNKNOWN: &str = "[input not recorded: echo mode unknown]";
/// ... because the policy is `off`.
pub(crate) const MARKER_POLICY: &str = "[input not recorded: policy]";

/// The echo mode of the PTY of a session as the agent reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum InputMode {
    /// Not reported (a fielded agent, ConPTY, a failed read): nothing is known.
    #[default]
    Unknown,
    /// The PTY echoes what is typed (a shell, readline): typed text is a command.
    Echo,
    /// A secret-style prompt (ECHO off AND ICANON on): typed text is a secret.
    NoEcho,
}

impl InputMode {
    /// The value of `TerminalData.input_mode`; a value this build does not know reads as
    /// `Unknown` (never as a guess).
    pub(crate) fn from_wire(value: i32) -> Self {
        if value == grpc::TerminalInputMode::Echo as i32 {
            Self::Echo
        } else if value == grpc::TerminalInputMode::NoEcho as i32 {
            Self::NoEcho
        } else {
            Self::Unknown
        }
    }

    /// The byte the hub and the NATS subject carry (0 unknown, 1 echo, 2 no echo).
    pub(crate) fn as_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Echo => 1,
            Self::NoEcho => 2,
        }
    }

    /// The inverse of [`InputMode::as_u8`]; anything else is `Unknown`.
    pub(crate) fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Echo,
            2 => Self::NoEcho,
            _ => Self::Unknown,
        }
    }

    /// The value of the `input_mode` key of a row.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Echo => "echo",
            Self::NoEcho => "no_echo",
        }
    }
}

/// `AUDIT_TERMINAL_INPUT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum InputPolicy {
    /// Every typed line is recorded (before VEZHA-205).
    Full,
    /// Input typed in `NoEcho` is not recorded; the rest is, an unknown mode included (labelled).
    #[default]
    EchoAware,
    /// Only input typed in `Echo` is recorded: an unknown mode is not recorded either.
    EchoStrict,
    /// No typed text is recorded: a row per line with a marker and the length class.
    Off,
}

/// The value of `AUDIT_TERMINAL_INPUT`: `None` is UNSET (`echo-aware`); a blank, mistyped or
/// unknown value is an error (the caller falls back to `echo-aware`, never to `full`).
pub(crate) fn policy_from_value(raw: Option<&str>) -> Result<InputPolicy, String> {
    let Some(raw) = raw else {
        return Ok(InputPolicy::EchoAware);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "full" => Ok(InputPolicy::Full),
        "echo-aware" => Ok(InputPolicy::EchoAware),
        "echo-strict" => Ok(InputPolicy::EchoStrict),
        "off" => Ok(InputPolicy::Off),
        _ => Err(format!(
            "{ENV_AUDIT_TERMINAL_INPUT} is not one of full, echo-aware, echo-strict, off \
             (leave it unset for echo-aware)"
        )),
    }
}

/// The policy of this process: read once at start. A value that does not parse falls back to
/// `echo-aware` with an ERROR line, never to `full`.
pub(crate) fn policy_from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> InputPolicy {
    match policy_from_value(lookup(ENV_AUDIT_TERMINAL_INPUT).as_deref()) {
        Ok(policy) => {
            tracing::info!(?policy, "terminal input audit policy");
            policy
        }
        Err(message) => {
            tracing::error!(
                %message,
                "terminal input audit policy is unclear: using echo-aware (input typed with echo off is not recorded)"
            );
            InputPolicy::EchoAware
        }
    }
}

/// Why the text of a line was not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedactReason {
    /// The PTY reported `NoEcho`.
    EchoOff,
    /// `echo-strict` and the mode is not known to be `Echo`.
    ModeUnknown,
    /// The policy is `off`.
    Policy,
}

impl RedactReason {
    pub(crate) fn marker(self) -> &'static str {
        match self {
            Self::EchoOff => MARKER_ECHO_OFF,
            Self::ModeUnknown => MARKER_MODE_UNKNOWN,
            Self::Policy => MARKER_POLICY,
        }
    }

    /// The value of the `redacted` key of a row.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::EchoOff => "echo_off",
            Self::ModeUnknown => "mode_unknown",
            Self::Policy => "policy",
        }
    }
}

impl InputPolicy {
    /// Whether input typed while the mode is `mode` is kept out of the log, and why.
    pub(crate) fn redaction_for(self, mode: InputMode) -> Option<RedactReason> {
        match (self, mode) {
            (Self::Full, _) => None,
            (Self::EchoAware, InputMode::NoEcho) => Some(RedactReason::EchoOff),
            (Self::EchoAware, _) => None,
            (Self::EchoStrict, InputMode::Echo) => None,
            (Self::EchoStrict, InputMode::NoEcho) => Some(RedactReason::EchoOff),
            (Self::EchoStrict, InputMode::Unknown) => Some(RedactReason::ModeUnknown),
            (Self::Off, _) => Some(RedactReason::Policy),
        }
    }
}

/// The coarse class of the length of a redacted line: `1-8`, `9-16`, `17-32`, `33+`. Never the
/// exact length (it narrows a guess). A line of no redacted byte has no row of this kind.
pub(crate) fn len_class(len: usize) -> &'static str {
    match len {
        0 => "0",
        1..=8 => "1-8",
        9..=16 => "9-16",
        17..=32 => "17-32",
        _ => "33+",
    }
}

/// What a row says about the text that was not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Redaction {
    pub(crate) reason: RedactReason,
    pub(crate) len_class: &'static str,
}

/// One `TerminalCommand` row as the writer stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditRow {
    /// The text recorded: the whole line of an ordinary row; EMPTY for a redacted one (the whole
    /// line is redacted, the type-ahead too). Capped by the parser and by the writer before the
    /// marker is added.
    pub(crate) command: String,
    pub(crate) redaction: Option<Redaction>,
    pub(crate) input_mode: InputMode,
}

impl AuditRow {
    /// An ordinary row of a line recorded as typed.
    pub(crate) fn plain(command: String, input_mode: InputMode) -> Self {
        Self {
            command,
            redaction: None,
            input_mode,
        }
    }

    /// The row as the writer stores it: the recorded text capped (`audit_command`, VEZHA-206), and
    /// only THEN the marker added by [`AuditRow::command_text`], so the cap never cuts a marker off.
    pub(crate) fn capped(self) -> Self {
        let command = crate::audit_command::cap_audit_command(&self.command).into_owned();
        Self { command, ..self }
    }

    /// The text of the `command` key: the recorded text, then the marker of a redacted row.
    pub(crate) fn command_text(&self) -> String {
        match self.redaction {
            None => self.command.clone(),
            Some(r) if self.command.is_empty() => r.reason.marker().to_string(),
            Some(r) => format!("{} {}", self.command, r.reason.marker()),
        }
    }

    /// The metadata of the audit row: `command` and `user_email`, as ever; `input_mode` when the
    /// agent reported the mode (or the row is redacted); and for a redacted row `redacted` and
    /// `len_class`. The writer passes the text it capped.
    ///
    /// A plain row of an unknown mode (every fielded agent, Windows) carries NO new key: it is
    /// byte for byte the row of before VEZHA-205 (the audit view and every reader of the rows
    /// see no change while no agent reports a mode); its being unknown is visible in the WARN
    /// and the counter of [`InputAudit::plain_row`].
    pub(crate) fn metadata(&self, command_text: &str, user_email: &str) -> String {
        let mut meta = serde_json::json!({
            "command": command_text,
            "user_email": user_email,
        });
        if self.redaction.is_some() || self.input_mode != InputMode::Unknown {
            meta["input_mode"] = self.input_mode.label().into();
        }
        if let Some(r) = self.redaction {
            meta["redacted"] = r.reason.label().into();
            meta["len_class"] = r.len_class.into();
        }
        meta.to_string()
    }
}

/// How many rows were recorded while the mode of the session was unknown under `echo-aware`
/// (process-wide; a counter an operator can read once it is exposed as a metric).
static UNKNOWN_MODE_ROWS: AtomicU64 = AtomicU64::new(0);

/// The rows recorded so far in an unknown mode under `echo-aware`.
#[cfg(test)]
pub(crate) fn unknown_mode_rows_total() -> u64 {
    UNKNOWN_MODE_ROWS.load(Ordering::Relaxed)
}

/// The mode and the policy of ONE input frame, read once at its start.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Frame {
    pub(crate) mode: InputMode,
    redact: Option<RedactReason>,
}

/// Where the parser reads the echo mode of the PTY from: a cell (the tests) or the tunnel's watch (production, VEZHA-36 O5c).
enum ModeSource {
    Cell(Arc<AtomicU8>),
    Watch(Arc<dyn vezha_application::TunnelWatch>),
}

/// The state of the typed-input policy of one terminal session (a field of `TerminalAuditCtx`).
pub(crate) struct InputAudit {
    mode: ModeSource,
    policy: InputPolicy,
    /// Redacted characters of the pending line: counted, never kept.
    secret_len: usize,
    /// Why they were redacted (the first reason of the line; meaningful while `secret_len > 0`).
    reason: Option<RedactReason>,
    /// The one WARN of the session for a line recorded in an unknown mode was given.
    unknown_warned: bool,
    /// Rows of this session recorded in an unknown mode under `echo-aware`.
    unknown_rows: u64,
    /// The scrape counter of such rows (`vezha_terminal_audit_unknown_mode_rows_total`).
    unknown_counter: Option<crate::metrics::UnknownModeRows>,
}

impl Default for InputAudit {
    fn default() -> Self {
        Self::new(InputPolicy::default())
    }
}

impl InputAudit {
    pub(crate) fn new(policy: InputPolicy) -> Self {
        Self {
            mode: ModeSource::Cell(Arc::new(AtomicU8::new(InputMode::Unknown.as_u8()))),
            policy,
            secret_len: 0,
            reason: None,
            unknown_warned: false,
            unknown_rows: 0,
            unknown_counter: None,
        }
    }

    /// The counter of the `/metrics` scrape that counts the rows recorded in an unknown mode.
    pub(crate) fn bind_unknown_counter(&mut self, counter: crate::metrics::UnknownModeRows) {
        self.unknown_counter = Some(counter);
    }

    /// Reads the mode from the cell the agent side of the tunnel writes (the hub's entry of a
    /// local session, the NATS consumer of a relayed one). Nothing but that side holds a writer.
    #[cfg(test)]
    pub(crate) fn bind_mode(&mut self, mode: Arc<AtomicU8>) {
        self.mode = ModeSource::Cell(mode);
    }

    /// Reads the mode from the tunnel the session runs on (VEZHA-36 O5c: `TunnelWatch::input_mode`, the agent's report as the local hub or
    /// the relay's mode subscription keeps it). Nothing but the agent side of the tunnel writes it.
    pub(crate) fn bind_watch(&mut self, watch: Arc<dyn vezha_application::TunnelWatch>) {
        self.mode = ModeSource::Watch(watch);
    }

    /// The mode as the agent side last reported it.
    pub(crate) fn mode(&self) -> InputMode {
        match &self.mode {
            ModeSource::Cell(cell) => InputMode::from_u8(cell.load(Ordering::SeqCst)),
            ModeSource::Watch(watch) => InputMode::from_u8(watch.input_mode().as_byte()),
        }
    }

    /// TEST ONLY: the policy of the session.
    #[cfg(test)]
    pub(crate) fn policy(&self) -> InputPolicy {
        self.policy
    }

    /// TEST ONLY: rows of this session recorded in an unknown mode under `echo-aware`.
    #[cfg(test)]
    pub(crate) fn unknown_rows(&self) -> u64 {
        self.unknown_rows
    }

    /// TEST ONLY: the redacted characters the pending line holds.
    #[cfg(test)]
    pub(crate) fn secret_len(&self) -> usize {
        self.secret_len
    }

    /// The start of one input frame: the mode is read ONCE here and holds for the whole frame.
    pub(crate) fn begin_frame(&self) -> Frame {
        let mode = self.mode();
        Frame {
            mode,
            redact: self.policy.redaction_for(mode),
        }
    }

    /// A typed character (a printable byte, or the lead byte of a multi-byte one): `true` when
    /// it is redacted, counted and must not be kept. Once a line holds a redacted character the
    /// rest of the line is redacted too, whatever the mode says later (a paste that straddles a
    /// flip is redacted whole).
    pub(crate) fn take_typed(&mut self, frame: &Frame) -> bool {
        let sticky = if self.secret_len > 0 {
            self.reason
        } else {
            None
        };
        let Some(reason) = sticky.or(frame.redact) else {
            return false;
        };
        if self.secret_len == 0 {
            self.reason = Some(reason);
        }
        self.secret_len = self.secret_len.saturating_add(1);
        true
    }

    /// Backspace: erases a redacted character first. `false`: none is held, the parser's own
    /// rules apply.
    pub(crate) fn erase(&mut self) -> bool {
        if self.secret_len == 0 {
            return false;
        }
        self.secret_len -= 1;
        true
    }

    /// Ctrl+C: the redacted part of the line goes with the rest of it.
    pub(crate) fn reset_line(&mut self) {
        self.secret_len = 0;
        self.reason = None;
    }

    /// The row of a line that was recorded as typed (accounts the lines recorded in an unknown
    /// mode: one WARN per session, a counter; nothing of the line is logged).
    pub(crate) fn plain_row(&mut self, frame: &Frame, command: String) -> AuditRow {
        if frame.mode == InputMode::Unknown && self.policy == InputPolicy::EchoAware {
            self.unknown_rows += 1;
            UNKNOWN_MODE_ROWS.fetch_add(1, Ordering::Relaxed);
            if let Some(counter) = &self.unknown_counter {
                counter.record();
            }
            if !self.unknown_warned {
                self.unknown_warned = true;
                tracing::warn!(
                    "terminal input recorded while the echo mode of the session is unknown (an agent that does not report it): \
                     a password typed at a prompt would be in the audit log; upgrade the agent, or set AUDIT_TERMINAL_INPUT=echo-strict"
                );
            }
        }
        AuditRow::plain(command, frame.mode)
    }

    /// The end of a line (Enter): `prefix` is what the parser kept of it and `held` how many
    /// characters of the line the parser kept or counted past its cap (typed while the echo was
    /// on). A line that held a redacted character, OR whose Enter arrives while the policy
    /// redacts (the mode of the Enter's frame is `NoEcho`, or unknown under `echo-strict`, or the
    /// policy is `off`), gives ONE redacted row: the marker with the length class of the WHOLE
    /// line, and none of its text. The kernel line a no-echo reader (`sudo`, `ssh`) reads
    /// includes the characters typed before the mode flipped (VEZHA-205 F1/F2): the head of a
    /// password typed ahead of its prompt must not stay in the row as type-ahead. A line that
    /// did not give its ordinary row, `None` for an empty one.
    pub(crate) fn end_line(
        &mut self,
        frame: &Frame,
        prefix: Option<String>,
        held: usize,
    ) -> Option<AuditRow> {
        let mut secret = std::mem::take(&mut self.secret_len);
        let mut reason = self.reason.take();
        if secret == 0 && held > 0 && frame.redact.is_some() {
            reason = frame.redact;
            secret = held;
        } else if secret > 0 {
            secret = secret.saturating_add(held);
        }
        if secret == 0 {
            return prefix.map(|command| self.plain_row(frame, command));
        }
        let reason = reason.unwrap_or(RedactReason::Policy);
        let input_mode = match reason {
            RedactReason::EchoOff => InputMode::NoEcho,
            RedactReason::ModeUnknown => InputMode::Unknown,
            RedactReason::Policy => frame.mode,
        };
        Some(AuditRow {
            command: String::new(),
            redaction: Some(Redaction {
                reason,
                len_class: len_class(secret),
            }),
            input_mode,
        })
    }
}

// (the subject of the mode message and the subscription of the browser node are the registry's: `Subjects::tunnel_mode` and
// `Subjects::tunnel_mode_session`, called through `nats_calls::publish_tunnel_mode` / `subscribe_tunnel_mode`; VEZHA-36 O1b)

// (VEZHA-36 O5c: the admission of a mode message moved to the relay's tunnel with the subscription that reads them
// (`agent_relay::admit_mode_message`, `ModeRefusal`); the audit parser only READS the mode, from the tunnel's `TunnelWatch`)
#[cfg(test)]
pub(crate) use crate::agent_relay::ModeRefusal;

/// The mode a `vezha.tunnel-mode.*` message carries, if it is the session's own agent's: the
/// subject must be exactly `<prefix><session>.<server id>` of the server the session was opened
/// for (an owner is REQUIRED, unlike the legacy payload frames of `tunnel-out`: the mode decides
/// what is stored) and the body one byte of 0, 1 or 2. The relay's own function, in this spelling
/// of the mode.
#[cfg(test)]
pub(crate) fn admit_mode_message(
    subject: &str,
    session_id: &str,
    expected_server: Uuid,
    payload: &[u8],
) -> Result<InputMode, ModeRefusal> {
    crate::agent_relay::admit_mode_message(subject, session_id, expected_server, payload)
        .map(|mode| InputMode::from_u8(mode.as_byte()))
}

/// What the browser node does with one message of `vezha.tunnel-mode.*`: admit it
/// ([`admit_mode_message`]) and, when it is the session's own agent's, store the mode in the
/// cell the audit parser reads. A repeated message (the ingress node re-publishes the CURRENT
/// mode every few seconds, VEZHA-205 F4: NATS is at-most-once and the mode is otherwise only
/// published on a change) stores the same value again: it is idempotent, and a message that is
/// not admitted changes nothing. (TEST ONLY since O5c: the production arm is the relay tunnel's
/// `recv`, which `agent_relay::tunnel_tests` drives; this is the same two steps for the tests of
/// the loss model below.)
#[cfg(test)]
pub(crate) fn apply_mode_message(
    cell: &AtomicU8,
    subject: &str,
    session_id: &str,
    expected_server: Uuid,
    payload: &[u8],
) -> Result<InputMode, ModeRefusal> {
    let mode = admit_mode_message(subject, session_id, expected_server, payload)?;
    cell.store(mode.as_u8(), Ordering::SeqCst);
    Ok(mode)
}
