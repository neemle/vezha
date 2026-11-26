//! VEZHA-205 slice 1, independent QA (run8-i205-qa): a seeded fuzz of the echo-aware parser against
//! a reference model, a canary hunt over hostile byte streams, the frame-atomic mode read under a
//! concurrent writer, the isolation of two sessions of one server, and the pins of the leak windows
//! the review found (what the design lets through, written down so a change to it is a decision).
//!
//! No database. The canary alphabet is obviously fake and cannot be mistaken for a label or a marker
//! of a row: uppercase `Z Q X J` and `# ~ %`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use super::terminal_audit_mode::{
    AuditRow, InputAudit, InputMode, InputPolicy, MARKER_ECHO_OFF, len_class, policy_from_lookup,
};
use super::*;

const UNKNOWN: u8 = 0;
const ECHO: u8 = 1;
const NO_ECHO: u8 = 2;

fn ctx(policy: InputPolicy) -> (TerminalAuditCtx, Arc<AtomicU8>) {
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

/// xorshift64*: a fixed seed gives the same run everywhere.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

const SECRET_CHARS: &[u8] = b"ZQXJ#~%";
const ECHO_CHARS: &[u8] = b"abcdefghijklm no";

/// What the reference model says one completed line is: (the text of the row, its length class,
/// the mode the row carries).
type ModelRow = (String, Option<&'static str>, InputMode);

/// The policy `echo-aware`, written again from the decision of VEZHA-203 and not from the parser:
/// printable ASCII and the lead byte of a multi-byte character typed while the mode is NO_ECHO are
/// counted, and once a line holds a counted character the rest of the line is counted; backspace
/// erases a counted character first; Ctrl+C clears the line; Enter ends it (CR and LF both).
/// Lines stay short here, so the cap and the budget do not apply; no escape sequence is generated.
#[derive(Default)]
struct Model {
    buf: String,
    secret: usize,
}

impl Model {
    fn frame(&mut self, mode: u8, data: &[u8]) -> Vec<ModelRow> {
        let mut rows = Vec::new();
        for &b in data {
            match b {
                b'\r' | b'\n' => {
                    let prefix = self.buf.trim().to_string();
                    // VEZHA-205 F2: an Enter that arrives while the mode is NO_ECHO, or a line
                    // that already holds a counted character, redacts the WHOLE line: the
                    // type-ahead is part of the secret (the kernel line a no-echo reader reads)
                    let held = self.buf.len();
                    self.buf.clear();
                    let mut secret = std::mem::take(&mut self.secret);
                    if secret > 0 || (held > 0 && mode == NO_ECHO) {
                        secret += held;
                    }
                    if secret == 0 {
                        if !prefix.is_empty() {
                            rows.push((prefix, None, InputMode::from_u8(mode)));
                        }
                    } else {
                        rows.push((
                            MARKER_ECHO_OFF.to_string(),
                            Some(len_class(secret)),
                            InputMode::NoEcho,
                        ));
                    }
                }
                0x7f | 0x08 => {
                    if self.secret > 0 {
                        self.secret -= 1;
                    } else {
                        self.buf.pop();
                    }
                }
                0x03 => {
                    self.buf.clear();
                    self.secret = 0;
                }
                0x20..=0x7e => {
                    if self.secret > 0 || mode == NO_ECHO {
                        self.secret += 1;
                    } else if b == b' ' && self.buf.is_empty() {
                        // a leading blank is not kept
                    } else {
                        self.buf.push(b as char);
                    }
                }
                0xC0..=0xFF if self.secret > 0 || mode == NO_ECHO => {
                    self.secret += 1;
                }
                _ => {}
            }
        }
        rows
    }
}

fn shape(rows: &[AuditRow]) -> Vec<ModelRow> {
    rows.iter()
        .map(|r| {
            (
                r.command_text(),
                r.redaction.map(|x| x.len_class),
                r.input_mode,
            )
        })
        .collect()
}

/// One chunk of typed input for a frame typed while `mode` holds: the secret alphabet when the
/// echo is off, the ordinary one otherwise, with the editing keys, line ends, a tab and a
/// multi-byte character mixed in.
fn chunk(rng: &mut Rng, mode: u8, with_escapes: bool) -> Vec<u8> {
    let alphabet = if mode == NO_ECHO {
        SECRET_CHARS
    } else {
        ECHO_CHARS
    };
    let len = rng.below(24);
    let mut out = Vec::new();
    for _ in 0..len {
        match rng.below(14) {
            0 => out.push(b'\r'),
            1 => out.push(b'\n'),
            2 => out.push(0x7f),
            3 => out.push(0x08),
            4 if rng.below(4) == 0 => out.push(0x03),
            5 => out.push(0x09),
            6 => out.extend_from_slice("\u{e9}".as_bytes()),
            7 if with_escapes => {
                out.extend_from_slice(b"\x1b[");
                out.push(*rng.pick(b"ABCDmH~"));
            }
            _ => out.push(*rng.pick(alphabet)),
        }
    }
    out
}

fn mode_of(rng: &mut Rng) -> u8 {
    *rng.pick(&[UNKNOWN, ECHO, NO_ECHO, NO_ECHO, ECHO])
}

#[test]
fn qa_fuzz_the_echo_aware_parser_matches_the_reference_model_row_for_row() {
    let mut rows_seen = 0usize;
    let mut redacted_seen = 0usize;
    for seed in 1..=1500u64 {
        let mut rng = Rng::new(seed);
        let (mut real, cell) = ctx(InputPolicy::EchoAware);
        let mut model = Model::default();
        for _ in 0..rng.below(14) + 1 {
            let mode = mode_of(&mut rng);
            let data = chunk(&mut rng, mode, false);
            cell.store(mode, Ordering::SeqCst);
            let got = shape(&real.ingest_rows(&data));
            let want = model.frame(mode, &data);
            assert_eq!(
                got, want,
                "seed {seed}, mode {mode}, frame {data:?}: the parser and the model disagree"
            );
            rows_seen += got.len();
            redacted_seen += got.iter().filter(|r| r.1.is_some()).count();
        }
        // what is still pending is counted the same way
        assert_eq!(real.input.secret_len(), model.secret, "seed {seed}");
    }
    // the fuzz is not vacuous
    assert!(rows_seen > 2000, "{rows_seen} rows");
    assert!(redacted_seen > 500, "{redacted_seen} redacted rows");
}

fn canary_free(text: &str) -> bool {
    !text.bytes().any(|b| SECRET_CHARS.contains(&b))
}

/// Hostile streams: random bytes in the echo frames, escape sequences everywhere (also split
/// across frames and across a mode flip), long lines past the 4096 cap and the row budget, binary
/// in every frame, every policy. THE property: no byte typed while the PTY echoed nothing, or
/// under `off`, appears in any row text or any row metadata.
#[test]
fn qa_fuzz_no_byte_typed_with_echo_off_is_in_any_row_or_metadata() {
    let mut canary_frames = 0usize;
    for seed in 1..=600u64 {
        let mut rng = Rng::new(0x1000 + seed);
        let policy = *rng.pick(&[
            InputPolicy::EchoAware,
            InputPolicy::EchoAware,
            InputPolicy::EchoStrict,
            InputPolicy::Off,
        ]);
        let (mut real, cell) = ctx(policy);
        let mut all_rows: Vec<AuditRow> = Vec::new();
        for _ in 0..rng.below(10) + 1 {
            let mode = mode_of(&mut rng);
            cell.store(mode, Ordering::SeqCst);
            let mut data = chunk(&mut rng, mode, true);
            // sometimes a very long run (past the 4096 cap and the 16-row budget)
            if rng.below(12) == 0 {
                let alphabet = if mode == NO_ECHO {
                    SECRET_CHARS
                } else {
                    ECHO_CHARS
                };
                for _ in 0..(5000 + rng.below(90_000)) {
                    data.push(*rng.pick(alphabet));
                }
                data.push(b'\r');
            }
            // sometimes a random binary tail with no canary byte in it (an echo-off secret byte
            // is a canary byte by construction; a binary tail is typed in the same frame, so it
            // must not carry one)
            if rng.below(6) == 0 {
                for _ in 0..rng.below(40) {
                    let b = rng.next() as u8;
                    if !SECRET_CHARS.contains(&b) {
                        data.push(b);
                    }
                }
            }
            if mode == NO_ECHO {
                canary_frames += 1;
            }
            // a frame typed with echo ON or unknown never holds a canary; a frame typed with echo
            // off holds nothing else, so under echo-aware a canary can only appear in a NO_ECHO
            // frame, and under `off` / echo-strict-unknown every byte is redacted
            let rows = real.ingest_rows(&data);
            all_rows.extend(rows);
        }
        for row in &all_rows {
            let text = row.command_text();
            let meta = row.metadata(&text, "u@vezha.test");
            assert!(
                canary_free(&text) && canary_free(&meta),
                "seed {seed}, policy {policy:?}: a typed-while-hidden byte reached a row: {text:?} / {meta}"
            );
            // every row, redacted or not, stays inside the stored cap (type-ahead + one marker)
            assert!(
                text.len() <= 4096 * 4 + 64,
                "seed {seed}: {} bytes",
                text.len()
            );
        }
    }
    assert!(canary_frames > 500);
}

/// The mode is read ONCE per frame: a writer that flips the cell while a pasted block is being
/// parsed changes nothing for that frame. (A parser that read the cell per byte would record the
/// lines that follow the flip: the sticky rule only covers the rest of the SAME line.)
#[test]
fn qa_the_mode_is_read_once_per_frame_even_while_another_thread_flips_it() {
    let mut block = Vec::new();
    for i in 0..60_000 {
        block.extend_from_slice(format!("QZ{i}JX\r").as_bytes());
    }
    let mut all_redacted = 0;
    for _ in 0..4 {
        let (mut real, cell) = ctx(InputPolicy::EchoAware);
        cell.store(NO_ECHO, Ordering::SeqCst);
        let go = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (flipper_cell, flipper_go) = (cell.clone(), go.clone());
        let flipper = std::thread::spawn(move || {
            while !flipper_go.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            // let the parser read the mode of its frame first, then flip it under its feet
            std::thread::sleep(std::time::Duration::from_millis(2));
            for _ in 0..200_000 {
                flipper_cell.store(ECHO, Ordering::SeqCst);
                std::thread::yield_now();
            }
        });
        go.store(true, Ordering::SeqCst);
        let rows = real.ingest_rows(&block);
        flipper.join().unwrap();
        assert_eq!(rows.len(), 60_000);
        // one frame, one mode: every line of the block is judged by the mode the frame began with
        // (a run that began after the flip, on a host too loaded to run the parser within 2 ms,
        // is judged by ECHO as a whole: the property is that the block is never split)
        let redacted = rows.iter().filter(|r| r.redaction.is_some()).count();
        assert!(
            redacted == 0 || redacted == rows.len(),
            "the mode changed inside one frame: {redacted} of {} lines redacted",
            rows.len()
        );
        if redacted == rows.len() {
            all_redacted += 1;
            assert!(rows.iter().all(|row| canary_free(&row.command_text())));
        }
    }
    assert!(all_redacted >= 1, "no run began before the flip");
}

// ---- the hub: two sessions of ONE server ------------------------------------------------------

#[tokio::test]
async fn qa_two_sessions_of_one_server_keep_two_modes() {
    use super::grpc_modes::AgentHub;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _commands) = tokio::sync::mpsc::channel(64);
    let registration = hub.register(server, tx).await;
    let generation = registration.generation;
    let (a_tx, _a_rx) = tokio::sync::mpsc::channel(8);
    let (b_tx, _b_rx) = tokio::sync::mpsc::channel(8);
    let a = hub
        .register_tunnel_with_stop(server, "session-a".to_string(), a_tx, Some(9))
        .await;
    let b = hub
        .register_tunnel_with_stop(server, "session-b".to_string(), b_tx, Some(9))
        .await;
    let (mut audit_a, _) = ctx(InputPolicy::EchoAware);
    let (mut audit_b, _) = ctx(InputPolicy::EchoAware);
    audit_a.input.bind_mode(a.input_mode());
    audit_b.input.bind_mode(b.input_mode());

    // A is at a password prompt, B at a shell
    hub.note_input_mode("session-a", server, generation, InputMode::NoEcho)
        .await;
    hub.note_input_mode("session-b", server, generation, InputMode::Echo)
        .await;
    assert_eq!(audit_a.input.mode(), InputMode::NoEcho);
    assert_eq!(audit_b.input.mode(), InputMode::Echo);
    let a_rows = shape(&audit_a.ingest_rows(b"ZQXJ#~%\r"));
    let b_rows = shape(&audit_b.ingest_rows(b"ls -l\r"));
    assert_eq!(a_rows[0].0, MARKER_ECHO_OFF);
    assert_eq!(b_rows[0].0, "ls -l");

    // B flips to NO_ECHO and back: A never moves
    hub.note_input_mode("session-b", server, generation, InputMode::NoEcho)
        .await;
    assert_eq!(audit_a.input.mode(), InputMode::NoEcho);
    hub.note_input_mode("session-a", server, generation, InputMode::Echo)
        .await;
    assert_eq!(
        audit_b.input.mode(),
        InputMode::NoEcho,
        "A's flip reached B"
    );
    assert_eq!(audit_a.input.mode(), InputMode::Echo);

    // a frame naming a session that does not exist writes nothing anywhere
    hub.note_input_mode("session-c", server, generation, InputMode::Echo)
        .await;
    assert_eq!(audit_b.input.mode(), InputMode::NoEcho);

    // the two cells are two cells
    assert!(!Arc::ptr_eq(&a.input_mode(), &b.input_mode()));
}

#[tokio::test]
async fn qa_two_nats_sessions_of_one_server_publish_their_own_changes() {
    use super::grpc_modes::AgentHub;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _commands) = tokio::sync::mpsc::channel(64);
    let generation = hub.register(server, tx).await.generation;
    let a = Uuid::new_v4().to_string();
    let b = Uuid::new_v4().to_string();
    hub.record_nats_session(server, &a).await;
    hub.record_nats_session(server, &b).await;
    assert_eq!(
        hub.note_input_mode(&a, server, generation, InputMode::NoEcho)
            .await,
        Some(InputMode::NoEcho)
    );
    // B is unknown: reporting unknown is no change for B, whatever A said
    assert_eq!(
        hub.note_input_mode(&b, server, generation, InputMode::Unknown)
            .await,
        None
    );
    // B reports echo: a change for B only; A reporting no echo again is no change for A
    assert_eq!(
        hub.note_input_mode(&b, server, generation, InputMode::Echo)
            .await,
        Some(InputMode::Echo)
    );
    assert_eq!(
        hub.note_input_mode(&a, server, generation, InputMode::NoEcho)
            .await,
        None
    );
}

#[tokio::test]
async fn qa_a_stale_stream_of_the_same_server_sets_no_mode_on_a_nats_session() {
    use super::grpc_modes::{AgentHub, NatsSessionRecord};
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old_tx, _old_commands) = tokio::sync::mpsc::channel(8);
    let old = hub.register(server, old_tx).await.generation;
    let (new_tx, _new_commands) = tokio::sync::mpsc::channel(8);
    let new = hub.register(server, new_tx).await.generation;
    assert_ne!(old, new);
    let session = Uuid::new_v4().to_string();
    assert_eq!(
        hub.record_nats_session(server, &session).await,
        NatsSessionRecord::Recorded
    );
    // the replaced stream, still delivering: nothing is recorded, nothing is published
    assert_eq!(
        hub.note_input_mode(&session, server, old, InputMode::NoEcho)
            .await,
        None
    );
    // so the stream that owns the session still sees a CHANGE from unknown
    assert_eq!(
        hub.note_input_mode(&session, server, new, InputMode::NoEcho)
            .await,
        Some(InputMode::NoEcho)
    );
    // the stale stream cannot reset it either (a write would make the next NO_ECHO a "change")
    assert_eq!(
        hub.note_input_mode(&session, server, old, InputMode::Echo)
            .await,
        None
    );
    assert_eq!(
        hub.note_input_mode(&session, server, new, InputMode::NoEcho)
            .await,
        None
    );
    // another server, whatever generation it names
    let other = Uuid::new_v4();
    assert_eq!(
        hub.note_input_mode(&session, other, new, InputMode::Echo)
            .await,
        None
    );
    assert_eq!(
        hub.note_input_mode(&session, server, new, InputMode::NoEcho)
            .await,
        None
    );
}

// ---- the setting --------------------------------------------------------------------------------

#[test]
fn qa_the_setting_is_never_full_by_accident() {
    for raw in [
        Some(""),
        Some("\u{ff46}\u{ff55}\u{ff4c}\u{ff4c}"),
        Some("full\0"),
        Some("full;"),
        Some("fu ll"),
        Some("'full'"),
        Some("FULL!"),
        Some("echo-aware,full"),
        Some("1"),
        None,
    ] {
        let lookup = move |_: &str| raw.map(str::to_string);
        assert_ne!(
            policy_from_lookup(&lookup),
            InputPolicy::Full,
            "{raw:?} must not give full"
        );
    }
    let blanks = |_: &str| Some("\n\t full \u{a0}".to_string());
    // trimmed like every other setting: this one is an explicit `full`
    assert_eq!(policy_from_lookup(&blanks), InputPolicy::Full);
}

// ---- pins: what the design lets through (see the report of run8-i205-qa) -----------------------

/// F2, FLIPPED (VEZHA-205 QA-fix batch; was `qa_pin_a_password_started_before_the_mode_flip_leaves_its_head_in_the_row`).
/// A program that puts the tty into the no-echo canonical mode (`sudo`, `ssh`) reads the SAME
/// kernel line the type-ahead went into, so the first characters of a password typed before the
/// prompt reached the backend are part of the secret: the Enter that arrives in NO_ECHO redacts
/// the WHOLE line, and the length class is that of the whole line.
#[test]
fn qa_a_password_started_before_the_mode_flip_is_redacted_whole() {
    let (mut real, cell) = ctx(InputPolicy::EchoAware);
    cell.store(ECHO, Ordering::SeqCst);
    assert!(real.ingest_rows(b"ZQ").is_empty());
    cell.store(NO_ECHO, Ordering::SeqCst);
    let rows = real.ingest_rows(b"XJ#~%\r");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].command_text(), MARKER_ECHO_OFF);
    assert_eq!(rows[0].redaction.map(|r| r.len_class), Some("1-8"));
    assert!(!format!("{rows:?}").contains("ZQ"), "no byte of the head");
    // the whole password typed ahead, only the Enter after the flip
    let (mut real, cell) = ctx(InputPolicy::EchoAware);
    cell.store(ECHO, Ordering::SeqCst);
    assert!(real.ingest_rows(b"ZQXJ#~%").is_empty());
    cell.store(NO_ECHO, Ordering::SeqCst);
    let rows = real.ingest_rows(b"\r");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].command_text(), MARKER_ECHO_OFF);
    assert!(!format!("{rows:?}").contains("ZQ"));
}

/// F1, split. The window is the whole type-ahead, not one round trip. What can be fixed is fixed:
/// a line that is NOT yet terminated when the flip arrives is redacted at its Enter (the test
/// above and this one). What cannot: bytes that already left the backend as ROWS (their Enter
/// arrived before the mode did) are recorded as typed, a password typed ahead of its prompt
/// together with its Enter included (the documented residual of VEZHA-203 point 8).
#[test]
fn qa_residual_input_whose_enter_arrived_before_the_flip_is_recorded_whole() {
    let (mut real, cell) = ctx(InputPolicy::EchoAware);
    cell.store(ECHO, Ordering::SeqCst);
    let rows = real.ingest_rows(b"ssh host\rZQXJ#~%\r");
    assert_eq!(
        rows.iter().map(AuditRow::command_text).collect::<Vec<_>>(),
        ["ssh host", "ZQXJ#~%"]
    );
}

/// F1, the part that is fixed: the lines before the Enter of the password are rows, the line that
/// is still open at the flip is not.
#[test]
fn qa_input_sent_before_the_flip_without_its_enter_is_redacted_at_the_enter() {
    let (mut real, cell) = ctx(InputPolicy::EchoAware);
    cell.store(ECHO, Ordering::SeqCst);
    let rows = real.ingest_rows(b"ssh host\rZQXJ#~%");
    assert_eq!(
        rows.iter().map(AuditRow::command_text).collect::<Vec<_>>(),
        ["ssh host"]
    );
    cell.store(NO_ECHO, Ordering::SeqCst);
    let rows = real.ingest_rows(b"\r");
    assert_eq!(
        rows.iter().map(AuditRow::command_text).collect::<Vec<_>>(),
        [MARKER_ECHO_OFF]
    );
    assert_eq!(rows[0].redaction.map(|r| r.len_class), Some("1-8"));
}
