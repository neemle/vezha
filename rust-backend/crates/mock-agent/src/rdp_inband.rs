//! The in-band protocol of the Windows RDP bridge, as a pure state machine (VEZHA-26 R3).
//!
//! This mirrors, byte for byte, what `agent/src/vnc/rdp.rs` documents at its head and does, so a
//! viewer cannot tell the simulator from a real Windows agent that talks to a real RDP server:
//!
//! viewer to agent (`VncAction::Input`):
//! * JSON text: `rdp_login`, `resize`, `mousemove|mousedown|mouseup`, `wheel`, `keydown|keyup`,
//!   `ctrl_alt_del`.
//! * binary `[0x02] + PCM s16le`: microphone samples.
//! * an empty message: the viewer's keepalive (the real agent drops it before the input layer).
//!
//! agent to viewer (`VncAction::Frame`; legacy raw JPEG frames start with 0xFF and never collide
//! with a tag):
//! * `[0x01] + JPEG`: a frame.
//! * `[0x02] + u32le rate + u8 channels + PCM s16le`: desktop audio.
//! * `[0x03] + JSON`: status (`rdp_connecting|rdp_connected|rdp_error|mic_open|mic_close`).
//!
//! The functions of this file mirror the agent's (`parse_login`, `clamp_size`, the resize guard of
//! `InputState::handle`); the agent crate is Windows-only and cannot be linked here, so the
//! mirrored rules are repeated and pinned by the tests below. Nothing here touches the network or
//! a clock: [`SimSession`] answers each viewer message with a list of [`Action`]s, which the
//! driver (`rdp_sim.rs`) executes.
//!
//! # Scenarios chosen by the login
//!
//! A real bridge decides by what the Windows host says; the simulator decides by the user name
//! (or the one reserved password), so a test picks the outcome through the login form:
//!
//! | user name / password | outcome |
//! |---|---|
//! | `baduser`, or password `wrong-password` | `rdp_error` "Login failed: ... logon failure" |
//! | `nlafail` | `rdp_error` "Login failed: CredSSP ... (NLA)" |
//! | `hostoff` | `rdp_error` "Remote Desktop is disabled on this host (rdp_auto_enable = false)" |
//! | `timeout` | `rdp_error` "Timed out connecting to the Remote Desktop service" |
//! | `slowhost` | `rdp_connecting`, 2.5 s of nothing, then connected |
//! | `dropper` | connected, one frame, 1.5 s later `rdp_error` "Remote Desktop connection closed" |
//! | `mute` | the bridge hangs before it says anything: no message at all (the viewer's 15 s login-ack deadline) |
//! | `stuck` | `rdp_connecting`, then nothing for ever (the viewer's connect deadline) |
//! | `capped` | connected at a size the SERVER chose (at most 1280x720), not the one asked for |
//! | anything else | `rdp_connecting`, `rdp_connected` (size the server chose), one frame |
//!
//! # Where it follows the agent, and where it does not (VEZHA-26 R3 QA fix)
//!
//! Followed: a `resize` is answered with a frame only when the adjusted size (`adjust_display_size`)
//! differs from the current desktop; a second `rdp_login` while the bridge is live is ignored (the
//! agent forwards it to the bridge, whose input handler has no such message); microphone packets are
//! dropped before `mic_open`, re-chunked to the announced `packet_size`, and a backlog of more than
//! 16 packets is dropped (`MicState::push`); a mouse or key event repaints only when the scene really
//! changes and the repaint is rate-limited by fps (the dirty flag and the 20 ms tick of the agent's
//! session loop); the JPEG is colour (YCbCr 4:4:4 baseline), so the browser's colour path runs;
//! `rdp_connected` carries the size the simulated server chose.
//!
//! NOT followed (cannot be, or not worth it): the real server's resize is a re-activation round trip
//! (`DeactivateAll`) that takes real time, here the answer is immediate; the login and resize frames
//! are sent at once and not through the fps limiter (they only stamp its clock); there is no real
//! desktop: the picture is four flat scenes, so "the scene changes" is a rule of this file (left
//! click, printable keys, Enter, Backspace, Delete and Tab change it; modifiers, arrows, the wheel,
//! mouse moves and Ctrl+Alt+Del do not), not what a Windows desktop does; the host guard, NLA and
//! the 30 s connect timeout of the agent are replaced by the scenario table above; JPEG quality
//! and chroma subsampling of the real encoder (`image` crate, 4:2:0) are not reproduced.

use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const TAG_FRAME: u8 = 0x01;
pub const TAG_AUDIO: u8 = 0x02;
pub const TAG_STATUS: u8 = 0x03;

/// VEZHA-26 E-VIEW: the viewer's capability probe (`{"type":"vnc_probe"}`, sent on every socket
/// open) and the `type` of the agent's answer, a `[0x03]` status. The real agent's constants are in
/// `agent/src/vnc/hello.rs`.
pub const PROBE_TYPE: &str = "vnc_probe";
pub const HELLO_TYPE: &str = "vnc_hello";

/// The reserved password that always fails the login.
pub const WRONG_PASSWORD: &str = "wrong-password";

/// Credentials and initial size supplied by the viewer (the agent's `Login`).
#[derive(Debug, PartialEq, Eq)]
pub struct Login {
    pub username: String,
    pub password: String,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
}

/// Parse an `rdp_login` message; `None` if `data` is anything else (the agent's `parse_login`).
pub fn parse_login(data: &[u8]) -> Option<Login> {
    let v: Value = serde_json::from_slice(data).ok()?;
    if v.get("type")?.as_str()? != "rdp_login" {
        return None;
    }
    let username = v.get("username")?.as_str()?.trim().to_owned();
    let password = v.get("password")?.as_str()?.to_owned();
    if username.is_empty() {
        return None;
    }
    let domain = v
        .get("domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_owned);
    let dim = |k: &str, default: u64| v.get(k).and_then(Value::as_u64).unwrap_or(default);
    let (width, height) = clamp_size(dim("width", 1280), dim("height", 720));
    Some(Login {
        username,
        password,
        domain,
        width,
        height,
    })
}

/// The agent's `clamp_size`: 640..=4096 by 480..=4096, both even.
pub fn clamp_size(w: u64, h: u64) -> (u16, u16) {
    let w = (w.clamp(640, 4096) as u16) & !1;
    let h = (h.clamp(480, 4096) as u16) & !1;
    (w, h)
}

/// What the agent's bridge does with the size it asks the server for (ironrdp's
/// `MonitorLayoutEntry::adjust_display_size`): each side clamped to 200..=8192 and the width made
/// even. After `clamp_size` it is the identity; it is repeated because the guard must give the same
/// answer should the clamp bounds ever move.
pub fn adjust_display_size(w: u32, h: u32) -> (u16, u16) {
    let w = w.clamp(200, 8192) & !1;
    let h = h.clamp(200, 8192);
    (w as u16, h as u16)
}

/// The agent's `MicState::push` backlog bound: more than this many packets pending is dropped.
pub const MIC_BACKLOG_PACKETS: usize = 16;

/// The agent's default frame rate (`fps` of `VNC_START`, 10 when the command carries none).
pub const DEFAULT_FPS: u32 = 10;

// ---------------------------------------------------------------------------
// Encoders (agent to viewer)
// ---------------------------------------------------------------------------

/// `[0x01] + jpeg`.
pub fn frame_msg(jpeg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(jpeg.len() + 1);
    v.push(TAG_FRAME);
    v.extend_from_slice(jpeg);
    v
}

/// `[0x02] + u32le rate + u8 channels + PCM s16le`.
pub fn audio_msg(rate: u32, channels: u8, pcm: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(pcm.len() + 6);
    v.push(TAG_AUDIO);
    v.extend_from_slice(&rate.to_le_bytes());
    v.push(channels);
    v.extend_from_slice(pcm);
    v
}

/// `[0x03] + JSON`.
pub fn status_msg(json: &Value) -> Vec<u8> {
    let mut v = vec![TAG_STATUS];
    v.extend_from_slice(json.to_string().as_bytes());
    v
}

/// `frames` frames of a sine tone (signed 16-bit little-endian, interleaved channels).
pub fn tone_pcm(rate: u32, channels: u8, frames: usize, freq: f64) -> Vec<u8> {
    let mut pcm = Vec::with_capacity(frames * usize::from(channels) * 2);
    for i in 0..frames {
        let t = i as f64 / f64::from(rate);
        let s = ((t * freq * std::f64::consts::TAU).sin() * 8000.0) as i16;
        for _ in 0..channels {
            pcm.extend_from_slice(&s.to_le_bytes());
        }
    }
    pcm
}

// ---------------------------------------------------------------------------
// JPEG (flat 8x8 blocks, grayscale or colour): no codec dependency
// ---------------------------------------------------------------------------

/// The quantisation table (all 8) and the two Huffman tables both encoders share: DC categories
/// 0..=8 as 4-bit codes, AC with the end-of-block symbol only (`00`).
fn write_tables(out: &mut Vec<u8>) {
    // DQT: table 0, 8-bit entries, all 8
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    out.extend_from_slice(&[8u8; 64]);
    // DHT, DC table 0: nine codes of length 4, symbols 0..=8
    out.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x1C, 0x00]);
    let mut counts = [0u8; 16];
    counts[3] = 9;
    out.extend_from_slice(&counts);
    out.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
    // DHT, AC table 0: one code of length 2 (`00`), the end-of-block symbol
    out.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, 0x10]);
    let mut counts = [0u8; 16];
    counts[1] = 1;
    out.extend_from_slice(&counts);
    out.push(0x00);
}

/// One block of one component: the DC difference against the previous block of the SAME component
/// (`prev` is that predictor), then the end-of-block code.
fn put_block(bits: &mut BitWriter, prev: &mut i32, level: u8) {
    let dc = i32::from(level) - 128;
    let diff = dc - *prev;
    *prev = dc;
    let cat = if diff == 0 {
        0
    } else {
        32 - diff.unsigned_abs().leading_zeros()
    };
    bits.put(cat, 4);
    if cat > 0 {
        let value = if diff > 0 {
            diff
        } else {
            diff + (1 << cat) - 1
        };
        bits.put(value as u32, cat);
    }
    bits.put(0, 2); // end of block
}

/// A baseline JPEG, grayscale, of `width` x `height` whose 8x8 blocks are flat: `level(bx, by)`
/// is the gray level (0..=255) of block (`bx`, `by`). Each block carries a DC coefficient only
/// (quantiser 8, so the coefficient is the level minus 128) and ends with the end-of-block code,
/// which makes the encoder a page long and the picture exactly checkable in a browser canvas
/// (edges fall on multiples of 8 pixels). The Huffman tables are the smallest that cover this.
/// The simulator's own frames are colour ([`jpeg_rgb`]); this one stays as the one-component
/// reference the tests check the shared tables and the stuffing against.
#[cfg(test)]
pub fn jpeg_gray(width: u16, height: u16, level: impl Fn(u16, u16) -> u8) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0xFF, 0xD8];
    write_tables(&mut out);
    // SOF0: 8 bits, height, width, one component (id 1, 1x1 sampling, quantiser 0)
    out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
    // SOS: one component, DC table 0 / AC table 0, spectral 0..63
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);

    let mut bits = BitWriter::default();
    let mut prev = 0i32;
    for by in 0..height.div_ceil(8) {
        for bx in 0..width.div_ceil(8) {
            put_block(&mut bits, &mut prev, level(bx, by));
        }
    }
    out.extend_from_slice(&bits.finish());
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// JFIF's RGB to YCbCr (full range), each component rounded and clamped to a byte.
pub fn rgb_to_ycbcr([r, g, b]: [u8; 3]) -> [u8; 3] {
    let (r, g, b) = (f64::from(r), f64::from(g), f64::from(b));
    let q = |v: f64| v.round().clamp(0.0, 255.0) as u8;
    [
        q(0.299 * r + 0.587 * g + 0.114 * b),
        q(128.0 - 0.168_736 * r - 0.331_264 * g + 0.5 * b),
        q(128.0 + 0.5 * r - 0.418_688 * g - 0.081_312 * b),
    ]
}

/// A baseline COLOUR JPEG (JFIF, three components Y, Cb, Cr, no subsampling), flat 8x8 blocks:
/// `color(bx, by)` is the RGB of block (`bx`, `by`). The same one-DC-per-block scheme as
/// [`jpeg_gray`], three blocks per MCU, so the browser's real colour conversion runs (a grayscale
/// picture would not tell a viewer that drops the chroma planes from one that keeps them).
pub fn jpeg_rgb(width: u16, height: u16, color: impl Fn(u16, u16) -> [u8; 3]) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0xFF, 0xD8];
    // APP0 JFIF 1.01, no density, no thumbnail
    out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00]);
    out.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
    write_tables(&mut out);
    // SOF0: 8 bits, height, width, three components (ids 1..3, 1x1 sampling, quantiser 0)
    out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x00, 0x03, 0x11, 0x00]);
    // SOS: three components, all on DC table 0 / AC table 0, spectral 0..63
    out.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00,
    ]);
    out.extend_from_slice(&[0x00, 0x3F, 0x00]);

    let mut bits = BitWriter::default();
    let mut prev = [0i32; 3];
    for by in 0..height.div_ceil(8) {
        for bx in 0..width.div_ceil(8) {
            let ycc = rgb_to_ycbcr(color(bx, by));
            for (c, level) in ycc.iter().enumerate() {
                put_block(&mut bits, &mut prev[c], *level);
            }
        }
    }
    out.extend_from_slice(&bits.finish());
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}

impl BitWriter {
    fn put(&mut self, value: u32, count: u32) {
        for i in (0..count).rev() {
            self.acc = (self.acc << 1) | ((value >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.flush_byte();
            }
        }
    }

    fn flush_byte(&mut self) {
        let b = self.acc as u8;
        self.out.push(b);
        if b == 0xFF {
            self.out.push(0x00); // byte stuffing
        }
        self.acc = 0;
        self.n = 0;
    }

    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            // pad with 1-bits
            let pad = 8 - self.n;
            self.acc = (self.acc << pad) | ((1 << pad) - 1);
            self.n = 8;
            self.flush_byte();
        }
        self.out
    }
}

/// The four scenes (the desktop background), as RGB. The red channel is 60, 110, 160, 210, so a
/// test that reads the red channel tells them apart as before; green and blue differ from it and
/// from each other, so a viewer that lost the chroma planes would show gray and be caught.
pub const SCENE_RGB: [[u8; 3]; 4] = [
    [60, 100, 150],
    [110, 160, 80],
    [160, 80, 120],
    [210, 170, 60],
];

/// Sequence bits ride in the top row of 8x8 blocks: block `bx` (0..16) is white when bit `bx` of
/// the sequence number is set and black when it is clear. Everything else is the scene's colour.
pub const SEQ_BITS: u16 = 16;

/// A frame of the simulated desktop: `scene` picks the background, `seq` is readable from the top
/// row (a test reads the pixel at `(bx * 8 + 4, 4)`, red channel above or below 128).
pub fn desktop_jpeg(width: u16, height: u16, scene: u8, seq: u16) -> Vec<u8> {
    let bg = SCENE_RGB[usize::from(scene) % SCENE_RGB.len()];
    jpeg_rgb(width, height, |bx, by| {
        if by == 0 && bx < SEQ_BITS {
            if (seq >> bx) & 1 == 1 {
                [255, 255, 255]
            } else {
                [0, 0, 0]
            }
        } else {
            bg
        }
    })
}

/// The largest desktop of the `capped` scenario (a host whose display driver limits the size).
pub const CAPPED_SIZE: (u16, u16) = (1280, 720);

/// Size of a legacy frame (what an old agent's capture loop sent, a fixed desktop size here).
pub const LEGACY_SIZE: (u16, u16) = (1024, 768);

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

/// What the driver does next.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Send these payload bytes to the viewer as one `VncData` frame.
    Send(Vec<u8>),
    /// Wait (the other end is "busy").
    Sleep(Duration),
    /// End the session: send `VncAction::Stopped` (the browser socket then closes with the
    /// session-ended reason).
    Stop,
}

/// The agent's `MicState`: armed by `mic_open`, disarmed by `mic_close`.
struct Mic {
    packet_size: usize,
    pending: Vec<u8>,
}

/// One simulated bridge session.
pub struct SimSession {
    legacy: bool,
    /// A bridge agent that runs in a user session: its legacy capture loop sends raw frames until a
    /// login moves the session to the bridge (VEZHA-26 E-VIEW). Without it a bridge agent is the
    /// service (session 0): silent until the login.
    interactive: bool,
    /// Whether the agent answers the capability probe. A bridge agent from before the hello
    /// (every build up to this slice) does not.
    hello: bool,
    /// The legacy capture is black (a locked console).
    black: bool,
    /// The capture loop runs now. It is the agent's own state, mirrored: it starts running in a
    /// user session, an accepted `rdp_login` stops it (`start_rdp` cancels it before the host is
    /// even asked), and the END of the bridge starts it again (`bridge_ended` in `mod.rs`, VEZHA-26
    /// E-VIEW-2) on a machine with a screen. `tests/fixtures/rdp_inband/bridge_lifecycle.json`
    /// is the table both this and the agent's tests follow.
    capture_running: bool,
    /// Whether the end of the bridge restarts the capture loop (the current agent: yes; an agent
    /// from before E-VIEW-2: no).
    resume: bool,
    /// `Some((w, h))` while a login succeeded and the "desktop" is up.
    connected: Option<(u16, u16)>,
    /// A bridge task is running (the agent's `rdp_input` is set): from an accepted login until
    /// the bridge ends by an error. While it is, everything the viewer sends goes to the bridge.
    bridge_live: bool,
    seq: u16,
    scene: u8,
    fps: u32,
    /// The scene changed since the last frame (the agent's `dirty`).
    dirty: bool,
    /// The last time the tick told this session (the driver's clock) and when a frame last left.
    clock: Duration,
    last_sent: Option<Duration>,
    mic: Option<Mic>,
    /// The largest desktop this host gives (the `capped` scenario), for the login and every resize.
    cap: Option<(u16, u16)>,
}

impl SimSession {
    /// `legacy`: behave as an agent from before the bridge: raw JPEG frames, `rdp_login` ignored.
    pub fn new(legacy: bool) -> Self {
        Self {
            legacy,
            interactive: false,
            hello: true,
            black: false,
            capture_running: false,
            resume: true,
            connected: None,
            bridge_live: false,
            seq: 0,
            scene: 0,
            fps: DEFAULT_FPS,
            dirty: false,
            clock: Duration::ZERO,
            last_sent: None,
            mic: None,
            cap: None,
        }
    }

    /// The frame rate of the session (`fps` of `VNC_START`, default [`DEFAULT_FPS`]).
    pub fn with_fps(mut self, fps: u32) -> Self {
        self.fps = fps;
        self
    }

    /// A bridge agent in a user session: raw capture frames until a login (see the field).
    pub fn with_interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self.capture_running = interactive;
        self
    }

    /// Whether the end of a bridge brings the capture loop back (default: it does).
    pub fn with_resume(mut self, resume: bool) -> Self {
        self.resume = resume;
        self
    }

    /// The bridge of this session has ended, however it ended (the login failed, or it connected
    /// and the server closed the connection): the viewer may log in again, and a machine with a
    /// screen gets its capture loop back, as the agent's `bridge_ended` does.
    fn bridge_ended(&mut self) {
        self.bridge_live = false;
        self.connected = None;
        if self.interactive && self.resume {
            self.capture_running = true;
        }
    }

    /// Whether the agent answers the viewer's capability probe (default: it does).
    pub fn with_hello(mut self, hello: bool) -> Self {
        self.hello = hello;
        self
    }

    /// The legacy capture shows nothing but black (a locked console).
    pub fn with_black(mut self, black: bool) -> Self {
        self.black = black;
        self
    }

    /// The capture loop of this session is running: an old agent's always, an interactive bridge
    /// agent's from its start until a login stops it, and again once the bridge has ended (unless
    /// it plays an agent from before E-VIEW-2). The driver ticks `legacy_frame` while it is true.
    pub fn captures(&self) -> bool {
        self.legacy || self.capture_running
    }

    /// The agent's answer to the viewer's probe: `[0x03] + JSON`, what `agent/src/vnc/hello.rs`
    /// sends. `None` for an agent that predates the hello.
    pub fn hello_msg(&self) -> Option<Vec<u8>> {
        if self.legacy || !self.hello {
            return None;
        }
        Some(status_msg(&json!({
            "type": HELLO_TYPE,
            "v": 1,
            "capture": if self.interactive { "legacy" } else { "none" },
            "rdp_bridge": "available",
            "agent_version": "mock-sim",
            "os": "windows",
        })))
    }

    #[cfg(test)]
    pub fn is_connected(&self) -> bool {
        self.connected.is_some()
    }

    #[cfg(test)]
    pub fn is_bridge_live(&self) -> bool {
        self.bridge_live
    }

    /// The next frame of an old agent: a raw JPEG, no tag (first byte 0xFF).
    pub fn legacy_frame(&mut self) -> Vec<u8> {
        let seq = self.bump_seq();
        if self.black {
            return jpeg_rgb(LEGACY_SIZE.0, LEGACY_SIZE.1, |_, _| [0, 0, 0]);
        }
        desktop_jpeg(LEGACY_SIZE.0, LEGACY_SIZE.1, self.scene, seq)
    }

    fn bump_seq(&mut self) -> u16 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    /// A frame at once: it carries the current scene, so nothing is dirty any more, and it stamps
    /// the fps limiter's clock.
    fn frame(&mut self, w: u16, h: u16) -> Action {
        let seq = self.bump_seq();
        self.dirty = false;
        self.last_sent = Some(self.clock);
        Action::Send(frame_msg(&desktop_jpeg(w, h, self.scene, seq)))
    }

    fn status(json: &Value) -> Action {
        Action::Send(status_msg(json))
    }

    /// The tick of the session loop (the agent runs it every 20 ms; `now` is the time since the
    /// simulator started): a repaint that input made dirty leaves when the fps limit allows, as in
    /// `rdp.rs` (`dirty && last_sent.elapsed() >= frame_interval`).
    pub fn on_tick(&mut self, now: Duration) -> Vec<Action> {
        self.clock = now;
        let Some((w, h)) = self.connected else {
            return vec![];
        };
        if self.legacy || !self.dirty {
            return vec![];
        }
        let interval = Duration::from_millis(1000 / u64::from(self.fps.max(1)));
        if self
            .last_sent
            .is_some_and(|last| now.saturating_sub(last) < interval)
        {
            return vec![];
        }
        vec![self.frame(w, h)]
    }

    /// One message of the viewer. Returns the actions and the record of what arrived (what a
    /// test reads back from the `--rdp-log` file; the password is only ever a hash and a length).
    pub fn on_input(&mut self, data: &[u8]) -> (Vec<Action>, Value) {
        if data.is_empty() {
            return (vec![], json!({"kind": "keepalive"}));
        }
        if self.legacy {
            // an old agent never parses the message: it was a mouse or key event for the
            // capture loop, and `rdp_login` was not a thing
            return (
                vec![],
                json!({"kind": "ignored_by_legacy", "len": data.len()}),
            );
        }
        if data[0] == TAG_AUDIO {
            return self.mic_in(&data[1..]);
        }
        let Ok(v) = serde_json::from_slice::<Value>(data) else {
            return (vec![], json!({"kind": "ignored", "len": data.len()}));
        };
        let ty = v.get("type").and_then(Value::as_str).unwrap_or("");
        if ty == PROBE_TYPE {
            // the real agent answers it whatever the session is doing; one that predates the hello
            // treats it as input for nobody
            return match self.hello_msg() {
                Some(msg) => (
                    vec![Action::Send(msg)],
                    json!({"kind": "probe", "answered": true}),
                ),
                None => (vec![], json!({"kind": "probe", "answered": false})),
            };
        }
        if ty == "rdp_login" && self.bridge_live {
            // the agent hands every message to a running bridge, whose input handler knows no
            // `rdp_login`: nothing happens (no second connection, no answer)
            return (
                vec![],
                json!({"kind": "rdp_login_ignored", "reason": "bridge_live", "len": data.len()}),
            );
        }
        match ty {
            "rdp_login" => self.login(data),
            "resize" => self.resize(&v),
            "mousedown" | "keydown" if self.connected.is_some() => {
                let mut record = input_record(ty, &v);
                // "typed input changes the picture", but only an input that does something on a
                // desktop: the next frame (when the fps limit allows) has another background
                let repaint = changes_scene(ty, &v);
                if repaint {
                    self.scene = (self.scene + 1) % 4;
                    self.dirty = true;
                }
                record["repaint"] = json!(repaint);
                (vec![], record)
            }
            "mousemove" | "mousedown" | "mouseup" | "wheel" | "keydown" | "keyup"
            | "ctrl_alt_del" => (vec![], input_record(ty, &v)),
            _ => (vec![], json!({"kind": "ignored", "len": data.len()})),
        }
    }

    /// Microphone samples (`[0x02] + PCM`): the agent's `MicState::push`.
    fn mic_in(&mut self, pcm: &[u8]) -> (Vec<Action>, Value) {
        let dropped = |reason: &str| {
            (
                vec![],
                json!({"kind": "mic_dropped", "reason": reason, "bytes": pcm.len()}),
            )
        };
        let Some(mic) = self.mic.as_mut().filter(|m| m.packet_size > 0) else {
            return dropped("not_open");
        };
        mic.pending.extend_from_slice(pcm);
        // a stalled uplink must not build a backlog (more than ~0.5 s): everything is dropped
        if mic.pending.len() > mic.packet_size * MIC_BACKLOG_PACKETS {
            mic.pending.clear();
            return dropped("backlog");
        }
        let mut packets = Vec::new();
        while mic.pending.len() >= mic.packet_size {
            mic.pending.drain(..mic.packet_size);
            packets.push(mic.packet_size);
        }
        (
            vec![],
            json!({
                "kind": "mic",
                "bytes": pcm.len(),
                "packets": packets,
                "pending": mic.pending.len(),
            }),
        )
    }

    /// The size the simulated server gives the session (it may differ from the one asked for).
    fn server_size(login: &Login) -> (u16, u16) {
        let (w, h) = (login.width, login.height);
        let (w, h) = if login.username == "capped" {
            // a host whose display driver caps the desktop at 1280x720
            (w.min(CAPPED_SIZE.0), h.min(CAPPED_SIZE.1))
        } else {
            (w, h)
        };
        adjust_display_size(u32::from(w), u32::from(h))
    }

    fn login(&mut self, data: &[u8]) -> (Vec<Action>, Value) {
        let Some(login) = parse_login(data) else {
            // what the agent does: not a login, so it is input for nobody
            return (
                vec![],
                json!({"kind": "rdp_login_rejected", "len": data.len()}),
            );
        };
        // the agent stops the session's capture loop when it accepts a login, before the host is
        // even asked, so before the login can fail (`start_rdp`)
        self.capture_running = false;
        let raw: Value = serde_json::from_slice(data).unwrap_or(Value::Null);
        let (sw, sh) = Self::server_size(&login);
        self.cap = (login.username == "capped").then_some(CAPPED_SIZE);
        let record = json!({
            "kind": "rdp_login",
            "username": login.username,
            "domain": login.domain,
            "password_sha256": hex::encode(Sha256::digest(login.password.as_bytes())),
            "password_len": login.password.len(),
            "req_width": raw.get("width"),
            "req_height": raw.get("height"),
            "width": login.width,
            "height": login.height,
            "server_width": sw,
            "server_height": sh,
        });
        let err = |message: &str| Self::status(&json!({"type": "rdp_error", "message": message}));
        let mut actions = Vec::new();
        // `mute`: the bridge never says anything (the agent always says `rdp_connecting` first,
        // so this is a hung or a too old bridge), the viewer's own deadline has to end it
        if login.username == "mute" {
            self.bridge_live = true;
            return (actions, record);
        }
        actions.push(Self::status(&json!({"type": "rdp_connecting"})));
        // the bridge task ends on every error below: the viewer may log in again
        if login.password == WRONG_PASSWORD || login.username == "baduser" {
            actions.push(err(
                "Login failed: the user name or password is incorrect (logon failure)",
            ));
            self.bridge_ended();
            return (actions, record);
        }
        match login.username.as_str() {
            "nlafail" => {
                actions.push(err(
                    "Login failed: CredSSP (Network Level Authentication) negotiation failed: \
                     the server rejected the credentials",
                ));
                self.bridge_ended();
                return (actions, record);
            }
            "hostoff" => {
                actions.push(err(
                    "Remote Desktop is disabled on this host (rdp_auto_enable = false)",
                ));
                self.bridge_ended();
                return (actions, record);
            }
            "timeout" => {
                actions.push(err("Timed out connecting to the Remote Desktop service"));
                self.bridge_ended();
                return (actions, record);
            }
            "stuck" => {
                self.bridge_live = true;
                return (actions, record);
            }
            "slowhost" => actions.push(Action::Sleep(Duration::from_millis(2500))),
            _ => {}
        }
        self.bridge_live = true;
        self.connected = Some((sw, sh));
        actions.push(Self::status(&json!({
            "type": "rdp_connected",
            "width": sw,
            "height": sh,
        })));
        actions.push(self.frame(sw, sh));
        if login.username == "dropper" {
            actions.push(Action::Sleep(Duration::from_millis(1500)));
            actions.push(err("Remote Desktop connection closed"));
            self.bridge_ended();
        }
        (actions, record)
    }

    fn resize(&mut self, v: &Value) -> (Vec<Action>, Value) {
        let w = v.get("width").and_then(Value::as_u64).unwrap_or(0);
        let h = v.get("height").and_then(Value::as_u64).unwrap_or(0);
        let mut record = json!({"kind": "resize", "req_width": w, "req_height": h});
        // the agent's guard: below 200 either way is ignored, the rest is clamped
        if w < 200 || h < 200 || self.connected.is_none() {
            record["applied"] = json!(false);
            return (vec![], record);
        }
        let (cw, ch) = clamp_size(w, h);
        let (cw, ch) = self
            .cap
            .map_or((cw, ch), |(mw, mh)| (cw.min(mw), ch.min(mh)));
        let (aw, ah) = adjust_display_size(u32::from(cw), u32::from(ch));
        // the server re-creates the desktop (and a frame follows) only when the size is another
        // one: the same size asked for again changes nothing
        let changed = self.connected != Some((aw, ah));
        record["applied"] = json!(true);
        record["changed"] = json!(changed);
        record["width"] = json!(aw);
        record["height"] = json!(ah);
        if !changed {
            return (vec![], record);
        }
        self.connected = Some((aw, ah));
        (vec![self.frame(aw, ah)], record)
    }

    /// One line from the test (`end`, `close`, `error <text>`, `status <json>`, `audio <ms> [rate [ch]]`,
    /// `mic-open [rate [ch [packet]]]`, `mic-close`, `frame [w h]`, `legacy-frame`, `raw <hex>`):
    /// what a real host does on its own timeline, on demand. Unknown lines do nothing.
    pub fn on_command(&mut self, line: &str) -> Vec<Action> {
        let line = line.trim();
        let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
        let nums: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|t| t.parse().ok())
            .collect();
        let num = |i: usize, default: u64| nums.get(i).copied().unwrap_or(default);
        match cmd {
            "end" => vec![Action::Stop],
            // the server closes the connection of a connected bridge: what the agent says
            // (`build_connection_closed`) and what it does next (`bridge_ended`)
            "close" if self.connected.is_some() => {
                self.bridge_ended();
                vec![Self::status(
                    &json!({"type": "rdp_error", "message": "Remote Desktop connection closed"}),
                )]
            }
            "error" => vec![Self::status(&json!({"type": "rdp_error", "message": rest}))],
            "status" => match serde_json::from_str::<Value>(rest) {
                Ok(v) => vec![Self::status(&v)],
                Err(_) => vec![],
            },
            "audio" => {
                let (ms, rate, ch) = (num(0, 200), num(1, 44_100) as u32, num(2, 2) as u8);
                // 20 ms packets, paced like the host's audio clock
                let per = (u64::from(rate) / 50) as usize;
                let mut out = Vec::new();
                for _ in 0..(ms / 20).max(1) {
                    out.push(Action::Send(audio_msg(
                        rate,
                        ch,
                        &tone_pcm(rate, ch, per, 440.0),
                    )));
                    out.push(Action::Sleep(Duration::from_millis(20)));
                }
                out
            }
            "mic-open" => {
                // the agent's `MicIn::open`: arms the sink, clears the pending bytes, says so
                let packet_size = num(2, 640);
                self.mic = Some(Mic {
                    packet_size: packet_size as usize,
                    pending: Vec::new(),
                });
                vec![Self::status(&json!({
                    "type": "mic_open",
                    "rate": num(0, 16_000),
                    "channels": num(1, 1),
                    "packet_size": packet_size,
                }))]
            }
            "mic-close" => {
                self.mic = None;
                vec![Self::status(&json!({"type": "mic_close"}))]
            }
            "frame" => {
                let (w, h) = match (self.connected, nums.as_slice()) {
                    (_, [w, h, ..]) => clamp_size(*w, *h),
                    (Some(size), _) => size,
                    (None, _) => (640, 480),
                };
                vec![self.frame(w, h)]
            }
            "legacy-frame" => {
                let jpeg = self.legacy_frame();
                vec![Action::Send(jpeg)]
            }
            "raw" => match hex::decode(rest.trim()) {
                Ok(bytes) => vec![Action::Send(bytes)],
                Err(_) => vec![],
            },
            _ => vec![],
        }
    }
}

/// Whether an input changes what the simulated desktop shows: a left click, a printable key,
/// Enter, Backspace, Delete or Tab do; modifiers, arrows, a right or middle click do not.
fn changes_scene(ty: &str, v: &Value) -> bool {
    match ty {
        "mousedown" => v.get("button").and_then(Value::as_u64).unwrap_or(0) == 0,
        "keydown" => {
            let key = v.get("key").and_then(Value::as_str).unwrap_or("");
            key.chars().count() == 1 || matches!(key, "Enter" | "Backspace" | "Delete" | "Tab")
        }
        _ => false,
    }
}

fn input_record(ty: &str, v: &Value) -> Value {
    let mut rec = json!({"kind": ty});
    if let (Some(obj), Some(src)) = (rec.as_object_mut(), v.as_object()) {
        for k in ["x", "y", "button", "dx", "dy", "key", "code"] {
            if let Some(val) = src.get(k) {
                obj.insert(k.to_owned(), val.clone());
            }
        }
    }
    rec
}

// ---------------------------------------------------------------------------
// The tests: what the simulator sends is what the viewer demultiplexes. `demux` below is the
// viewer's `onSocketMessage` (frontend/src/app/features/vnc/vnc.component.ts) and the agent's
// documented layout, written once more as a decoder.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// What the viewer does with an agent message.
    #[derive(Debug, PartialEq)]
    enum Viewer {
        Frame(Vec<u8>),
        Audio {
            rate: u32,
            channels: u8,
            pcm_len: usize,
        },
        Status(Value),
        /// first byte 0xFF: a raw JPEG of an old agent (the viewer drops it today, VEZHA-26 G4)
        Legacy,
        Unknown(u8),
    }

    fn demux(data: &[u8]) -> Viewer {
        match data[0] {
            TAG_FRAME => Viewer::Frame(data[1..].to_vec()),
            TAG_AUDIO => Viewer::Audio {
                rate: u32::from_le_bytes(data[1..5].try_into().unwrap()),
                channels: data[5],
                pcm_len: data.len() - 6,
            },
            TAG_STATUS => Viewer::Status(serde_json::from_slice(&data[1..]).unwrap()),
            0xFF => Viewer::Legacy,
            other => Viewer::Unknown(other),
        }
    }

    fn sent(actions: &[Action]) -> Vec<&Vec<u8>> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Send(b) => Some(b),
                _ => None,
            })
            .collect()
    }

    fn login_json(user: &str, pass: &str, w: u64, h: u64) -> Vec<u8> {
        json!({"type": "rdp_login", "username": user, "password": pass, "width": w, "height": h})
            .to_string()
            .into_bytes()
    }

    /// Size and a decode check without a codec: walks the marker segments, checks the entropy data
    /// has no unstuffed 0xFF and the stream ends with EOI. Returns (width, height).
    fn jpeg_dims(jpeg: &[u8]) -> (u16, u16) {
        assert_eq!(&jpeg[..2], &[0xFF, 0xD8], "SOI");
        assert_eq!(&jpeg[jpeg.len() - 2..], &[0xFF, 0xD9], "EOI");
        let mut i = 2;
        let mut dims = None;
        loop {
            assert_eq!(jpeg[i], 0xFF, "marker at {i}");
            let marker = jpeg[i + 1];
            let len = usize::from(u16::from_be_bytes([jpeg[i + 2], jpeg[i + 3]]));
            if marker == 0xC0 {
                dims = Some((
                    u16::from_be_bytes([jpeg[i + 7], jpeg[i + 8]]),
                    u16::from_be_bytes([jpeg[i + 5], jpeg[i + 6]]),
                ));
            }
            i += 2 + len;
            if marker == 0xDA {
                break;
            }
        }
        let entropy = &jpeg[i..jpeg.len() - 2];
        for (k, b) in entropy.iter().enumerate() {
            if *b == 0xFF {
                assert_eq!(entropy[k + 1], 0x00, "unstuffed 0xFF at {k}");
            }
        }
        dims.expect("SOF0")
    }

    /// Decodes the flat-block grayscale JPEG this file produces (DC-only, the tables above).
    /// An independent reading of the bitstream: it does not call the encoder's helpers.
    fn decode_levels(jpeg: &[u8]) -> Vec<Vec<u8>> {
        decode_components(jpeg, 1)
            .into_iter()
            .map(|row| row.into_iter().map(|block| block[0]).collect())
            .collect()
    }

    /// YCbCr (JFIF, full range) back to RGB, the way a decoder does it.
    fn ycc_to_rgb(ycc: &[u8]) -> [i32; 3] {
        let (y, cb, cr) = (
            f64::from(ycc[0]),
            f64::from(ycc[1]) - 128.0,
            f64::from(ycc[2]) - 128.0,
        );
        let q = |v: f64| v.round().clamp(0.0, 255.0) as i32;
        [
            q(y + 1.402 * cr),
            q(y - 0.344_136 * cb - 0.714_136 * cr),
            q(y + 1.772 * cb),
        ]
    }

    /// The colour JPEG of this file as RGB per 8x8 block, rows of blocks.
    fn decode_rgb(jpeg: &[u8]) -> Vec<Vec<[i32; 3]>> {
        decode_components(jpeg, 3)
            .into_iter()
            .map(|row| row.iter().map(|b| ycc_to_rgb(b)).collect())
            .collect()
    }

    fn near_rgb(got: [i32; 3], want: [u8; 3]) -> bool {
        got.iter()
            .zip(want)
            .all(|(g, w)| (g - i32::from(w)).abs() <= 3)
    }

    /// Rows of blocks of `ncomp` components each (the DC levels), read from the entropy data.
    fn decode_components(jpeg: &[u8], ncomp: usize) -> Vec<Vec<Vec<u8>>> {
        let (w, h) = jpeg_dims(jpeg);
        // the entropy data starts after the SOS segment (marker, then its length field)
        let sos = jpeg.windows(2).position(|p| p == [0xFF, 0xDA]).unwrap();
        let sos_len = usize::from(u16::from_be_bytes([jpeg[sos + 2], jpeg[sos + 3]]));
        assert_eq!(jpeg[sos + 4], ncomp as u8, "components in the scan");
        let data = &jpeg[sos + 2 + sos_len..jpeg.len() - 2];
        let mut bits: Vec<u8> = Vec::new();
        let mut k = 0;
        while k < data.len() {
            let b = data[k];
            for j in (0..8).rev() {
                bits.push((b >> j) & 1);
            }
            k += if b == 0xFF { 2 } else { 1 };
        }
        let take = |bits: &[u8], pos: &mut usize, n: usize| -> u32 {
            let mut v = 0;
            for _ in 0..n {
                v = (v << 1) | u32::from(bits[*pos]);
                *pos += 1;
            }
            v
        };
        let mut pos = 0;
        let mut prev = vec![0i32; ncomp];
        let mut rows = Vec::new();
        for _ in 0..h.div_ceil(8) {
            let mut row = Vec::new();
            for _ in 0..w.div_ceil(8) {
                let mut block = Vec::new();
                for p in prev.iter_mut() {
                    let cat = take(&bits, &mut pos, 4);
                    let diff = if cat == 0 {
                        0
                    } else {
                        let v = take(&bits, &mut pos, cat as usize) as i32;
                        if v < (1 << (cat - 1)) {
                            v - (1 << cat) + 1
                        } else {
                            v
                        }
                    };
                    assert_eq!(take(&bits, &mut pos, 2), 0, "end of block");
                    *p += diff;
                    block.push((*p + 128) as u8);
                }
                row.push(block);
            }
            rows.push(row);
        }
        assert!(bits.len() - pos < 8, "only the padding is left");
        assert!(bits[pos..].iter().all(|b| *b == 1), "padding is 1-bits");
        rows
    }

    #[test]
    fn jpeg_round_trips_through_an_independent_decoder() {
        for (w, h) in [(8, 8), (640, 480), (1000, 700), (13, 9)] {
            let jpeg = desktop_jpeg(w, h, 2, 0xA5C3);
            assert_eq!(jpeg_dims(&jpeg), (w, h));
            let rows = decode_rgb(&jpeg);
            assert_eq!(rows.len(), usize::from(h.div_ceil(8)));
            let bg = SCENE_RGB[2];
            for (by, row) in rows.iter().enumerate() {
                assert_eq!(row.len(), usize::from(w.div_ceil(8)));
                for (bx, got) in row.iter().enumerate() {
                    let want = if by == 0 && bx < 16 {
                        if (0xA5C3u32 >> bx) & 1 == 1 {
                            [255, 255, 255]
                        } else {
                            [0, 0, 0]
                        }
                    } else {
                        bg
                    };
                    // 8 columns of the seq row do not exist in a 13 px wide picture
                    assert!(
                        near_rgb(*got, want),
                        "block ({bx},{by}) of {w}x{h}: {got:?} vs {want:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn jpeg_handles_the_extreme_dc_jumps_and_ff_stuffing() {
        // 0 -> 255 -> 0 blocks: diffs of +-255 (category 8); some bit patterns hit 0xFF bytes
        let jpeg = jpeg_gray(64, 16, |bx, by| if (bx + by) % 2 == 0 { 0 } else { 255 });
        let rows = decode_levels(&jpeg);
        for (by, row) in rows.iter().enumerate() {
            for (bx, level) in row.iter().enumerate() {
                assert_eq!(*level, if (bx + by) % 2 == 0 { 0 } else { 255 });
            }
        }
        // pseudo-random levels (a fixed integer hash) make a long stream with every DC category in it; a
        // byte of ones shows up, so the 0xFF 0x00 stuffing is exercised, and it must decode back
        let level = |bx: u16, by: u16| {
            let mut x =
                u32::from(bx).wrapping_mul(0x9E37_79B1) ^ u32::from(by).wrapping_mul(0x85EB_CA6B);
            x ^= x >> 15;
            x = x.wrapping_mul(0x2C1B_3C6D);
            x ^= x >> 12;
            x as u8
        };
        let jpeg = jpeg_gray(2048, 256, level);
        let sos = jpeg.windows(2).position(|p| p == [0xFF, 0xDA]).unwrap();
        assert!(
            jpeg[sos + 10..jpeg.len() - 2]
                .windows(2)
                .any(|p| p == [0xFF, 0x00]),
            "no 0xFF byte in the stream: the stuffing path is untested"
        );
        let rows = decode_levels(&jpeg);
        for (by, row) in rows.iter().enumerate() {
            for (bx, got) in row.iter().enumerate() {
                assert_eq!(*got, level(bx as u16, by as u16), "block ({bx},{by})");
            }
        }
    }

    #[test]
    fn golden_small_jpeg_is_pinned() {
        // 8x8 at level 128: DC 0, category 0 (0000), end of block (00), padding 1s: 0000 00|11
        let jpeg = jpeg_gray(8, 8, |_, _| 128);
        let sos = jpeg.windows(2).position(|p| p == [0xFF, 0xDA]).unwrap();
        assert_eq!(&jpeg[sos + 10..], &[0x03, 0xFF, 0xD9]);
        assert_eq!(&jpeg[..4], &[0xFF, 0xD8, 0xFF, 0xDB]);
        // SOF0 carries height then width
        let sof = jpeg.windows(2).position(|p| p == [0xFF, 0xC0]).unwrap();
        assert_eq!(&jpeg[sof + 5..sof + 9], &[0, 8, 0, 8]);
    }

    #[test]
    fn parse_login_mirrors_the_agent() {
        let l = parse_login(
            br#"{"type":"rdp_login","username":" admin ","password":"p w","domain":"","width":99999,"height":10}"#,
        )
        .unwrap();
        assert_eq!(l.username, "admin");
        assert_eq!(l.password, "p w");
        assert_eq!(l.domain, None);
        assert_eq!((l.width, l.height), (4096, 480));
        let d =
            parse_login(br#"{"type":"rdp_login","username":"u","password":"","domain":" CORP "}"#)
                .unwrap();
        assert_eq!(d.domain.as_deref(), Some("CORP"));
        assert_eq!((d.width, d.height), (1280, 720));
        assert!(parse_login(br#"{"type":"rdp_login","username":"  ","password":"x"}"#).is_none());
        assert!(parse_login(br#"{"type":"resize"}"#).is_none());
        assert!(parse_login(b"not json").is_none());
        assert!(parse_login(br#"{"type":"rdp_login","username":"u"}"#).is_none());
        assert_eq!(clamp_size(1281, 721), (1280, 720));
    }

    /// QA (VEZHA-26 R3): mutating `w.clamp(640, 4096)` to `w.clamp(320, 4096)` survived the first
    /// version of the suite (only the height's lower bound and the upper bounds were pinned).
    #[test]
    fn clamp_bounds_are_pinned_on_both_axes() {
        // the agent's `clamp_size`: 640..=4096 wide, 480..=4096 high, both made even
        assert_eq!(clamp_size(0, 0), (640, 480));
        assert_eq!(clamp_size(10, 10), (640, 480));
        assert_eq!(clamp_size(639, 479), (640, 480));
        assert_eq!(clamp_size(641, 481), (640, 480));
        assert_eq!(clamp_size(642, 482), (642, 482));
        assert_eq!(clamp_size(4096, 4096), (4096, 4096));
        assert_eq!(clamp_size(4097, 4097), (4096, 4096));
        assert_eq!(clamp_size(u64::MAX, u64::MAX), (4096, 4096));
        // a resize between the 200 guard and the clamp is raised to the minimum, not ignored
        let mut s = SimSession::new(false);
        s.on_input(&login_json("alice", "x", 1280, 720));
        let (a, r) = s.on_input(br#"{"type":"resize","width":300,"height":250}"#);
        assert_eq!(
            (r["width"].as_u64(), r["height"].as_u64()),
            (Some(640), Some(480))
        );
        let Viewer::Frame(jpeg) = demux(sent(&a)[0]) else {
            panic!("frame")
        };
        assert_eq!(jpeg_dims(&jpeg), (640, 480));
        // exactly 200 passes the guard, 199 does not
        let (_, r) = s.on_input(br#"{"type":"resize","width":200,"height":200}"#);
        assert_eq!(r["applied"], true);
        let (_, r) = s.on_input(br#"{"type":"resize","width":199,"height":900}"#);
        assert_eq!(r["applied"], false);
        let (_, r) = s.on_input(br#"{"type":"resize","width":900,"height":199}"#);
        assert_eq!(r["applied"], false);
    }

    #[test]
    fn a_good_login_connects_and_draws_the_requested_size() {
        let mut s = SimSession::new(false);
        let (actions, record) = s.on_input(&login_json("alice", "secret", 1281, 721));
        let msgs: Vec<Viewer> = sent(&actions).iter().map(|b| demux(b)).collect();
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0], Viewer::Status(json!({"type": "rdp_connecting"})));
        assert_eq!(
            msgs[1],
            Viewer::Status(json!({"type": "rdp_connected", "width": 1280, "height": 720}))
        );
        let Viewer::Frame(jpeg) = &msgs[2] else {
            panic!("frame expected: {:?}", msgs[2])
        };
        assert_eq!(jpeg_dims(jpeg), (1280, 720));
        assert!(s.is_connected());
        // the record carries a hash and a length, never the password
        assert_eq!(record["username"], "alice");
        assert_eq!(record["password_len"], 6);
        assert_eq!(record["req_width"], 1281);
        assert_eq!(record["width"], 1280);
        assert!(!record.to_string().contains("secret"));
        assert_eq!(
            record["password_sha256"],
            "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b"
        );
    }

    #[test]
    fn failing_logins_say_why_and_stay_disconnected() {
        let cases = [
            (
                "baduser",
                "x",
                "Login failed: the user name or password is incorrect",
            ),
            (
                "alice",
                WRONG_PASSWORD,
                "Login failed: the user name or password is incorrect",
            ),
            (
                "nlafail",
                "x",
                "Login failed: CredSSP (Network Level Authentication)",
            ),
            ("hostoff", "x", "Remote Desktop is disabled on this host"),
            (
                "timeout",
                "x",
                "Timed out connecting to the Remote Desktop service",
            ),
        ];
        for (user, pass, text) in cases {
            let mut s = SimSession::new(false);
            let (actions, _) = s.on_input(&login_json(user, pass, 1280, 720));
            let msgs: Vec<Viewer> = sent(&actions).iter().map(|b| demux(b)).collect();
            assert_eq!(msgs.len(), 2, "{user}");
            let Viewer::Status(v) = &msgs[1] else {
                panic!("status expected")
            };
            assert_eq!(v["type"], "rdp_error", "{user}");
            assert!(
                v["message"].as_str().unwrap().starts_with(text),
                "{user}: {v}"
            );
            assert!(!s.is_connected(), "{user}");
        }
    }

    #[test]
    fn slowhost_waits_and_dropper_drops() {
        let mut s = SimSession::new(false);
        let (a, _) = s.on_input(&login_json("slowhost", "x", 1280, 720));
        assert!(matches!(a[1], Action::Sleep(d) if d == Duration::from_millis(2500)));
        let mut s = SimSession::new(false);
        let (a, _) = s.on_input(&login_json("dropper", "x", 1280, 720));
        assert!(a.iter().any(|x| matches!(x, Action::Sleep(_))));
        let Some(Action::Send(last)) = a.last() else {
            panic!()
        };
        assert_eq!(
            demux(last),
            Viewer::Status(
                json!({"type": "rdp_error", "message": "Remote Desktop connection closed"})
            )
        );
        assert!(!s.is_connected());
    }

    #[test]
    fn resize_follows_the_agent_guard_and_redraws() {
        let mut s = SimSession::new(false);
        // not connected yet: nothing
        let (a, r) = s.on_input(br#"{"type":"resize","width":1000,"height":700}"#);
        assert!(a.is_empty());
        assert_eq!(r["applied"], false);
        s.on_input(&login_json("alice", "x", 1280, 720));
        let (a, r) = s.on_input(br#"{"type":"resize","width":1001,"height":701}"#);
        assert_eq!(
            (r["width"].as_u64(), r["height"].as_u64()),
            (Some(1000), Some(700))
        );
        let Viewer::Frame(jpeg) = demux(sent(&a)[0]) else {
            panic!("frame")
        };
        assert_eq!(jpeg_dims(&jpeg), (1000, 700));
        // below 200 either way: ignored, the desktop keeps its size
        let (a, r) = s.on_input(br#"{"type":"resize","width":150,"height":700}"#);
        assert!(a.is_empty());
        assert_eq!(r["applied"], false);
        // huge: clamped to 4096
        let (_, r) = s.on_input(br#"{"type":"resize","width":9000,"height":9000}"#);
        assert_eq!(
            (r["width"].as_u64(), r["height"].as_u64()),
            (Some(4096), Some(4096))
        );
    }

    #[test]
    fn typing_changes_the_picture_and_everything_is_recorded() {
        let mut s = SimSession::new(false);
        s.on_input(&login_json("alice", "x", 800, 600));
        let (a, r) = s.on_input(br#"{"type":"keydown","key":"a","code":"KeyA"}"#);
        assert_eq!(r["code"], "KeyA");
        assert_eq!(r["repaint"], true);
        // the key marks the desktop dirty; the frame leaves with the next tick, not with the key
        assert!(a.is_empty());
        let a = s.on_tick(Duration::from_millis(500));
        let Viewer::Frame(jpeg) = demux(sent(&a)[0]) else {
            panic!("frame")
        };
        // seq 1 (the login frame was 0), scene 1
        let rows = decode_rgb(&jpeg);
        assert!(near_rgb(rows[5][5], SCENE_RGB[1]), "{:?}", rows[5][5]);
        assert!(near_rgb(rows[0][0], [255, 255, 255]));
        assert!(near_rgb(rows[0][1], [0, 0, 0]));
        for (msg, kind) in [
            (&br#"{"type":"mousemove","x":3,"y":4}"#[..], "mousemove"),
            (br#"{"type":"mouseup","x":3,"y":4,"button":0}"#, "mouseup"),
            (br#"{"type":"keyup","key":"a","code":"KeyA"}"#, "keyup"),
            (br#"{"type":"wheel","x":1,"y":2,"dx":0,"dy":53}"#, "wheel"),
            (br#"{"type":"ctrl_alt_del"}"#, "ctrl_alt_del"),
        ] {
            let (a, r) = s.on_input(msg);
            assert!(a.is_empty(), "{kind}");
            assert_eq!(r["kind"], kind);
        }
        let (_, r) = s.on_input(br#"{"type":"mousemove","x":3,"y":4}"#);
        assert_eq!((r["x"].as_i64(), r["y"].as_i64()), (Some(3), Some(4)));
    }

    #[test]
    fn mic_keepalive_and_junk_are_recorded_not_answered() {
        let mut s = SimSession::new(false);
        let (a, r) = s.on_input(&[]);
        assert!(a.is_empty());
        assert_eq!(r["kind"], "keepalive");
        let mut pcm = vec![TAG_AUDIO];
        pcm.extend_from_slice(&[0u8; 640]);
        // the agent has not asked for the microphone yet: the samples are dropped
        let (a, r) = s.on_input(&pcm);
        assert!(a.is_empty());
        assert_eq!(
            (
                r["kind"].as_str(),
                r["reason"].as_str(),
                r["bytes"].as_u64()
            ),
            (Some("mic_dropped"), Some("not_open"), Some(640))
        );
        s.on_command("mic-open 16000 1 640");
        let (a, r) = s.on_input(&pcm);
        assert!(a.is_empty());
        assert_eq!(
            (r["kind"].as_str(), r["bytes"].as_u64()),
            (Some("mic"), Some(640))
        );
        assert_eq!(r["packets"], json!([640]));
        let (_, r) = s.on_input(b"\x01\x02 not json");
        assert_eq!(r["kind"], "ignored");
        let (_, r) = s.on_input(br#"{"type":"nope"}"#);
        assert_eq!(r["kind"], "ignored");
        let (_, r) = s.on_input(br#"{"type":"rdp_login","username":"","password":"x"}"#);
        assert_eq!(r["kind"], "rdp_login_rejected");
    }

    #[test]
    fn commands_produce_the_documented_frames() {
        let mut s = SimSession::new(false);
        s.on_input(&login_json("alice", "x", 800, 600));
        assert_eq!(s.on_command("end"), vec![Action::Stop]);
        let a = s.on_command("error the host went away");
        assert_eq!(
            demux(sent(&a)[0]),
            Viewer::Status(json!({"type": "rdp_error", "message": "the host went away"}))
        );
        let a = s.on_command(r#"status {"type":"mic_close"}"#);
        assert_eq!(
            demux(sent(&a)[0]),
            Viewer::Status(json!({"type": "mic_close"}))
        );
        assert!(s.on_command("status {broken").is_empty());
        let a = s.on_command("mic-open 16000 1 640");
        assert_eq!(
            demux(sent(&a)[0]),
            Viewer::Status(
                json!({"type": "mic_open", "rate": 16000, "channels": 1, "packet_size": 640})
            )
        );
        let a = s.on_command("audio 100 48000 2");
        let packets = sent(&a);
        assert_eq!(packets.len(), 5, "100 ms is five 20 ms packets");
        assert_eq!(
            demux(packets[0]),
            Viewer::Audio {
                rate: 48000,
                channels: 2,
                pcm_len: 960 * 2 * 2
            }
        );
        let a = s.on_command("frame 1500 900");
        let Viewer::Frame(jpeg) = demux(sent(&a)[0]) else {
            panic!("frame")
        };
        assert_eq!(jpeg_dims(&jpeg), (1500, 900));
        let a = s.on_command("legacy-frame");
        assert_eq!(demux(sent(&a)[0]), Viewer::Legacy);
        let a = s.on_command("raw 7f00ff");
        assert_eq!(demux(sent(&a)[0]), Viewer::Unknown(0x7f));
        assert!(s.on_command("raw zz").is_empty());
        assert!(s.on_command("bogus").is_empty());
    }

    #[test]
    fn a_legacy_agent_sends_raw_frames_and_ignores_the_login() {
        let mut s = SimSession::new(true);
        let frame = s.legacy_frame();
        assert_eq!(frame[0], 0xFF, "no tag: the first byte is the JPEG marker");
        assert_eq!(jpeg_dims(&frame), LEGACY_SIZE);
        let (a, r) = s.on_input(&login_json("alice", "x", 1280, 720));
        assert!(
            a.is_empty(),
            "the login gets no answer, not even rdp_connecting"
        );
        assert_eq!(r["kind"], "ignored_by_legacy");
        assert!(!s.is_connected());
        // and a second frame differs in its sequence bits
        assert_ne!(frame, s.legacy_frame());
    }

    #[test]
    fn the_wire_bytes_are_pinned_as_literals() {
        // the tags are the contract with the viewer (vnc.component.ts TAG_*) and the agent
        // (rdp.rs): written out here so a changed constant cannot agree with itself
        assert_eq!((TAG_FRAME, TAG_AUDIO, TAG_STATUS), (0x01, 0x02, 0x03));
        assert_eq!(frame_msg(&[0xFF, 0xD8]), vec![0x01, 0xFF, 0xD8]);
        // 44100 = 0x0000AC44 little-endian, then the channel count, then the PCM
        assert_eq!(
            audio_msg(44_100, 2, &[7, 8]),
            vec![0x02, 0x44, 0xAC, 0x00, 0x00, 0x02, 7, 8]
        );
        assert_eq!(
            status_msg(&json!({"type": "rdp_connecting"})),
            [&[0x03u8][..], br#"{"type":"rdp_connecting"}"#].concat()
        );
        // the microphone packet the viewer sends is `[0x02] + PCM`: a message starting with 0x02
        // is audio, and nothing else the viewer sends starts with it (JSON starts with `{`)
        let mut s = SimSession::new(false);
        // (dropped before `mic_open`, but still read as audio, not as JSON)
        let (_, r) = s.on_input(&[0x02, 1, 2, 3, 4]);
        assert_eq!(r["kind"], "mic_dropped");
        s.on_command("mic-open 16000 1 4");
        let (_, r) = s.on_input(&[0x02, 1, 2, 3, 4]);
        assert_eq!(r["kind"], "mic");
    }

    fn status_of(actions: &[Action]) -> Vec<Value> {
        sent(actions)
            .iter()
            .filter_map(|b| match demux(b) {
                Viewer::Status(v) => Some(v),
                _ => None,
            })
            .collect()
    }

    fn frame_dims_of(actions: &[Action]) -> Vec<(u16, u16)> {
        sent(actions)
            .iter()
            .filter_map(|b| match demux(b) {
                Viewer::Frame(j) => Some(jpeg_dims(&j)),
                _ => None,
            })
            .collect()
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn adjust_display_size_is_pinned_like_ironrdp() {
        // each side clamped to 200..=8192, the width made even, the height left alone
        assert_eq!(adjust_display_size(301, 301), (300, 301));
        assert_eq!(adjust_display_size(100, 100), (200, 200));
        assert_eq!(adjust_display_size(9000, 9001), (8192, 8192));
        assert_eq!(adjust_display_size(1280, 720), (1280, 720));
        assert_eq!(adjust_display_size(1281, 721), (1280, 721));
    }

    #[test]
    fn resize_is_answered_only_when_the_adjusted_size_changes() {
        let mut s = SimSession::new(false);
        s.on_input(&login_json("alice", "x", 1280, 720));
        // 1281x721 clamps to 1280x720: the desktop already has that size, no frame
        let (a, r) = s.on_input(br#"{"type":"resize","width":1281,"height":721}"#);
        assert!(
            a.is_empty(),
            "same adjusted size: no re-activation, no frame"
        );
        assert_eq!(
            (r["applied"].as_bool(), r["changed"].as_bool()),
            (Some(true), Some(false))
        );
        // the very same size again
        let (a, _) = s.on_input(br#"{"type":"resize","width":1280,"height":720}"#);
        assert!(a.is_empty());
        // another size: one frame of that size
        let (a, r) = s.on_input(br#"{"type":"resize","width":1000,"height":700}"#);
        assert_eq!(frame_dims_of(&a), vec![(1000, 700)]);
        assert_eq!(r["changed"], true);
        // asked again (and odd): the same adjusted size, silent
        let (a, _) = s.on_input(br#"{"type":"resize","width":1001,"height":700}"#);
        assert!(a.is_empty());
        // the clamped size is the unit, not the requested one: 9000 and 5000 both mean 4096
        let (a, _) = s.on_input(br#"{"type":"resize","width":9000,"height":9000}"#);
        assert_eq!(frame_dims_of(&a), vec![(4096, 4096)]);
        let (a, _) = s.on_input(br#"{"type":"resize","width":5000,"height":4097}"#);
        assert!(a.is_empty());
    }

    #[test]
    fn a_second_login_on_a_live_bridge_is_ignored() {
        let mut s = SimSession::new(false);
        let (a, _) = s.on_input(&login_json("alice", "x", 1280, 720));
        assert_eq!(a.len(), 3);
        assert!(s.is_bridge_live());
        // another user, another size: nothing happens, and the log says it was ignored
        let (a, r) = s.on_input(&login_json("bob", "y", 800, 600));
        assert!(a.is_empty(), "no answer, no second connection");
        assert_eq!(r["kind"], "rdp_login_ignored");
        assert_eq!(r["reason"], "bridge_live");
        assert!(
            !r.to_string().contains("bob"),
            "the ignored login is not even parsed"
        );
        assert!(s.is_connected());
        let (a, _) = s.on_input(br#"{"type":"resize","width":1280,"height":720}"#);
        assert!(
            a.is_empty(),
            "the desktop is still the first login's 1280x720"
        );
        // a login that failed ended the bridge: the next one is a real login again
        for (user, pass) in [
            ("baduser", "x"),
            ("nlafail", "x"),
            ("hostoff", "x"),
            ("timeout", "x"),
            ("alice", WRONG_PASSWORD),
        ] {
            let mut s = SimSession::new(false);
            s.on_input(&login_json(user, pass, 1280, 720));
            assert!(
                !s.is_bridge_live(),
                "{user}: the bridge ended with the error"
            );
            let (a, r) = s.on_input(&login_json("alice", "good", 1280, 720));
            assert_eq!(r["kind"], "rdp_login", "{user}");
            assert_eq!(a.len(), 3, "{user}: connects");
        }
        // a drop after connect ends the bridge too; a hung login does not
        let mut d = SimSession::new(false);
        d.on_input(&login_json("dropper", "x", 1280, 720));
        assert!(!d.is_bridge_live());
        for user in ["mute", "stuck", "slowhost"] {
            let mut h = SimSession::new(false);
            h.on_input(&login_json(user, "x", 1280, 720));
            assert!(h.is_bridge_live(), "{user}");
            let (a, r) = h.on_input(&login_json("alice", "x", 1280, 720));
            assert!(a.is_empty(), "{user}");
            assert_eq!(r["kind"], "rdp_login_ignored", "{user}");
        }
    }

    #[test]
    fn mute_says_nothing_and_stuck_only_says_connecting() {
        let mut s = SimSession::new(false);
        let (a, r) = s.on_input(&login_json("mute", "x", 1280, 720));
        assert!(a.is_empty(), "not even rdp_connecting");
        assert_eq!(r["kind"], "rdp_login");
        assert!(!s.is_connected());
        let mut s = SimSession::new(false);
        let (a, _) = s.on_input(&login_json("stuck", "x", 1280, 720));
        assert_eq!(status_of(&a), vec![json!({"type": "rdp_connecting"})]);
        assert_eq!(a.len(), 1);
        assert!(!s.is_connected());
        assert!(s.on_tick(ms(10_000)).is_empty(), "and nothing later");
    }

    #[test]
    fn the_microphone_is_gated_rechunked_and_bounded_like_the_agent() {
        let push = |s: &mut SimSession, n: usize| {
            let mut m = vec![TAG_AUDIO];
            m.extend(std::iter::repeat_n(7u8, n));
            s.on_input(&m).1
        };
        let mut s = SimSession::new(false);
        s.on_input(&login_json("alice", "x", 800, 600));
        // before mic_open: dropped, and logged as dropped (not as a microphone packet)
        let r = push(&mut s, 640);
        assert_eq!(
            (r["kind"].as_str(), r["reason"].as_str()),
            (Some("mic_dropped"), Some("not_open"))
        );
        // packet size 8: 14 bytes make one packet, 6 stay; 14 more make two, 4 stay
        s.on_command("mic-open 16000 1 8");
        let r = push(&mut s, 14);
        assert_eq!(
            (r["packets"].clone(), r["pending"].as_u64()),
            (json!([8]), Some(6))
        );
        let r = push(&mut s, 14);
        assert_eq!(
            (r["packets"].clone(), r["pending"].as_u64()),
            (json!([8, 8]), Some(4))
        );
        // exactly 16 packets pending-worth is allowed (128 bytes on top of 4: 132 > 128 drops)
        let r = push(&mut s, 128);
        assert_eq!(
            (r["kind"].as_str(), r["reason"].as_str()),
            (Some("mic_dropped"), Some("backlog"))
        );
        // the drop cleared the backlog: the next bytes start from nothing
        let r = push(&mut s, 8);
        assert_eq!(
            (r["packets"].clone(), r["pending"].as_u64()),
            (json!([8]), Some(0))
        );
        let r = push(&mut s, 128);
        assert_eq!(
            r["packets"].as_array().map(Vec::len),
            Some(16),
            "128 bytes = 16 packets is not over the bound"
        );
        // mic_open clears what was pending
        push(&mut s, 5);
        s.on_command("mic-open 16000 1 8");
        let r = push(&mut s, 3);
        assert_eq!(
            (r["packets"].clone(), r["pending"].as_u64()),
            (json!([]), Some(3))
        );
        // a packet size of 0 never delivers (the agent returns early)
        s.on_command("mic-open 16000 1 0");
        let r = push(&mut s, 64);
        assert_eq!(r["kind"], "mic_dropped");
        // mic_close disarms it
        s.on_command("mic-open 16000 1 8");
        s.on_command("mic-close");
        let r = push(&mut s, 64);
        assert_eq!(
            (r["kind"].as_str(), r["reason"].as_str()),
            (Some("mic_dropped"), Some("not_open"))
        );
    }

    #[test]
    fn input_repaints_only_when_the_scene_changes_and_at_the_fps_rate() {
        // 10 fps: one frame per 100 ms at most
        let mut s = SimSession::new(false);
        s.on_input(&login_json("alice", "x", 800, 600)); // the login frame, seq 0, clock 0
        let click = br#"{"type":"mousedown","x":5,"y":5,"button":0}"#;
        let (a, r) = s.on_input(click);
        assert!(a.is_empty(), "the frame does not leave with the click");
        assert_eq!(r["repaint"], true);
        assert!(
            s.on_tick(ms(60)).is_empty(),
            "inside the 100 ms of the login frame"
        );
        let a = s.on_tick(ms(100));
        assert_eq!(frame_dims_of(&a), vec![(800, 600)]);
        assert!(s.on_tick(ms(120)).is_empty(), "clean: nothing to send");
        // inputs that do not change what a desktop shows: no repaint, ever
        for (msg, kind) in [
            (
                &br#"{"type":"mousedown","x":5,"y":5,"button":2}"#[..],
                "right click",
            ),
            (
                br#"{"type":"keydown","key":"Shift","code":"ShiftLeft"}"#,
                "modifier",
            ),
            (
                br#"{"type":"keydown","key":"ArrowLeft","code":"ArrowLeft"}"#,
                "arrow",
            ),
            (br#"{"type":"keyup","key":"a","code":"KeyA"}"#, "key up"),
            (br#"{"type":"mouseup","x":5,"y":5,"button":0}"#, "mouse up"),
            (br#"{"type":"mousemove","x":9,"y":9}"#, "move"),
            (br#"{"type":"wheel","x":9,"y":9,"dx":0,"dy":120}"#, "wheel"),
            (br#"{"type":"ctrl_alt_del"}"#, "ctrl alt del"),
        ] {
            let (a, _) = s.on_input(msg);
            assert!(a.is_empty(), "{kind}");
            assert!(s.on_tick(ms(10_000)).is_empty(), "{kind}: no frame");
        }
        // keys that do: printable, Enter, Backspace, Delete, Tab, each one a repaint
        for (i, key) in ["a", "Enter", "Backspace", "Delete", "Tab"]
            .iter()
            .enumerate()
        {
            let msg = format!(r#"{{"type":"keydown","key":"{key}","code":"X"}}"#);
            let (_, r) = s.on_input(msg.as_bytes());
            assert_eq!(r["repaint"], true, "{key}");
            assert_eq!(
                s.on_tick(ms(20_000 + 1000 * i as u64)).len(),
                1,
                "{key}: one frame"
            );
        }
        // two changes inside one interval coalesce into one frame that carries the latest scene
        let t = 30_000;
        assert!(s.on_tick(ms(t)).is_empty());
        s.on_input(br#"{"type":"keydown","key":"a","code":"KeyA"}"#);
        s.on_input(br#"{"type":"keydown","key":"b","code":"KeyB"}"#);
        let a = s.on_tick(ms(t + 20));
        assert_eq!(a.len(), 1, "one frame for two changes");
        assert!(s.on_tick(ms(t + 40)).is_empty());
        // a slower frame rate stretches the interval: 2 fps = 500 ms
        let mut slow = SimSession::new(false).with_fps(2);
        slow.on_input(&login_json("alice", "x", 800, 600));
        slow.on_input(click);
        assert!(slow.on_tick(ms(400)).is_empty());
        assert_eq!(slow.on_tick(ms(500)).len(), 1);
        // not connected, or an old agent: ticks never send
        let mut off = SimSession::new(false);
        assert!(off.on_tick(ms(1000)).is_empty());
        let mut old = SimSession::new(true);
        assert!(old.on_tick(ms(1000)).is_empty());
        // a typed key before the login changes nothing at all
        let (_, r) = off.on_input(click);
        assert_eq!(r["kind"], "mousedown");
        assert!(r.get("repaint").is_none());
    }

    #[test]
    fn a_frame_sent_at_once_carries_the_scene_so_nothing_stays_dirty() {
        let mut s = SimSession::new(false);
        s.on_input(&login_json("alice", "x", 800, 600));
        s.on_input(br#"{"type":"keydown","key":"a","code":"KeyA"}"#);
        // a resize before the tick: its frame already shows scene 1, the tick adds nothing
        let (a, _) = s.on_input(br#"{"type":"resize","width":900,"height":600}"#);
        let Viewer::Frame(jpeg) = demux(sent(&a)[0]) else {
            panic!("frame")
        };
        assert!(near_rgb(decode_rgb(&jpeg)[5][5], SCENE_RGB[1]));
        assert!(s.on_tick(ms(10_000)).is_empty());
    }

    #[test]
    fn the_picture_is_colour_not_gray() {
        let jpeg = desktop_jpeg(64, 32, 1, 0);
        assert_eq!(&jpeg[2..4], &[0xFF, 0xE0], "JFIF header first");
        assert_eq!(&jpeg[6..11], b"JFIF\0");
        let sof = jpeg.windows(2).position(|p| p == [0xFF, 0xC0]).unwrap();
        assert_eq!(jpeg[sof + 9], 3, "three components in the frame header");
        let rows = decode_rgb(&jpeg);
        for scene in 0..4u8 {
            let rows = decode_rgb(&desktop_jpeg(64, 32, scene, 0));
            let px = rows[2][3];
            assert!(
                near_rgb(px, SCENE_RGB[usize::from(scene)]),
                "scene {scene}: {px:?}"
            );
            assert!(
                px[0] != px[1] && px[1] != px[2],
                "scene {scene} is not a gray: {px:?}"
            );
        }
        // the red channel carries the scene as it did when the frame was gray
        let reds: Vec<u8> = SCENE_RGB.iter().map(|c| c[0]).collect();
        assert_eq!(reds, vec![60, 110, 160, 210]);
        assert!(near_rgb(rows[2][3], [110, 160, 80]));
        // the conversion matches the JFIF matrix: pure red, green, blue
        assert_eq!(rgb_to_ycbcr([255, 0, 0]), [76, 85, 255]);
        assert_eq!(rgb_to_ycbcr([0, 255, 0]), [150, 44, 21]);
        assert_eq!(rgb_to_ycbcr([0, 0, 255]), [29, 255, 107]);
        assert_eq!(rgb_to_ycbcr([128, 128, 128]), [128, 128, 128]);
    }

    #[test]
    fn rdp_connected_carries_the_size_the_server_chose() {
        // an ordinary host gives what was asked, made even by the clamp
        let mut s = SimSession::new(false);
        let (a, r) = s.on_input(&login_json("alice", "x", 1921, 1081));
        assert_eq!(
            status_of(&a)[1],
            json!({"type": "rdp_connected", "width": 1920, "height": 1080})
        );
        assert_eq!(frame_dims_of(&a), vec![(1920, 1080)]);
        assert_eq!(
            (r["server_width"].as_u64(), r["server_height"].as_u64()),
            (Some(1920), Some(1080))
        );
        // a capped host gives less than was asked: the message AND the frame say so
        let mut s = SimSession::new(false);
        let (a, r) = s.on_input(&login_json("capped", "x", 1920, 1080));
        assert_eq!(
            status_of(&a)[1],
            json!({"type": "rdp_connected", "width": 1280, "height": 720})
        );
        assert_eq!(frame_dims_of(&a), vec![(1280, 720)]);
        assert_eq!(
            (
                r["req_width"].as_u64(),
                r["width"].as_u64(),
                r["server_width"].as_u64()
            ),
            (Some(1920), Some(1920), Some(1280))
        );
        // asked for less than the cap: the cap does not enlarge it
        let mut s = SimSession::new(false);
        let (a, _) = s.on_input(&login_json("capped", "x", 800, 600));
        assert_eq!(frame_dims_of(&a), vec![(800, 600)]);
        // the resize guard compares with the server's size, not the requested one
        let mut s = SimSession::new(false);
        s.on_input(&login_json("capped", "x", 1920, 1080));
        let (a, _) = s.on_input(br#"{"type":"resize","width":1280,"height":720}"#);
        assert!(a.is_empty(), "already 1280x720");
        // the cap holds for every resize, not just the login: a bigger window changes nothing...
        let (a, r) = s.on_input(br#"{"type":"resize","width":1600,"height":900}"#);
        assert!(a.is_empty(), "the host still gives 1280x720");
        assert_eq!(
            (r["width"].as_u64(), r["height"].as_u64()),
            (Some(1280), Some(720))
        );
        // ...a smaller one is honoured, and growing back stops at the cap again
        let (a, _) = s.on_input(br#"{"type":"resize","width":1000,"height":600}"#);
        assert_eq!(frame_dims_of(&a), vec![(1000, 600)]);
        let (a, _) = s.on_input(br#"{"type":"resize","width":1900,"height":1000}"#);
        assert_eq!(frame_dims_of(&a), vec![(1280, 720)]);
        // an ordinary host has no cap
        let mut s = SimSession::new(false);
        s.on_input(&login_json("alice", "x", 1920, 1080));
        let (a, _) = s.on_input(br#"{"type":"resize","width":1600,"height":900}"#);
        assert_eq!(frame_dims_of(&a), vec![(1600, 900)]);
    }

    // ----- VEZHA-26 E-VIEW: the capability hello and the agent of a user session ---------------

    const PROBE: &[u8] = br#"{"type":"vnc_probe","v":1}"#;

    #[test]
    fn the_service_answers_the_probe_with_capture_none() {
        let mut s = SimSession::new(false);
        let (a, r) = s.on_input(PROBE);
        assert_eq!(r["kind"], "probe");
        assert_eq!(r["answered"], true);
        let hellos = status_of(&a);
        assert_eq!(
            hellos,
            vec![json!({
                "type": "vnc_hello", "v": 1, "capture": "none", "rdp_bridge": "available",
                "agent_version": "mock-sim", "os": "windows",
            })]
        );
        // a status frame: tag 0x03, never a raw JPEG
        assert_eq!(sent(&a)[0][0], TAG_STATUS);
        assert!(!s.captures(), "a service has no capture loop");
    }

    #[test]
    fn the_agent_of_a_user_session_answers_with_capture_legacy_and_streams_until_a_login() {
        let mut s = SimSession::new(false).with_interactive(true);
        let (a, _) = s.on_input(PROBE);
        assert_eq!(status_of(&a)[0]["capture"], "legacy");
        assert_eq!(status_of(&a)[0]["rdp_bridge"], "available");
        assert!(s.captures());
        let frame = s.legacy_frame();
        assert_eq!(frame[0], 0xFF, "raw frames, as the capture loop sends");
        assert_eq!(jpeg_dims(&frame), LEGACY_SIZE);
        // a login moves the session to the bridge: the capture loop stops, as `start_rdp` cancels it
        let (a, _) = s.on_input(&login_json("alice", "x", 1280, 720));
        assert_eq!(status_of(&a)[0]["type"], "rdp_connecting");
        assert!(s.is_connected());
        assert!(!s.captures(), "the bridge took over: no more raw frames");
        // the probe is still answered while the bridge runs
        let (a, _) = s.on_input(PROBE);
        assert_eq!(status_of(&a).len(), 1);
    }

    #[test]
    fn a_bridge_agent_from_before_the_hello_never_answers_the_probe() {
        for interactive in [false, true] {
            let mut s = SimSession::new(false)
                .with_interactive(interactive)
                .with_hello(false);
            let (a, r) = s.on_input(PROBE);
            assert!(a.is_empty(), "interactive={interactive}");
            assert_eq!(r["answered"], false);
            assert!(s.hello_msg().is_none());
        }
        // but it still has the bridge: the login works
        let mut s = SimSession::new(false).with_hello(false);
        let (a, _) = s.on_input(&login_json("alice", "x", 1280, 720));
        assert_eq!(status_of(&a)[0]["type"], "rdp_connecting");
    }

    #[test]
    fn an_agent_from_before_the_bridge_ignores_the_probe_like_every_input() {
        let mut s = SimSession::new(true);
        let (a, r) = s.on_input(PROBE);
        assert!(a.is_empty());
        assert_eq!(r["kind"], "ignored_by_legacy");
        assert!(s.hello_msg().is_none());
        assert!(s.captures());
    }

    #[test]
    fn the_black_capture_is_black_and_the_default_is_not() {
        let mut black = SimSession::new(false)
            .with_interactive(true)
            .with_black(true);
        let mut normal = SimSession::new(false).with_interactive(true);
        let (b, n) = (black.legacy_frame(), normal.legacy_frame());
        assert_eq!(b[0], 0xFF);
        assert_eq!(jpeg_dims(&b), LEGACY_SIZE);
        let all_black = |jpeg: &[u8]| {
            decode_rgb(jpeg)
                .iter()
                .flatten()
                .all(|px| px.iter().all(|c| *c <= 3))
        };
        assert!(all_black(&b));
        assert!(!all_black(&n));
    }

    #[test]
    fn the_probe_wire_is_pinned_as_literals() {
        assert_eq!(PROBE_TYPE, "vnc_probe");
        assert_eq!(HELLO_TYPE, "vnc_hello");
        let hello = SimSession::new(false)
            .with_interactive(true)
            .hello_msg()
            .unwrap();
        assert_eq!(hello[0], 0x03);
        // (parsed: the key order is not part of the contract)
        let wire: Value = serde_json::from_slice(&hello[1..]).unwrap();
        let literal: Value = serde_json::from_str(
            r#"{"type":"vnc_hello","v":1,"capture":"legacy","rdp_bridge":"available","agent_version":"mock-sim","os":"windows"}"#,
        )
        .unwrap();
        assert_eq!(wire, literal);
    }

    // ----- VEZHA-26 E-VIEW-2 (QA F3, F6): the capture loop around a bridge, as the agent does it -----

    /// The table the agent's tests follow too (`agent/src/vnc/bridge_resume_tests.rs`): one file,
    /// two readers, so the simulator cannot say something the agent does not do.
    const LIFECYCLE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../agent/tests/fixtures/rdp_inband/bridge_lifecycle.json"
    ));

    fn session_of(screen: bool) -> SimSession {
        SimSession::new(false).with_interactive(screen)
    }

    #[test]
    fn the_simulator_follows_the_agents_lifecycle_table() {
        let table: Value = serde_json::from_str(LIFECYCLE).expect("the lifecycle table");
        let cases = table["cases"].as_array().expect("cases");
        assert!(cases.len() >= 4, "the four rows of the table");
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let screen = match case["machine"].as_str().unwrap() {
                "screen" => true,
                "none" => false,
                other => panic!("unknown machine {other}"),
            };
            let connects = match case["bridge_end"].as_str().unwrap() {
                "never_connected" => false,
                "connected_then_ended" => true,
                other => panic!("unknown bridge_end {other}"),
            };
            let during = case["capture_during_bridge"].as_bool().unwrap();
            let after = case["capture_after_bridge"].as_bool().unwrap();

            let mut s = session_of(screen);
            assert_eq!(s.captures(), screen, "{name}: the session starts with its capture");
            if connects {
                // a login that connects: the loop stops while the bridge is up, then the server
                // closes the connection
                s.on_input(&login_json("alice", "x", 1280, 720));
                assert!(s.is_connected(), "{name}");
                assert_eq!(s.captures(), during, "{name}: the capture during the bridge");
                let a = s.on_command("close");
                let st = status_of(&a);
                assert_eq!(st.len(), 1, "{name}");
                assert_eq!(st[0]["type"], "rdp_error", "{name}");
                assert_eq!(st[0]["message"], "Remote Desktop connection closed", "{name}");
            } else {
                // a login that fails: the bridge never connects
                let (a, _) = s.on_input(&login_json("baduser", "x", 1280, 720));
                let st = status_of(&a);
                assert_eq!(st.last().unwrap()["type"], "rdp_error", "{name}");
                assert!(
                    !st.iter().any(|j| j["type"] == "rdp_connected"),
                    "{name}: never connected"
                );
            }
            assert!(!s.is_connected(), "{name}");
            assert!(!s.is_bridge_live(), "{name}: the viewer may log in again");
            assert_eq!(s.captures(), after, "{name}: the capture after the bridge");
        }
    }

    #[test]
    fn every_failing_login_gives_the_desktop_back_to_a_user_session() {
        for (user, pass) in [
            ("baduser", "x"),
            ("alice", WRONG_PASSWORD),
            ("nlafail", "x"),
            ("hostoff", "x"),
            ("timeout", "x"),
            ("dropper", "x"),
        ] {
            let mut s = session_of(true);
            s.on_input(&login_json(user, pass, 1280, 720));
            assert!(s.captures(), "{user}: the capture loop is back");
            assert!(s.legacy_frame().first() == Some(&0xFF), "{user}");
        }
    }

    #[test]
    fn a_bridge_that_never_ends_keeps_the_capture_stopped() {
        // `mute` and `stuck` are a hung bridge: it neither answers nor ends, so no loop is restarted
        for user in ["mute", "stuck"] {
            let mut s = session_of(true);
            s.on_input(&login_json(user, "x", 1280, 720));
            assert!(s.is_bridge_live(), "{user}");
            assert!(!s.captures(), "{user}");
        }
    }

    #[test]
    fn a_service_never_gets_a_capture_loop() {
        for (user, pass) in [("baduser", "x"), ("alice", WRONG_PASSWORD), ("dropper", "x")] {
            let mut s = session_of(false);
            s.on_input(&login_json(user, pass, 1280, 720));
            assert!(!s.captures(), "{user}");
        }
    }

    #[test]
    fn an_agent_from_before_the_restart_never_gets_the_desktop_back() {
        // `--rdp-no-resume`: what the agent did before E-VIEW-2, for testing the viewer's defence
        let mut s = SimSession::new(false)
            .with_interactive(true)
            .with_resume(false);
        assert!(s.captures());
        s.on_input(&login_json("baduser", "x", 1280, 720));
        assert!(!s.captures());
        assert!(!s.is_bridge_live());
        // and a login after the failure still works
        let (a, _) = s.on_input(&login_json("alice", "x", 1280, 720));
        assert_eq!(status_of(&a)[0]["type"], "rdp_connecting");
    }

    #[test]
    fn a_second_login_stops_the_capture_that_came_back() {
        let mut s = session_of(true);
        s.on_input(&login_json("baduser", "x", 1280, 720));
        assert!(s.captures());
        s.on_input(&login_json("alice", "x", 1280, 720));
        assert!(!s.captures());
        assert!(s.is_connected());
    }

    #[test]
    fn a_login_that_is_not_one_leaves_the_capture_alone() {
        // `parse_login` refuses it, the agent starts no bridge and stops nothing
        let mut s = session_of(true);
        s.on_input(br#"{"type":"rdp_login","username":"  ","password":"x"}"#);
        assert!(s.captures());
    }

    #[test]
    fn close_only_ends_a_connected_bridge() {
        let mut s = session_of(true);
        assert!(s.on_command("close").is_empty(), "nothing to close");
        assert!(s.captures());
    }

    #[test]
    fn tone_is_s16le_interleaved() {
        let pcm = tone_pcm(44_100, 2, 100, 440.0);
        assert_eq!(pcm.len(), 100 * 2 * 2);
        assert_eq!(&pcm[0..4], &[0, 0, 0, 0], "starts at zero");
        // both channels carry the same sample
        assert_eq!(&pcm[40..42], &pcm[42..44]);
        assert!(pcm.iter().any(|b| *b != 0), "not silence");
    }
}
