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
//! | anything else | `rdp_connecting`, `rdp_connected` (size of the login), one frame |

use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const TAG_FRAME: u8 = 0x01;
pub const TAG_AUDIO: u8 = 0x02;
pub const TAG_STATUS: u8 = 0x03;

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
// JPEG (grayscale, flat 8x8 blocks): no codec dependency
// ---------------------------------------------------------------------------

/// A baseline JPEG, grayscale, of `width` x `height` whose 8x8 blocks are flat: `level(bx, by)`
/// is the gray level (0..=255) of block (`bx`, `by`). Each block carries a DC coefficient only
/// (quantiser 8, so the coefficient is the level minus 128) and ends with the end-of-block code,
/// which makes the encoder a page long and the picture exactly checkable in a browser canvas
/// (edges fall on multiples of 8 pixels). The Huffman tables are the smallest that cover this:
/// DC categories 0..=8 as 4-bit codes, AC with the end-of-block symbol only.
pub fn jpeg_gray(width: u16, height: u16, level: impl Fn(u16, u16) -> u8) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0xFF, 0xD8];
    // DQT: table 0, 8-bit entries, all 8
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    out.extend_from_slice(&[8u8; 64]);
    // SOF0: 8 bits, height, width, one component (id 1, 1x1 sampling, quantiser 0)
    out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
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
    // SOS: one component, DC table 0 / AC table 0, spectral 0..63
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);

    let mut bits = BitWriter::default();
    let mut prev = 0i32;
    for by in 0..height.div_ceil(8) {
        for bx in 0..width.div_ceil(8) {
            let dc = i32::from(level(bx, by)) - 128;
            let diff = dc - prev;
            prev = dc;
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

/// Gray levels of the four scenes (the desktop background).
pub const SCENE_LEVELS: [u8; 4] = [60, 110, 160, 210];

/// Sequence bits ride in the top row of 8x8 blocks: block `bx` (0..16) is 255 when bit `bx` of
/// the sequence number is set and 0 when it is clear. Everything else is the scene's gray.
pub const SEQ_BITS: u16 = 16;

/// A frame of the simulated desktop: `scene` picks the background, `seq` is readable from the top
/// row (a test reads the pixel at `(bx * 8 + 4, 4)`).
pub fn desktop_jpeg(width: u16, height: u16, scene: u8, seq: u16) -> Vec<u8> {
    let bg = SCENE_LEVELS[usize::from(scene) % SCENE_LEVELS.len()];
    jpeg_gray(width, height, |bx, by| {
        if by == 0 && bx < SEQ_BITS {
            if (seq >> bx) & 1 == 1 { 255 } else { 0 }
        } else {
            bg
        }
    })
}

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

/// One simulated bridge session.
pub struct SimSession {
    legacy: bool,
    /// `Some((w, h))` while a login succeeded and the "desktop" is up.
    connected: Option<(u16, u16)>,
    seq: u16,
    scene: u8,
}

impl SimSession {
    /// `legacy`: behave as an agent from before the bridge: raw JPEG frames, `rdp_login` ignored.
    pub fn new(legacy: bool) -> Self {
        Self {
            legacy,
            connected: None,
            seq: 0,
            scene: 0,
        }
    }

    pub fn is_legacy(&self) -> bool {
        self.legacy
    }

    #[cfg(test)]
    pub fn is_connected(&self) -> bool {
        self.connected.is_some()
    }

    /// The next frame of an old agent: a raw JPEG, no tag (first byte 0xFF).
    pub fn legacy_frame(&mut self) -> Vec<u8> {
        let seq = self.bump_seq();
        desktop_jpeg(LEGACY_SIZE.0, LEGACY_SIZE.1, self.scene, seq)
    }

    fn bump_seq(&mut self) -> u16 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn frame(&mut self, w: u16, h: u16) -> Action {
        let seq = self.bump_seq();
        Action::Send(frame_msg(&desktop_jpeg(w, h, self.scene, seq)))
    }

    fn status(json: &Value) -> Action {
        Action::Send(status_msg(json))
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
            return (vec![], json!({"kind": "mic", "bytes": data.len() - 1}));
        }
        let Ok(v) = serde_json::from_slice::<Value>(data) else {
            return (vec![], json!({"kind": "ignored", "len": data.len()}));
        };
        let ty = v.get("type").and_then(Value::as_str).unwrap_or("");
        match ty {
            "rdp_login" => self.login(data),
            "resize" => self.resize(&v),
            "mousedown" | "keydown" if self.connected.is_some() => {
                let record = input_record(ty, &v);
                // "typed input changes the picture": the next frame has another background
                self.scene = (self.scene + 1) % 4;
                let (w, h) = self.connected.unwrap_or((640, 480));
                (vec![self.frame(w, h)], record)
            }
            "mousemove" | "mousedown" | "mouseup" | "wheel" | "keydown" | "keyup"
            | "ctrl_alt_del" => (vec![], input_record(ty, &v)),
            _ => (vec![], json!({"kind": "ignored", "len": data.len()})),
        }
    }

    fn login(&mut self, data: &[u8]) -> (Vec<Action>, Value) {
        let Some(login) = parse_login(data) else {
            // what the agent does: not a login, so it is input for nobody
            return (
                vec![],
                json!({"kind": "rdp_login_rejected", "len": data.len()}),
            );
        };
        let raw: Value = serde_json::from_slice(data).unwrap_or(Value::Null);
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
        });
        let mut actions = vec![Self::status(&json!({"type": "rdp_connecting"}))];
        let err = |message: &str| Self::status(&json!({"type": "rdp_error", "message": message}));
        if login.password == WRONG_PASSWORD || login.username == "baduser" {
            actions.push(err(
                "Login failed: the user name or password is incorrect (logon failure)",
            ));
            return (actions, record);
        }
        match login.username.as_str() {
            "nlafail" => {
                actions.push(err(
                    "Login failed: CredSSP (Network Level Authentication) negotiation failed: \
                     the server rejected the credentials",
                ));
                return (actions, record);
            }
            "hostoff" => {
                actions.push(err(
                    "Remote Desktop is disabled on this host (rdp_auto_enable = false)",
                ));
                return (actions, record);
            }
            "timeout" => {
                actions.push(err("Timed out connecting to the Remote Desktop service"));
                return (actions, record);
            }
            "slowhost" => actions.push(Action::Sleep(Duration::from_millis(2500))),
            _ => {}
        }
        self.connected = Some((login.width, login.height));
        actions.push(Self::status(&json!({
            "type": "rdp_connected",
            "width": login.width,
            "height": login.height,
        })));
        actions.push(self.frame(login.width, login.height));
        if login.username == "dropper" {
            actions.push(Action::Sleep(Duration::from_millis(1500)));
            actions.push(err("Remote Desktop connection closed"));
            self.connected = None;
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
        self.connected = Some((cw, ch));
        record["applied"] = json!(true);
        record["width"] = json!(cw);
        record["height"] = json!(ch);
        (vec![self.frame(cw, ch)], record)
    }

    /// One line from the test (`end`, `error <text>`, `status <json>`, `audio <ms> [rate [ch]]`,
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
            "mic-open" => vec![Self::status(&json!({
                "type": "mic_open",
                "rate": num(0, 16_000),
                "channels": num(1, 1),
                "packet_size": num(2, 640),
            }))],
            "mic-close" => vec![Self::status(&json!({"type": "mic_close"}))],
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
        let (w, h) = jpeg_dims(jpeg);
        // the entropy data starts after the SOS segment (fixed 10 bytes here)
        let sos = jpeg.windows(2).position(|p| p == [0xFF, 0xDA]).unwrap();
        let data = &jpeg[sos + 10..jpeg.len() - 2];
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
        let mut prev = 0i32;
        let mut rows = Vec::new();
        for _ in 0..h.div_ceil(8) {
            let mut row = Vec::new();
            for _ in 0..w.div_ceil(8) {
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
                prev += diff;
                row.push((prev + 128) as u8);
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
            let rows = decode_levels(&jpeg);
            assert_eq!(rows.len(), usize::from(h.div_ceil(8)));
            let bg = SCENE_LEVELS[2];
            for (by, row) in rows.iter().enumerate() {
                assert_eq!(row.len(), usize::from(w.div_ceil(8)));
                for (bx, level) in row.iter().enumerate() {
                    let want = if by == 0 && bx < 16 {
                        if (0xA5C3u32 >> bx) & 1 == 1 { 255 } else { 0 }
                    } else {
                        bg
                    };
                    // 8 columns of the seq row do not exist in a 13 px wide picture
                    assert_eq!(*level, want, "block ({bx},{by}) of {w}x{h}");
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
        let Viewer::Frame(jpeg) = demux(sent(&a)[0]) else {
            panic!("frame")
        };
        // seq 1 (the login frame was 0), scene 1
        let rows = decode_levels(&jpeg);
        assert_eq!(rows[5][5], SCENE_LEVELS[1]);
        assert_eq!(rows[0][0], 255);
        assert_eq!(rows[0][1], 0);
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
        let (a, r) = s.on_input(&pcm);
        assert!(a.is_empty());
        assert_eq!(
            (r["kind"].as_str(), r["bytes"].as_u64()),
            (Some("mic"), Some(640))
        );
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
        let (_, r) = s.on_input(&[0x02, 1, 2, 3, 4]);
        assert_eq!(r["kind"], "mic");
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
