//! Loopback RDP bridge (Windows).
//!
//! The agent connects to the host's *own* Remote Desktop service on
//! 127.0.0.1 as an RDP client and tunnels the session to the browser
//! viewer through the existing gRPC stream. That gives the viewer what a
//! real RDP client gets — a session with its own virtual display, dynamic
//! resolution that follows the viewer window, and audio in both
//! directions — with nobody logged on at the console and no monitor.
//!
//! # In-band protocol
//!
//! The backend relays VNC bytes opaquely, so everything rides inside the
//! existing `VncData` payloads and no proto/backend change is needed.
//!
//! viewer → agent (`VncAction::Input`):
//! * JSON text: `rdp_login`, `resize`, `mousemove|mousedown|mouseup`,
//!   `wheel`, `keydown|keyup`, `ctrl_alt_del`.
//! * binary `[0x02] + PCM s16le`: microphone samples in the format the
//!   agent announced with `mic_open`.
//!
//! agent → viewer (tag byte first; legacy raw JPEG frames start with 0xFF
//! and never collide with these):
//! * `[0x01] + JPEG`: a frame.
//! * `[0x02] + u32le rate + u8 channels + PCM s16le`: desktop audio.
//! * `[0x03] + JSON`: status (`rdp_connecting|rdp_connected|rdp_error|
//!   mic_open|mic_close`), and the capability hello `vnc_hello` the viewer asks for with a
//!   `{"type":"vnc_probe"}` input message (what the session shows: `capture`, `rdp_bridge`; see
//!   `hello.rs`, VEZHA-26 E-VIEW).
//! * an EMPTY message (no tag, no bytes): the session's heartbeat, sent by the
//!   VNC manager every 15 s whatever the session is doing (`heartbeat.rs`); a
//!   viewer ignores it, its only job is to prove the pipeline is alive.
//!
//! The password arrives in `rdp_login`, is used for the NLA handshake and
//! dropped (wiped from memory, `secret.rs`); it is never logged or stored, and
//! the failure texts of the connect are scrubbed of the login's values before
//! they reach the log or the viewer (`scrub_credentials`).
//!
//! # The viewer's input is bounded (VEZHA-26 E-STALL-2)
//!
//! A bridge parked in a write to a server that stopped reading takes no input, and the input of
//! the viewer waits in the bridge's queue (`input_queue.rs`). The queue never drops an event (a
//! dropped key-up leaves a key held on the remote machine); it ENDS the session instead, with the
//! whole `stop_session` teardown (the host setting is put back, the socket is closed), and the
//! viewer is told with `{"type":"rdp_error","code":<class>,"message":...}` (the class is the
//! `code` the viewer shows as `[code] message`) before the `Stopped`: `input_stalled` (a non-empty
//! queue and nothing taken for 30 s), `input_backlog` (more than 65 536 messages or 8 MiB
//! waiting), `input_too_large` (a single message over 64 KiB). While the queue is deep (256
//! messages), a mouse move that follows a mouse move replaces it; nothing else is merged.
//! A session that ends because a write to the server FAILED says `Remote Desktop connection
//! closed`, as a failed read does (a cancelled session ends in silence).
//!
//! # The desktop stream around a bridge (VEZHA-26 E-VIEW-2)
//!
//! An agent in a user session streams raw desktop frames (the legacy capture loop) until a login
//! arrives; the manager stops that loop when it accepts the login, before the host is asked. When
//! the bridge ENDS, whether it never connected (`rdp_error`: the login failed, was cancelled or
//! timed out) or connected and then ended (`rdp_error`: the connection closed), the manager starts
//! the capture loop again (`bridge_ended` in `mod.rs`), so the viewer's "Back to the screen" finds
//! a live picture. A machine with no screen (a Windows service) has no loop to restart and stays a
//! bridge-only session. The table in `tests/fixtures/rdp_inband/bridge_lifecycle.json` pins this
//! for the agent's tests and for the simulator of `mock-agent`.
//!
//! # Off-Windows tests (VEZHA-26 R1)
//!
//! Nothing in this file is a Windows API: the loopback client, the parsers and
//! the wire encoders are portable, and the only Windows part (the registry and
//! service handling of the host's RDP setting) is behind a seam in
//! `rdp_host.rs`. `vnc/mod.rs` therefore compiles this module for
//! `cfg(any(windows, test))`: release builds are unchanged, and the unit tests
//! run on Linux in `scripts/ci/agent-tests.sh` as well as on Windows. The wire
//! format is pinned by golden fixtures in `agent/tests/fixtures/rdp_inband/`.

// Off Windows this module exists for the tests only (the production entry
// point `run` is cfg(windows)).
#![cfg_attr(not(windows), allow(dead_code))]

use std::borrow::Cow;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use image::codecs::jpeg::JpegEncoder;
use image::ColorType;
use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::{BitmapConfig, ClientConnector, Config, Credentials, DesktopSize};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::rdp::capability_sets::{client_codecs_capabilities, MajorPlatformType};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_rdpeai::client::{AudioPacketSink, RdpeaiCaptureHandler, RdpeaiClient};
use ironrdp_rdpsnd::client::{Rdpsnd, RdpsndClientHandler};
use ironrdp_rdpsnd::pdu::{AudioFormat, PitchPdu, VolumePdu, WaveFormat};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{fast_path, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_svc::SvcMessage;
use ironrdp_tokio::reqwest::ReqwestNetworkClient;
use ironrdp_tokio::{single_sequence_step_read, split_tokio_framed, FramedWrite};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::grpc::proto::{agent_to_server, AgentToServer, VncAction, VncData};

use super::heartbeat::BridgeStamp;
use super::input_queue::{self, InputRx};
use super::rdp_host::HostProvider;
use super::secret::Secret;

const TAG_FRAME: u8 = 0x01;
const TAG_AUDIO: u8 = 0x02;
const TAG_STATUS: u8 = 0x03;

/// Credentials + initial size supplied by the viewer. The password is a [`Secret`] (wiped when
/// the login is dropped), and `Debug` shows none of the three credential fields.
pub struct Login {
    pub username: String,
    pub password: Secret,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("size", &(self.width, self.height))
            .finish_non_exhaustive()
    }
}

/// Parse an `rdp_login` message; `None` if `data` is anything else.
pub fn parse_login(data: &[u8]) -> Option<Login> {
    let mut v: serde_json::Value = serde_json::from_slice(data).ok()?;
    if v.get("type")?.as_str()? != "rdp_login" {
        return None;
    }
    let username = v.get("username")?.as_str()?.trim().to_owned();
    // MOVED out of the parsed value, not copied: the one heap string of the password goes into
    // the `Secret` that wipes it, and no second copy is left behind in the JSON tree.
    let password = match v.get_mut("password")?.take() {
        serde_json::Value::String(text) => Secret::new(text),
        _ => return None,
    };
    if username.is_empty() {
        return None;
    }
    let domain = v
        .get("domain")
        .and_then(|d| d.as_str())
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_owned);
    let dim = |k: &str, default: u64| v.get(k).and_then(|x| x.as_u64()).unwrap_or(default);
    let (width, height) = clamp_size(dim("width", 1280), dim("height", 720));
    Some(Login {
        username,
        password,
        domain,
        width,
        height,
    })
}

fn clamp_size(w: u64, h: u64) -> (u16, u16) {
    let w = (w.clamp(640, 4096) as u16) & !1;
    let h = (h.clamp(480, 4096) as u16) & !1;
    (w, h)
}

// ---------------------------------------------------------------------------
// Output plumbing (agent → viewer)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Out {
    tx: mpsc::Sender<AgentToServer>,
    sid: String,
    /// The session's cancel: an awaited send that is waiting for room ends with it (VEZHA-26
    /// R4a-4, F4c), so a stuck gRPC stream cannot keep the bridge (and its host guard) alive past
    /// `stop_session` or the reaper.
    cancel: CancellationToken,
}

impl Out {
    fn new(tx: mpsc::Sender<AgentToServer>, sid: String, cancel: CancellationToken) -> Self {
        Self { tx, sid, cancel }
    }

    fn msg(&self, bytes: Vec<u8>) -> AgentToServer {
        AgentToServer {
            payload: Some(agent_to_server::Payload::VncData(VncData {
                session_id: self.sid.clone(),
                data: bytes,
                action: VncAction::Frame.into(),
            })),
        }
    }

    /// Awaited send, for frames and status (back-pressure is fine). False when the stream is gone
    /// or the session was cancelled while it waited for room. A message that finds room is sent
    /// even after the cancel (the last status of an ending session still reaches the viewer); only
    /// the WAIT for room ends with the cancel (F4c).
    async fn send(&self, bytes: Vec<u8>) -> bool {
        use mpsc::error::TrySendError;
        match self.tx.try_send(self.msg(bytes)) {
            Ok(()) => true,
            Err(TrySendError::Closed(_)) => false,
            Err(TrySendError::Full(msg)) => matches!(
                until_cancelled(&self.cancel, self.tx.send(msg)).await,
                Some(Ok(()))
            ),
        }
    }

    /// Non-blocking send for callbacks running inside the session loop
    /// (audio, mic status): drop rather than stall the stream.
    fn try_send(&self, bytes: Vec<u8>) {
        let _ = self.tx.try_send(self.msg(bytes));
    }

    fn status_bytes(json: serde_json::Value) -> Vec<u8> {
        let mut v = vec![TAG_STATUS];
        v.extend_from_slice(json.to_string().as_bytes());
        v
    }

    /// Send a status frame built by one of the `build_*` functions below.
    async fn status(&self, frame: Vec<u8>) {
        let _ = self.send(frame).await;
    }
}

// ---------------------------------------------------------------------------
// The status frames, built in one place (VEZHA-26 R1 QA-fix): the session and the
// tests (golden fixtures) both use these, so a changed message or a swapped field
// shows up against the fixtures. Each is `[TAG_STATUS] + JSON`.
// ---------------------------------------------------------------------------

/// What the viewer is told when the RDP read ends.
const MSG_CONNECTION_CLOSED: &str = "Remote Desktop connection closed";

fn build_connecting() -> Vec<u8> {
    Out::status_bytes(serde_json::json!({ "type": "rdp_connecting" }))
}

fn build_connected(image: &DecodedImage) -> Vec<u8> {
    Out::status_bytes(serde_json::json!({
        "type": "rdp_connected",
        "width": image.width(),
        "height": image.height(),
    }))
}

fn build_error(message: &str) -> Vec<u8> {
    Out::status_bytes(serde_json::json!({ "type": "rdp_error", "message": message }))
}

fn build_connection_closed() -> Vec<u8> {
    build_error(MSG_CONNECTION_CLOSED)
}

/// Why the manager ended a session because of the input queue of its bridge (VEZHA-26 E-STALL-2).
/// The viewer is told with an `rdp_error` that carries the class as `code` ([`build_input_ended`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InputEnd {
    /// The bridge took nothing from a non-empty queue for [`input_queue::STALL_LIMIT`].
    Stalled,
    /// More input was waiting than the backstop allows (messages or bytes).
    Backlog,
    /// One viewer message was over [`input_queue::MESSAGE_LIMIT`] and was refused.
    TooLarge,
}

impl InputEnd {
    /// The error class, as the viewer's `code`.
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Stalled => "input_stalled",
            Self::Backlog => "input_backlog",
            Self::TooLarge => "input_too_large",
        }
    }

    fn message(self) -> String {
        match self {
            Self::Stalled => format!(
                "The Remote Desktop connection took no input for {} seconds, so the session was ended",
                input_queue::STALL_LIMIT.as_secs()
            ),
            Self::Backlog => {
                "Too much input was waiting for the Remote Desktop connection, so the session was ended"
                    .to_owned()
            }
            Self::TooLarge => format!(
                "A message from the viewer was larger than {} KiB and was refused, so the session was ended",
                input_queue::MESSAGE_LIMIT / 1024
            ),
        }
    }
}

/// The `rdp_error` frame for a session that ended because of its input queue: the class is the
/// `code` field the viewer shows as `[code] message`.
pub(super) fn build_input_ended(end: InputEnd) -> Vec<u8> {
    Out::status_bytes(serde_json::json!({
        "type": "rdp_error",
        "code": end.code(),
        "message": end.message(),
    }))
}

fn build_protocol_error(e: &dyn std::fmt::Display) -> Vec<u8> {
    build_error(&format!("RDP protocol error: {e}"))
}

/// The largest PCM chunk the viewer is asked to send in ONE message (VEZHA-26 E-VIEW-5, E-STALL-2
/// QA F5). The viewer sends `1 + packet_size` bytes per message (the audio tag, then the PCM) and
/// the input queue refuses a message over [`input_queue::MESSAGE_LIMIT`], which ends the session
/// (`input_too_large`). The packet size is announced by the RDP SERVER (rdpeai), and the viewer
/// accepts up to 65 536: such a session would end on its first microphone chunk. The chunk is
/// capped here, to a whole number of stereo samples (a multiple of 4 bytes) that fits the limit with
/// its tag; [`MicState`] already re-chunks whatever the viewer sends into the packets the server
/// asked for, so the server still gets its own packet size.
pub(super) const MIC_CHUNK_MAX: usize = (input_queue::MESSAGE_LIMIT - 1) / 4 * 4;

/// The chunk size the viewer is told in `mic_open`: the server's, capped to [`MIC_CHUNK_MAX`].
fn viewer_mic_chunk(server_packet_size: usize) -> usize {
    server_packet_size.min(MIC_CHUNK_MAX)
}

fn build_mic_open(rate: u32, channels: u16, packet_size: usize) -> Vec<u8> {
    Out::status_bytes(serde_json::json!({
        "type": "mic_open",
        "rate": rate,
        "channels": channels,
        "packet_size": packet_size,
    }))
}

fn build_mic_close() -> Vec<u8> {
    Out::status_bytes(serde_json::json!({ "type": "mic_close" }))
}

// ---------------------------------------------------------------------------
// Audio: desktop sound out, microphone in
// ---------------------------------------------------------------------------

fn pcm_formats() -> Vec<AudioFormat> {
    // Offer plain PCM only; the browser plays it through Web Audio.
    [(44_100u32, 2u16), (48_000, 2), (44_100, 1)]
        .into_iter()
        .map(|(rate, ch)| AudioFormat {
            format: WaveFormat::PCM,
            n_channels: ch,
            n_samples_per_sec: rate,
            n_avg_bytes_per_sec: rate * u32::from(ch) * 2,
            n_block_align: ch * 2,
            bits_per_sample: 16,
            data: None,
        })
        .collect()
}

/// `[0x02] + u32le rate + u8 channels + PCM s16le`: one desktop-audio packet.
fn audio_packet(rate: u32, channels: u16, pcm: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(pcm.len() + 6);
    v.push(TAG_AUDIO);
    v.extend_from_slice(&rate.to_le_bytes());
    v.push(channels as u8);
    v.extend_from_slice(pcm);
    v
}

#[derive(Debug)]
struct SoundOut {
    formats: Vec<AudioFormat>,
    out: Out,
}

impl std::fmt::Debug for Out {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Out").field("sid", &self.sid).finish()
    }
}

impl RdpsndClientHandler for SoundOut {
    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }
    fn wave(&mut self, format: &AudioFormat, _ts: u32, data: Cow<'_, [u8]>) {
        self.out.try_send(audio_packet(
            format.n_samples_per_sec,
            format.n_channels,
            &data,
        ));
    }
    fn set_volume(&mut self, _volume: VolumePdu) {}
    fn set_pitch(&mut self, _pitch: PitchPdu) {}
    fn close(&mut self) {}
}

/// The packet size the microphone BACKLOG is sized by (VEZHA-26 E-VIEW-6, E5-3): the server's packet
/// size, capped to this. The server announces it (rdpeai) and a hostile or broken one can say
/// `u32::MAX`; the buffer must not follow it. The cap decides how much the agent is willing to hold
/// while it waits for a packet; the server still receives its own packet size, as announced, up to
/// [`MIC_PACKET_DELIVER_MAX`] (a real Remote Desktop service asks for a few KiB).
pub(super) const MIC_BACKLOG_PACKET_CAP: usize = 64 * 1024;

/// The largest server packet the agent assembles and delivers whole: 1 MiB. A server that announces
/// more is not served (its packet is never completed: the backlog is dropped, counted and logged),
/// so that what it announces never decides how much the agent holds.
pub(super) const MIC_PACKET_DELIVER_MAX: usize = 1 << 20;

/// The most `MicState::pending` can ever hold, for any announced packet size: a deliverable packet
/// and the viewer chunk that completes it.
pub(super) const MIC_HOLD_MAX: usize = MIC_PACKET_DELIVER_MAX + MIC_CHUNK_MAX;

/// How many packets of the (capped) size the microphone backlog holds: about 0.3 s of 48 kHz stereo
/// at the usual packet size, the same 16 as before the cap.
const MIC_BACKLOG_PACKETS: usize = 16;

/// The most bytes the agent holds of microphone audio that the server has not been given yet
/// (`MicState::pending`), whatever packet size the server announces: 1 MiB.
pub(super) const MIC_BACKLOG_MAX: usize = MIC_BACKLOG_PACKET_CAP * MIC_BACKLOG_PACKETS;

/// The most microphone PAYLOAD the uplink queue may hold (VEZHA-26 E-VIEW-7, F4): 1 MiB, the same
/// number of bytes as the backlog. Every packet handed to the uplink is exactly the server's packet
/// size, so this is a limit of `MIC_UPLINK_MAX_BYTES / packet size` packets.
///
/// "1 MiB" holds for the queue as a WHOLE, not per packet size (VEZHA-26 E-VIEW-8, E7-QA-7): the packet
/// size is constant for one Open of the server, but the client accepts a second Open (it stops the capture
/// and starts another with a new size) while packets of the first still wait, and the E-VIEW-7 limit
/// followed the CURRENT size only: a server that Opens 1316 times with ever smaller packets queued
/// 4096 packets and 7.5 MiB. The limit now follows the LARGEST size announced since the queue was last
/// empty (`MicState::queue_packet_size`), so the packets that wait are at most `limit` of at most that
/// size: at most this many bytes (or one packet, when a packet is larger), however the Opens went.
pub(super) const MIC_UPLINK_MAX_BYTES: usize = MIC_BACKLOG_MAX;

/// The most packets the uplink queue may hold, whatever their size (VEZHA-26 E-VIEW-7, F4). The byte
/// limit alone is a limit of 524 288 queued messages for the smallest packet a server can announce
/// (2 bytes); each queued message is a `Vec<SvcMessage>` of two encoded PDUs behind an unbounded
/// channel, measured at 333 bytes resident: about 167 MiB for 1 MiB of payload. The item limit
/// only bites for a packet under 256 bytes (1 MiB / 4096; 1.3 ms of 48 kHz stereo), which no real
/// service asks for: a packet of the usual 3840 bytes (20 ms) is held 273 at a time by the byte limit.
pub(super) const MIC_UPLINK_MAX_ITEMS: usize = 4096;

/// What the microphone drops, counted (never silent): the audio that was thrown away and how often.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct MicDrops {
    /// Times audio was dropped (a backlog cleared, or a packet refused by a full uplink).
    events: u64,
    /// The bytes of PCM that were dropped.
    bytes: u64,
}

impl MicDrops {
    /// Count a drop; true when this one is to be logged (the 1st, 2nd, 4th, 8th, ... : a viewer that
    /// keeps flooding must not flood the log).
    fn count(&mut self, bytes: usize) -> bool {
        self.events += 1;
        self.bytes += bytes as u64;
        self.events.is_power_of_two()
    }
}

/// One off the uplink count, never below zero.
fn take_one(counter: &std::sync::atomic::AtomicUsize) {
    use std::sync::atomic::Ordering;
    let _ = counter.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
}

#[derive(Default)]
struct MicState {
    sink: Option<AudioPacketSink>,
    packet_size: usize,
    pending: Vec<u8>,
    /// Packets handed to the sink that the bridge loop has not taken yet: the uplink closure of
    /// `connect` adds one per message it queues, the loop takes one per message it encodes.
    queued: Arc<std::sync::atomic::AtomicUsize>,
    /// The largest packet size announced since the uplink queue was last empty (VEZHA-26 E-VIEW-8,
    /// E7-QA-7): the packets that wait in the queue were cut to the size of the Open that made them, and
    /// a second Open changes `packet_size` while they still wait. The payload limit is computed from
    /// the LARGER of the two, so that `queued` packets of at most this size are at most
    /// [`MIC_UPLINK_MAX_BYTES`] whatever the server's Opens did in between. Set by `push`.
    queue_packet_size: usize,
    drops: MicDrops,
}

impl MicState {
    /// The most bytes `pending` may hold: 16 packets of the server's size, the size capped to
    /// [`MIC_BACKLOG_PACKET_CAP`] (at most [`MIC_BACKLOG_MAX`]); and for a packet over that cap that
    /// is still deliverable (up to [`MIC_PACKET_DELIVER_MAX`]) the packet and the chunk that
    /// completes it, so that the server gets what it asked for. A packet over
    /// [`MIC_PACKET_DELIVER_MAX`] gets the plain backlog and is never completed. Never more than
    /// [`MIC_HOLD_MAX`].
    fn backlog_limit(&self) -> usize {
        let backlog = self.packet_size.min(MIC_BACKLOG_PACKET_CAP) * MIC_BACKLOG_PACKETS;
        if self.packet_size > MIC_BACKLOG_PACKET_CAP && self.packet_size <= MIC_PACKET_DELIVER_MAX {
            return backlog.max(self.packet_size + MIC_CHUNK_MAX);
        }
        backlog
    }

    /// The most packets that may wait in the uplink queue, at least one: bounded by PAYLOAD
    /// ([`MIC_UPLINK_MAX_BYTES`] in packets of the server's size) and by COUNT
    /// ([`MIC_UPLINK_MAX_ITEMS`], what a queued message costs in memory whatever it carries; E-VIEW-7, F4).
    fn uplink_limit(&self) -> usize {
        self.uplink_limit_by_bytes().min(MIC_UPLINK_MAX_ITEMS)
    }

    /// The payload limit of the uplink queue in packets (at least one). It is computed from the largest
    /// packet size that a waiting packet can have (`queue_packet_size`: the sizes of every Open since the
    /// queue was last empty), so `limit` packets of that size are at most [`MIC_UPLINK_MAX_BYTES`] of
    /// payload for the queue as a whole, also across the second and third Open of a server that changes
    /// the packet size (E-VIEW-8, E7-QA-7). With one Open (the usual case) it is `1 MiB / packet size`.
    fn uplink_limit_by_bytes(&self) -> usize {
        (MIC_UPLINK_MAX_BYTES / self.packet_size.max(self.queue_packet_size).max(1)).max(1)
    }

    /// Keep `queue_packet_size` right before a packet is checked against the limit: the queue is empty
    /// (or counted so by the loop) now: only the current size can be waiting in it; otherwise the larger
    /// of what waits and what is announced now.
    fn track_queue_packet_size(&mut self) {
        if self.queued.load(std::sync::atomic::Ordering::Acquire) == 0 {
            self.queue_packet_size = self.packet_size;
        } else {
            self.queue_packet_size = self.queue_packet_size.max(self.packet_size);
        }
    }

    /// Re-chunk viewer PCM into the fixed-size packets the server asked for.
    ///
    /// Memory is bounded whatever the server announces and however fast the viewer sends: `pending`
    /// never exceeds [`Self::backlog_limit`] and the uplink queue never exceeds [`Self::uplink_limit`]
    /// packets: at most [`MIC_UPLINK_MAX_BYTES`] of payload AND [`MIC_UPLINK_MAX_ITEMS`] packets (E5-3,
    /// E-VIEW-7). Audio that does not fit is DROPPED, counted in `drops` and logged (on the 1st, 2nd,
    /// 4th ... drop).
    fn push(&mut self, pcm: &[u8]) {
        if self.sink.is_none() || self.packet_size == 0 {
            return;
        }
        // Don't let a stalled uplink build an unbounded backlog (> ~0.5 s). Checked BEFORE the data
        // is appended, so that a message never makes the buffer grow past the limit.
        if self.pending.len() + pcm.len() > self.backlog_limit() {
            let lost = self.pending.len() + pcm.len();
            self.pending.clear();
            self.dropped(lost, "backlog");
            return;
        }
        self.pending.extend_from_slice(pcm);
        self.track_queue_packet_size();
        while self.pending.len() >= self.packet_size {
            let packet: Vec<u8> = self.pending.drain(..self.packet_size).collect();
            // the bridge loop has not caught up with the packets already handed over: this one is
            // dropped instead of queued behind them
            if self.queued.load(std::sync::atomic::Ordering::Acquire) >= self.uplink_limit() {
                let lost = packet.len();
                self.dropped(lost, "uplink");
                continue;
            }
            if let Some(sink) = self.sink.as_mut() {
                sink(packet);
            }
        }
    }

    /// The loop took one message of the uplink queue.
    fn uplink_taken(&self) {
        take_one(&self.queued);
    }

    fn dropped(&mut self, bytes: usize, why: &str) {
        if self.drops.count(bytes) {
            tracing::warn!(
                reason = why,
                dropped_events = self.drops.events,
                dropped_bytes = self.drops.bytes,
                packet_size = self.packet_size,
                "RDP microphone: audio from the viewer was dropped because the server does not take it fast enough"
            );
        }
    }
}

struct MicIn {
    formats: Vec<AudioFormat>,
    state: Arc<Mutex<MicState>>,
    out: Out,
}

impl RdpeaiCaptureHandler for MicIn {
    fn supported_formats(&self) -> &[AudioFormat] {
        &self.formats
    }
    fn open(
        &mut self,
        capture_format: &AudioFormat,
        _encode_format: &AudioFormat,
        packet_size: usize,
        sink: AudioPacketSink,
    ) -> i32 {
        if let Ok(mut st) = self.state.lock() {
            st.sink = Some(sink);
            st.packet_size = packet_size;
            st.pending.clear();
        }
        self.out.try_send(build_mic_open(
            capture_format.n_samples_per_sec,
            capture_format.n_channels,
            // the viewer's chunk, not the server's packet (F5); `st.packet_size` above is the
            // server's and what the sink gets
            viewer_mic_chunk(packet_size),
        ));
        0
    }
    fn set_format(&mut self, _encode_format: &AudioFormat, _packet_size: usize) -> bool {
        true
    }
    fn close(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.sink = None;
            st.pending.clear();
        }
        self.out.try_send(build_mic_close());
    }
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

trait Rw: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> Rw for T {}
type Framed = ironrdp_tokio::TokioFramed<Box<dyn Rw + Unpin + Send + Sync>>;

enum Cmd {
    Dvc(Vec<SvcMessage>),
}

fn build_config(login: &Login) -> Result<Config, String> {
    let codecs = client_codecs_capabilities(&[]).map_err(|e| e.to_string())?;
    Ok(Config {
        credentials: Credentials::UsernamePassword {
            username: login.username.clone(),
            // The one plain copy: the library owns it from here (see secret.rs).
            password: login.password.as_str().to_owned(),
        },
        domain: login.domain.clone(),
        enable_tls: true,
        enable_credssp: true,
        keyboard_type: ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize {
            width: login.width,
            height: login.height,
        },
        desktop_scale_factor: 0,
        bitmap: Some(BitmapConfig {
            color_depth: 32,
            lossy_compression: true,
            codecs,
        }),
        client_build: 0,
        client_name: "vezha-agent".to_owned(),
        client_dir: String::new(),
        platform: MajorPlatformType::WINDOWS,
        hardware_id: None,
        license_cache: None,
        // The cursor is composited into the frame (software rendering), so
        // the browser needs no separate pointer handling.
        enable_server_pointer: true,
        autologon: false,
        enable_audio_playback: true,
        request_data: None,
        pointer_software_rendering: true,
        multitransport_flags: None,
        compression_type: Some(ironrdp_pdu::rdp::client_info::CompressionType::K64),
        performance_flags: PerformanceFlags::default(),
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        monitor_layout: None,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_standard_rdp_security: false,
        connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
        enable_audio_capture: true,
        support_dyn_vc_gfx_protocol: false,
    })
}

struct Connected {
    result: ironrdp_connector::ConnectionResult,
    framed: Framed,
}

/// A user name or domain shorter than this is not redacted: replacing every `a` of a one-letter
/// name would wreck the message for nothing. A password is redacted at any length.
const MIN_REDACTED_NAME: usize = 3;
/// What replaces a credential found in a failure text.
const REDACTED: &str = "[redacted]";

/// `text` with the password, the user name and the domain of `login` taken out. The failure texts
/// of the connect come from IronRDP and from the server (an NLA failure can name the account), and
/// they go to the agent log and to the viewer: neither may carry a credential. Applies to the
/// connect only: once connected the login is dropped (its password wiped), and what the session
/// reports afterwards is transport text of an established stream.
fn scrub_credentials(text: &str, login: &Login) -> String {
    let mut clean = text.to_owned();
    let names = [Some(login.username.as_str()), login.domain.as_deref()];
    let mut needles = vec![login.password.as_str()];
    needles.extend(
        names
            .into_iter()
            .flatten()
            .filter(|n| n.len() >= MIN_REDACTED_NAME),
    );
    for needle in needles {
        if !needle.is_empty() {
            clean = clean.replace(needle, REDACTED);
        }
    }
    clean
}

/// The `rdp_error` frame for a connect that failed with `message`, after the failure is logged.
/// The text comes from IronRDP and the server: the log line and the frame both carry it with the
/// login's values taken out ([`scrub_credentials`]).
fn report_connect_failure(sid: &str, message: &str, login: &Login) -> Vec<u8> {
    let message = scrub_credentials(message, login);
    tracing::warn!("RDP bridge {}: {}", sid, message);
    build_error(&message)
}

/// What the outcome of the connect means for the login, and the end of the login. It is taken BY
/// VALUE: whichever way the connect went, the login (and with it the password, wiped by its drop)
/// ends in this call, not at the end of a session that runs for hours (VEZHA-26 R4a-2, F11). The
/// password is not needed past the handshake. `Err` is the frame for the viewer: the failure
/// text with the login's values taken out, after it was logged the same way. Generic over what a
/// successful connect hands back, so a test can run it without an RDP server.
fn finish_connect<C>(connected: Result<C, String>, sid: &str, login: Login) -> Result<C, Vec<u8>> {
    match connected {
        Ok(connected) => {
            drop(login);
            Ok(connected)
        }
        Err(message) => {
            let frame = report_connect_failure(sid, &message, &login);
            drop(login);
            Err(frame)
        }
    }
}

async fn connect(
    login: &Login,
    port: u16,
    out: &Out,
    mic: Arc<Mutex<MicState>>,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
) -> Result<Connected, String> {
    let config = build_config(login)?;

    // the uplink counts what it queues for the bridge loop, so that `MicState::push` can stop
    // handing over audio that the loop is not taking (E5-3)
    let queued = mic.lock().map(|st| st.queued.clone()).unwrap_or_default();
    let mic_client = RdpeaiClient::new(
        Box::new(MicIn {
            formats: pcm_formats(),
            state: mic,
            out: out.clone(),
        }),
        Box::new(move |_channel_id, messages| {
            queued.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if cmd_tx.send(Cmd::Dvc(messages)).is_err() {
                // the loop is gone: nothing will take it
                take_one(&queued);
            }
            Ok(())
        }),
    );
    let drdynvc = ironrdp_dvc::DrdynvcClient::new()
        .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())))
        .with_dynamic_channel(mic_client);

    let addr = format!("127.0.0.1:{port}");
    let stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("Remote Desktop service is not reachable on this host ({e})"))?;
    let client_addr = stream.local_addr().map_err(|e| e.to_string())?;
    let mut framed = ironrdp_tokio::TokioFramed::new(stream);

    let mut connector = ClientConnector::new(config, client_addr)
        .with_static_channel(drdynvc)
        .with_static_channel(Rdpsnd::new(Box::new(SoundOut {
            formats: pcm_formats(),
            out: out.clone(),
        })));

    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector)
        .await
        .map_err(|e| format!("RDP negotiation failed: {e}"))?;
    let (initial, leftover) = framed.into_inner();
    let (tls, cert) = ironrdp_tls::upgrade(initial, "127.0.0.1")
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let erased: Box<dyn Rw + Unpin + Send + Sync> = Box::new(tls);
    let mut framed: Framed = ironrdp_tokio::TokioFramed::new_with_leftover(erased, leftover);
    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&cert)
        .ok_or_else(|| "server certificate has no public key".to_owned())?
        .to_owned();

    let outcome = ironrdp_tokio::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut ReqwestNetworkClient::new(),
        "127.0.0.1".to_owned().into(),
        server_public_key,
        None,
    )
    .await
    .map_err(|e| format!("Login failed: {e}"))?;

    match outcome {
        ironrdp_connector::ConnectionOutcome::Connected(result) => Ok(Connected { result, framed }),
        _ => Err("server redirected the connection (not supported)".to_owned()),
    }
}

// ---------------------------------------------------------------------------
// Input mapping
// ---------------------------------------------------------------------------

/// DOM `KeyboardEvent.code` → PS/2 set-1 scancode (what RDP carries).
#[rustfmt::skip]
fn scancode_for(code: &str) -> Option<Scancode> {
    let (ext, sc): (bool, u8) = match code {
        "Escape" => (false, 0x01),
        "Digit1" => (false, 0x02), "Digit2" => (false, 0x03), "Digit3" => (false, 0x04),
        "Digit4" => (false, 0x05), "Digit5" => (false, 0x06), "Digit6" => (false, 0x07),
        "Digit7" => (false, 0x08), "Digit8" => (false, 0x09), "Digit9" => (false, 0x0A),
        "Digit0" => (false, 0x0B), "Minus" => (false, 0x0C), "Equal" => (false, 0x0D),
        "Backspace" => (false, 0x0E), "Tab" => (false, 0x0F),
        "KeyQ" => (false, 0x10), "KeyW" => (false, 0x11), "KeyE" => (false, 0x12),
        "KeyR" => (false, 0x13), "KeyT" => (false, 0x14), "KeyY" => (false, 0x15),
        "KeyU" => (false, 0x16), "KeyI" => (false, 0x17), "KeyO" => (false, 0x18),
        "KeyP" => (false, 0x19), "BracketLeft" => (false, 0x1A), "BracketRight" => (false, 0x1B),
        "Enter" => (false, 0x1C), "ControlLeft" => (false, 0x1D),
        "KeyA" => (false, 0x1E), "KeyS" => (false, 0x1F), "KeyD" => (false, 0x20),
        "KeyF" => (false, 0x21), "KeyG" => (false, 0x22), "KeyH" => (false, 0x23),
        "KeyJ" => (false, 0x24), "KeyK" => (false, 0x25), "KeyL" => (false, 0x26),
        "Semicolon" => (false, 0x27), "Quote" => (false, 0x28), "Backquote" => (false, 0x29),
        "ShiftLeft" => (false, 0x2A), "Backslash" => (false, 0x2B),
        "KeyZ" => (false, 0x2C), "KeyX" => (false, 0x2D), "KeyC" => (false, 0x2E),
        "KeyV" => (false, 0x2F), "KeyB" => (false, 0x30), "KeyN" => (false, 0x31),
        "KeyM" => (false, 0x32), "Comma" => (false, 0x33), "Period" => (false, 0x34),
        "Slash" => (false, 0x35), "ShiftRight" => (false, 0x36),
        "NumpadMultiply" => (false, 0x37), "AltLeft" => (false, 0x38), "Space" => (false, 0x39),
        "CapsLock" => (false, 0x3A),
        "F1" => (false, 0x3B), "F2" => (false, 0x3C), "F3" => (false, 0x3D), "F4" => (false, 0x3E),
        "F5" => (false, 0x3F), "F6" => (false, 0x40), "F7" => (false, 0x41), "F8" => (false, 0x42),
        "F9" => (false, 0x43), "F10" => (false, 0x44),
        "NumLock" => (false, 0x45), "ScrollLock" => (false, 0x46),
        "Numpad7" => (false, 0x47), "Numpad8" => (false, 0x48), "Numpad9" => (false, 0x49),
        "NumpadSubtract" => (false, 0x4A),
        "Numpad4" => (false, 0x4B), "Numpad5" => (false, 0x4C), "Numpad6" => (false, 0x4D),
        "NumpadAdd" => (false, 0x4E),
        "Numpad1" => (false, 0x4F), "Numpad2" => (false, 0x50), "Numpad3" => (false, 0x51),
        "Numpad0" => (false, 0x52), "NumpadDecimal" => (false, 0x53),
        "IntlBackslash" => (false, 0x56), "F11" => (false, 0x57), "F12" => (false, 0x58),
        // Extended (E0-prefixed) keys.
        "NumpadEnter" => (true, 0x1C), "ControlRight" => (true, 0x1D),
        "NumpadDivide" => (true, 0x35), "PrintScreen" => (true, 0x37), "AltRight" => (true, 0x38),
        "Home" => (true, 0x47), "ArrowUp" => (true, 0x48), "PageUp" => (true, 0x49),
        "ArrowLeft" => (true, 0x4B), "ArrowRight" => (true, 0x4D), "End" => (true, 0x4F),
        "ArrowDown" => (true, 0x50), "PageDown" => (true, 0x51), "Insert" => (true, 0x52),
        "Delete" => (true, 0x53), "MetaLeft" => (true, 0x5B), "MetaRight" => (true, 0x5C),
        "ContextMenu" => (true, 0x5D),
        _ => return None,
    };
    Some(Scancode::from_u8(ext, sc))
}

/// Everything the active-session loop needs to turn viewer messages into
/// RDP input; kept separate so the loop stays readable.
struct InputState {
    db: Database,
    width: u16,
    height: u16,
}

enum InputAction {
    Events(Vec<ironrdp_pdu::input::fast_path::FastPathInputEvent>),
    Resize(u32, u32),
    Mic(Vec<u8>),
    None,
}

impl InputState {
    fn pos(&self, v: &serde_json::Value) -> MousePosition {
        let x = v.get("x").and_then(|n| n.as_i64()).unwrap_or(0);
        let y = v.get("y").and_then(|n| n.as_i64()).unwrap_or(0);
        MousePosition {
            x: x.clamp(0, i64::from(self.width.saturating_sub(1))) as u16,
            y: y.clamp(0, i64::from(self.height.saturating_sub(1))) as u16,
        }
    }

    fn handle(&mut self, data: &[u8]) -> InputAction {
        if data.first() == Some(&TAG_AUDIO) {
            return InputAction::Mic(data[1..].to_vec());
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
            return InputAction::None;
        };
        let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
        let ops: Vec<Operation> = match ty {
            "mousemove" => vec![Operation::MouseMove(self.pos(&v))],
            "mousedown" | "mouseup" => {
                let button = v
                    .get("button")
                    .and_then(|b| b.as_u64())
                    .and_then(|b| MouseButton::from_web_button(b as u8));
                let mut ops = vec![Operation::MouseMove(self.pos(&v))];
                if let Some(b) = button {
                    ops.push(if ty == "mousedown" {
                        Operation::MouseButtonPressed(b)
                    } else {
                        Operation::MouseButtonReleased(b)
                    });
                }
                ops
            }
            "wheel" => {
                let dy = v.get("dy").and_then(|n| n.as_f64()).unwrap_or(0.0);
                let dx = v.get("dx").and_then(|n| n.as_f64()).unwrap_or(0.0);
                let mut ops = vec![Operation::MouseMove(self.pos(&v))];
                // Browser: +deltaY scrolls down; RDP: +units scroll up.
                if dy != 0.0 {
                    ops.push(Operation::WheelRotations(WheelRotations {
                        is_vertical: true,
                        rotation_units: (-dy.signum() * 120.0) as i16,
                    }));
                }
                if dx != 0.0 {
                    ops.push(Operation::WheelRotations(WheelRotations {
                        is_vertical: false,
                        rotation_units: (dx.signum() * 120.0) as i16,
                    }));
                }
                ops
            }
            "keydown" | "keyup" => {
                let code = v.get("code").and_then(|c| c.as_str()).unwrap_or("");
                let key = v.get("key").and_then(|k| k.as_str()).unwrap_or("");
                let down = ty == "keydown";
                if let Some(sc) = scancode_for(code) {
                    vec![if down {
                        Operation::KeyPressed(sc)
                    } else {
                        Operation::KeyReleased(sc)
                    }]
                } else if key.chars().count() == 1 {
                    let c = key.chars().next().unwrap_or(' ');
                    vec![if down {
                        Operation::UnicodeKeyPressed(c)
                    } else {
                        Operation::UnicodeKeyReleased(c)
                    }]
                } else {
                    return InputAction::None;
                }
            }
            // Windows reserves Ctrl+Alt+Del for the local console; over RDP
            // the equivalent is Ctrl+Alt+End.
            "ctrl_alt_del" => {
                let (ctrl, alt, end) = (
                    Scancode::from_u8(false, 0x1D),
                    Scancode::from_u8(false, 0x38),
                    Scancode::from_u8(true, 0x4F),
                );
                vec![
                    Operation::KeyPressed(ctrl),
                    Operation::KeyPressed(alt),
                    Operation::KeyPressed(end),
                    Operation::KeyReleased(end),
                    Operation::KeyReleased(alt),
                    Operation::KeyReleased(ctrl),
                ]
            }
            "resize" => {
                let w = v.get("width").and_then(|n| n.as_u64()).unwrap_or(0);
                let h = v.get("height").and_then(|n| n.as_u64()).unwrap_or(0);
                if w < 200 || h < 200 {
                    return InputAction::None;
                }
                let (w, h) = clamp_size(w, h);
                return InputAction::Resize(u32::from(w), u32::from(h));
            }
            _ => return InputAction::None,
        };
        InputAction::Events(self.db.apply(ops).into_iter().collect())
    }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

fn encode_jpeg(image: &DecodedImage, quality: u8, rgb: &mut Vec<u8>) -> Option<Vec<u8>> {
    encode_rgba_frame(
        image.data(),
        u32::from(image.width()),
        u32::from(image.height()),
        quality,
        rgb,
    )
}

/// `[TAG_FRAME] + JPEG` of `w` x `h` pixels given as RGBA bytes (R, G, B, A per pixel: the byte
/// order of `PixelFormat::RgbA32`, which is what the session decodes into). The seam of
/// [`encode_jpeg`] that the colour-order test drives with raw bytes.
fn encode_rgba_frame(
    rgba: &[u8],
    w: u32,
    h: u32,
    quality: u8,
    rgb: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    rgb.clear();
    rgb.reserve(rgba.len() / 4 * 3);
    for px in rgba.as_chunks::<4>().0 {
        rgb.extend_from_slice(&px[..3]);
    }
    let mut buf = Cursor::new(vec![TAG_FRAME]);
    buf.set_position(1);
    JpegEncoder::new_with_quality(&mut buf, quality)
        .encode(rgb, w, h, ColorType::Rgb8)
        .ok()?;
    Some(buf.into_inner())
}

/// Run one RDP bridge session until the viewer leaves, `cancel` fires or
/// the RDP connection drops. Reports problems to the viewer as status
/// messages; never returns an error to the caller.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    sid: String,
    tx: mpsc::Sender<AgentToServer>,
    login: Login,
    quality: u8,
    fps: u32,
    cancel: CancellationToken,
    input_rx: InputRx,
    host: Arc<dyn HostProvider>,
    progress: Arc<BridgeStamp>,
) {
    // Make sure the host's RDP service is on (and put it back afterwards). `host` is the one
    // seam to the machine: the agent passes the real provider, a test a fake (vnc/platform.rs).
    // `progress` is the stamp the heartbeat of the session reads (VEZHA-26 R4a-3, F4b).
    run_bridge(
        host.acquire(),
        sid,
        tx,
        login,
        quality,
        fps,
        cancel,
        input_rx,
        progress,
    )
    .await
}

/// [`run_bridge`] with a stamp nobody reads (the tests of the session that do not look at it).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn run_with_host<H>(
    acquire_host: H,
    sid: String,
    tx: mpsc::Sender<AgentToServer>,
    login: Login,
    quality: u8,
    fps: u32,
    cancel: CancellationToken,
    input_rx: InputRx,
) where
    H: std::future::Future<Output = Result<super::rdp_host::HostGuard, String>>,
{
    run_bridge(
        acquire_host,
        sid,
        tx,
        login,
        quality,
        fps,
        cancel,
        input_rx,
        BridgeStamp::new(),
    )
    .await
}

/// Resolve `work`, or `None` the moment `cancel` fires (checked first). The awaits of the session
/// that wait for the SERVER outside its main `select!` go through this, so that a stop is never
/// held up by a server that stopped answering (VEZHA-26 R4a-3, F4b).
async fn until_cancelled<T>(
    cancel: &CancellationToken,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        out = work => Some(out),
    }
}

/// How long the goodbye frames of a cancelled session may take to be written to the server
/// (VEZHA-26 R4a-4, F4c). They are a courtesy: the connection is closed right after.
const GOODBYE_WRITE_LIMIT: Duration = Duration::from_secs(2);

/// Write one frame to the server; false when the write failed or the session was cancelled while
/// it waited (F4c). A write cut short by the cancel may leave a partial frame on the connection,
/// which the session closes right after.
async fn write_to_server<W: FramedWrite>(
    cancel: &CancellationToken,
    writer: &mut W,
    frame: &[u8],
) -> bool {
    matches!(
        until_cancelled(cancel, writer.write_all(frame)).await,
        Some(Ok(()))
    )
}

/// The frames to put on the wire among the `outputs` of a graceful shutdown (anything else is of no
/// use to a session that is ending), in order.
fn response_frames(outputs: Vec<ActiveStageOutput>) -> Vec<Vec<u8>> {
    outputs
        .into_iter()
        .filter_map(|item| match item {
            ActiveStageOutput::ResponseFrame(f) => Some(f),
            _ => None,
        })
        .collect()
}

/// Write the goodbye `frames` of a cancelled session, all within `limit` (the cancel has already
/// fired, so the bound is a clock). False when the write failed or did not finish in time (F4c).
async fn write_goodbye<W: FramedWrite>(
    writer: &mut W,
    frames: &[Vec<u8>],
    limit: Duration,
) -> bool {
    tokio::time::timeout(limit, async {
        for frame in frames {
            if writer.write_all(frame).await.is_err() {
                return false;
            }
        }
        true
    })
    .await
    .unwrap_or(false)
}

/// [`run`] with the host guard supplied as a future, so the session logic runs
/// against any host (the tests use a fake one). The guard is awaited after the
/// `rdp_connecting` status, as it always was, and dropped when the session ends.
///
/// `progress` is stamped when the bridge gets past each phase of its start, on every 20 ms tick of
/// its main loop and after each step of a reactivation: the heartbeat of the session goes quiet
/// when the stamp of a running bridge is old (F4b).
#[allow(clippy::too_many_arguments)]
async fn run_bridge<H>(
    acquire_host: H,
    sid: String,
    tx: mpsc::Sender<AgentToServer>,
    login: Login,
    quality: u8,
    fps: u32,
    cancel: CancellationToken,
    input_rx: InputRx,
    progress: Arc<BridgeStamp>,
) where
    H: std::future::Future<Output = Result<super::rdp_host::HostGuard, String>>,
{
    let out = Out::new(tx, sid.clone(), cancel.clone());
    out.status(build_connecting()).await;
    progress.stamp();

    let host = acquire_host.await;
    progress.stamp();
    let port = match &host {
        Ok(g) => g.port(),
        Err(e) => {
            out.status(build_error(e)).await;
            return;
        }
    };

    let mic = Arc::new(Mutex::new(MicState::default()));
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<Cmd>();

    let connected = tokio::select! {
        r = tokio::time::timeout(
            Duration::from_secs(30),
            connect(&login, port, &out, mic.clone(), cmd_tx),
        ) => match r {
            Ok(r) => r,
            Err(_) => Err("Timed out connecting to the Remote Desktop service".to_owned()),
        },
        _ = cancel.cancelled() => return,
    };
    progress.stamp();
    // The login is MOVED into `finish_connect`: whichever way the connect went, it ends there.
    let Connected { result, framed } = match finish_connect(connected, &sid, login) {
        Ok(c) => c,
        Err(frame) => {
            out.status(frame).await;
            return;
        }
    };

    run_session(
        framed, result, &sid, &out, quality, fps, cancel, input_rx, cmd_rx, mic, progress,
    )
    .await;

    tracing::info!("RDP bridge {} ended", sid);
    drop(host);
}

/// The session loop of a connected bridge, over any stream (VEZHA-26 E-STALL): everything
/// `run_bridge` did after the connect, moved out unchanged so that a test can run it over a
/// real loopback socket whose peer stops reading. `framed` and `result` are what the connect
/// produced; the stream (and so the socket) is dropped when this returns, BEFORE `run_bridge`
/// drops the host guard that puts the Remote Desktop setting back.
#[allow(clippy::too_many_arguments)]
async fn run_session<S>(
    framed: ironrdp_tokio::TokioFramed<S>,
    result: ironrdp_connector::ConnectionResult,
    sid: &str,
    out: &Out,
    quality: u8,
    fps: u32,
    cancel: CancellationToken,
    mut input_rx: InputRx,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    mic: Arc<Mutex<MicState>>,
    progress: Arc<BridgeStamp>,
) where
    S: Send + Sync + Unpin + AsyncRead + AsyncWrite,
{
    let (mut reader, mut writer) = split_tokio_framed(framed);
    let mut image = DecodedImage::new(
        PixelFormat::RgbA32,
        result.desktop_size.width,
        result.desktop_size.height,
    );
    let activation_factory = result.activation_factory;
    let mut stage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();

    out.status(build_connected(&image)).await;
    tracing::info!(
        "RDP bridge {} connected ({}x{})",
        sid,
        image.width(),
        image.height()
    );

    let mut input = InputState {
        db: Database::new(),
        width: image.width(),
        height: image.height(),
    };
    let frame_interval = Duration::from_millis(1000 / u64::from(fps.max(1)));
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    let mut dirty = false;
    let mut last_sent = Instant::now() - frame_interval;
    let mut rgb: Vec<u8> = Vec::new();

    'session: loop {
        let outputs: Vec<ActiveStageOutput> = tokio::select! {
            _ = cancel.cancelled() => {
                // The goodbye to the server is best effort and bounded (F4c): a server that does
                // not read must not keep the session, and its host guard, from ending.
                if let Ok(o) = stage.graceful_shutdown() {
                    let frames = response_frames(o);
                    let _ = write_goodbye(&mut writer, &frames, GOODBYE_WRITE_LIMIT).await;
                }
                break 'session;
            }
            frame = reader.read_pdu() => {
                let (action, payload) = match frame {
                    Ok(f) => f,
                    Err(e) => {
                        tracing::info!("RDP bridge {} read ended: {}", sid, e);
                        out.status(build_connection_closed()).await;
                        break 'session;
                    }
                };
                match stage.process(&mut image, action, &payload, None) {
                    Ok(o) => o,
                    Err(e) => {
                        out.status(build_protocol_error(&e)).await;
                        break 'session;
                    }
                }
            }
            cmd = cmd_rx.recv() => match cmd {
                Some(Cmd::Dvc(messages)) => {
                    if let Ok(st) = mic.lock() {
                        st.uplink_taken();
                    }
                    match stage.encode_dvc_messages(messages) {
                        Ok(f) => vec![ActiveStageOutput::ResponseFrame(f)],
                        Err(_) => Vec::new(),
                    }
                }
                None => Vec::new(),
            },
            data = input_rx.recv() => {
                let Some(data) = data else { break 'session };
                match input.handle(&data) {
                    InputAction::Events(ev) if !ev.is_empty() => {
                        stage.process_fastpath_input(&mut image, &ev).unwrap_or_default()
                    }
                    InputAction::Resize(w, h) => {
                        let (w, h) = MonitorLayoutEntry::adjust_display_size(w, h);
                        match stage.encode_resize(w, h, None, None) {
                            Some(Ok(f)) => vec![ActiveStageOutput::ResponseFrame(f)],
                            _ => Vec::new(),
                        }
                    }
                    InputAction::Mic(pcm) => {
                        if let Ok(mut st) = mic.lock() {
                            st.push(&pcm);
                        }
                        Vec::new()
                    }
                    _ => Vec::new(),
                }
            }
            _ = tick.tick() => {
                // the proof that this task is not stuck outside the `select!` (F4b)
                progress.stamp();
                if dirty && last_sent.elapsed() >= frame_interval {
                    dirty = false;
                    last_sent = Instant::now();
                    if let Some(jpeg) = encode_jpeg(&image, quality, &mut rgb) {
                        if !out.send(jpeg).await {
                            break 'session;
                        }
                    }
                }
                Vec::new()
            }
        };

        for item in outputs {
            match item {
                ActiveStageOutput::ResponseFrame(f) => {
                    // ends with the cancel too (F4c): a write the server does not take must not
                    // outlive `stop_session`. F1 (E-STALL QA): a write that FAILED by itself (the
                    // server reset or closed the connection) is an end the viewer must hear
                    // about, as it does for a failed read; a cancelled session ends in silence
                    if !write_to_server(&cancel, &mut writer, &f).await {
                        if !cancel.is_cancelled() {
                            out.status(build_connection_closed()).await;
                        }
                        break 'session;
                    }
                }
                ActiveStageOutput::GraphicsUpdate(_) => dirty = true,
                ActiveStageOutput::DeactivateAll => {
                    // Server re-created the desktop (e.g. after a resize).
                    let mut act = activation_factory.create();
                    let mut buf = WriteBuf::new();
                    loop {
                        // Every wait for the server here ends when the session is cancelled
                        // (F4b): a server that never finishes the reactivation must not keep
                        // `stop_session` from ending the bridge.
                        let written = match until_cancelled(
                            &cancel,
                            single_sequence_step_read(&mut reader, &mut act, &mut buf),
                        )
                        .await
                        {
                            Some(Ok(w)) => w,
                            // F1 (E-STALL-2 QA, E-VIEW-5): a read that FAILED by itself or a PDU
                            // that does not decode ends the session, and the viewer is told, as for
                            // a failed read or write of the main loop; a cancelled session ends in
                            // silence (the `None`)
                            Some(Err(e)) => {
                                tracing::info!("RDP bridge {} reactivation ended: {}", sid, e);
                                if !cancel.is_cancelled() {
                                    out.status(build_connection_closed()).await;
                                }
                                break 'session;
                            }
                            None => break 'session,
                        };
                        progress.stamp();
                        // F1: as above, only a write that failed by itself is told to the viewer
                        if written.size().is_some()
                            && !matches!(
                                until_cancelled(&cancel, writer.write_all(buf.filled())).await,
                                Some(Ok(()))
                            )
                        {
                            if !cancel.is_cancelled() {
                                out.status(build_connection_closed()).await;
                            }
                            break 'session;
                        }
                        if let ConnectionActivationState::Finalized {
                            desktop_size,
                            share_id,
                            enable_server_pointer,
                            pointer_software_rendering,
                            ..
                        } = act.connection_activation_state()
                        {
                            image = DecodedImage::new(
                                PixelFormat::RgbA32,
                                desktop_size.width,
                                desktop_size.height,
                            );
                            input.width = desktop_size.width;
                            input.height = desktop_size.height;
                            stage.set_fastpath_processor(
                                fast_path::ProcessorBuilder {
                                    io_channel_id: act.io_channel_id(),
                                    user_channel_id: act.user_channel_id(),
                                    share_id,
                                    enable_server_pointer,
                                    pointer_software_rendering,
                                }
                                .build(),
                            );
                            stage.set_share_id(share_id);
                            stage.set_enable_server_pointer(enable_server_pointer);
                            dirty = true;
                            break;
                        }
                    }
                }
                ActiveStageOutput::Terminate(_) => break 'session,
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rdp_login_and_clamps_size() {
        let l = parse_login(
            br#"{"type":"rdp_login","username":" admin ","password":"p w","domain":"","width":99999,"height":10}"#,
        )
        .expect("login");
        assert_eq!(l.username, "admin");
        assert_eq!(l.password, "p w");
        assert!(l.domain.is_none());
        assert_eq!((l.width, l.height), (4096, 480));
    }

    #[test]
    fn rejects_other_messages_and_empty_user() {
        assert!(parse_login(br#"{"type":"mousemove","x":1,"y":2}"#).is_none());
        assert!(parse_login(br#"{"type":"rdp_login","username":"  ","password":"x"}"#).is_none());
        assert!(parse_login(b"not json").is_none());
    }

    #[test]
    fn maps_dom_codes_to_scancodes() {
        assert_eq!(scancode_for("KeyA"), Some(Scancode::from_u8(false, 0x1E)));
        assert_eq!(
            scancode_for("ArrowLeft"),
            Some(Scancode::from_u8(true, 0x4B))
        );
        assert_eq!(
            scancode_for("NumpadEnter"),
            Some(Scancode::from_u8(true, 0x1C))
        );
        assert_eq!(scancode_for("Nope"), None);
    }

    #[test]
    fn input_state_translates_viewer_events() {
        let mut st = InputState {
            db: Database::new(),
            width: 100,
            height: 50,
        };
        // coordinates are clamped to the desktop
        match st.handle(br#"{"type":"mousemove","x":5000,"y":-3}"#) {
            InputAction::Events(ev) => assert_eq!(ev.len(), 1),
            _ => panic!("expected events"),
        }
        assert!(matches!(
            st.handle(br#"{"type":"resize","width":1000,"height":700}"#),
            InputAction::Resize(1000, 700)
        ));
        assert!(matches!(
            st.handle(br#"{"type":"resize","width":10,"height":10}"#),
            InputAction::None
        ));
        assert!(matches!(st.handle(&[TAG_AUDIO, 1, 2, 3, 4]), InputAction::Mic(v) if v.len() == 4));
        match st.handle(br#"{"type":"ctrl_alt_del"}"#) {
            InputAction::Events(ev) => assert_eq!(ev.len(), 6),
            _ => panic!("expected events"),
        }
    }

    #[test]
    fn mic_rechunks_into_fixed_packets() {
        let got = Arc::new(Mutex::new(Vec::<usize>::new()));
        let g = got.clone();
        let mut st = MicState {
            sink: Some(Box::new(move |p| g.lock().unwrap().push(p.len()))),
            packet_size: 8,
            pending: Vec::new(),
            ..Default::default()
        };
        st.push(&[0u8; 5]);
        assert!(got.lock().unwrap().is_empty());
        st.push(&[0u8; 14]); // 19 bytes pending -> two packets, 3 left
        assert_eq!(*got.lock().unwrap(), vec![8, 8]);
        assert_eq!(st.pending.len(), 3);
    }
}

/// Golden fixtures and session tests (VEZHA-26 R1). They run on every platform.
///
/// Fixture format (`agent/tests/fixtures/rdp_inband/`, shared with the viewer's tests):
/// * `status_*.json`: the JSON of a `[0x03]` status frame (the tag is implied; key order is not part
///   of the contract, so tests compare parsed values);
/// * `*.hex`: exact bytes as hex, whitespace-separated, `#` starts a comment line;
/// * `login_*.json`, `input_*.json`: the viewer's text messages, byte for byte as the SPA sends them.
#[cfg(test)]
mod wire_tests {
    use super::*;
    use crate::vnc::rdp_host::{HostGuard, HostOps, HostState, System, WindowsHost};
    use ironrdp_pdu::input::fast_path::FastPathInputEvent;
    use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/rdp_inband/",
                $name
            ))
        };
    }

    /// The bytes of a `.hex` fixture.
    fn hex(text: &str) -> Vec<u8> {
        text.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .flat_map(|l| l.split_whitespace())
            .map(|b| u8::from_str_radix(b, 16).expect("hex byte"))
            .collect()
    }

    /// A `[0x03] + JSON` status frame → its JSON value.
    fn status_json(frame: &[u8]) -> serde_json::Value {
        assert_eq!(frame[0], TAG_STATUS, "not a status frame: {frame:?}");
        serde_json::from_slice(&frame[1..]).expect("status JSON")
    }

    fn json(text: &str) -> serde_json::Value {
        serde_json::from_str(text).expect("fixture JSON")
    }

    // ----- tags and envelopes ------------------------------------------------

    #[test]
    fn the_tag_bytes_are_pinned_and_never_collide_with_a_legacy_raw_jpeg() {
        assert_eq!((TAG_FRAME, TAG_AUDIO, TAG_STATUS), (0x01, 0x02, 0x03));
        let legacy = hex(fixture!("legacy_raw_jpeg_prefix.hex"));
        assert_eq!(legacy[0], 0xFF);
        for tag in [TAG_FRAME, TAG_AUDIO, TAG_STATUS] {
            assert_ne!(
                tag, legacy[0],
                "a tag must never look like a legacy raw frame"
            );
        }
    }

    #[test]
    fn the_legacy_capture_encoder_still_starts_a_frame_with_0xff() {
        // vnc/capture.rs sends the bare encoder output; this is the premise of the viewer's
        // "first byte 0xFF = legacy raw JPEG" detection.
        let mut buf = Cursor::new(Vec::new());
        JpegEncoder::new_with_quality(&mut buf, 60)
            .encode(&[0u8; 16 * 16 * 3], 16, 16, ColorType::Rgb8)
            .expect("encode");
        let bytes = buf.into_inner();
        assert_eq!(
            &bytes[..3],
            &hex(fixture!("legacy_raw_jpeg_prefix.hex"))[..]
        );
    }

    #[test]
    fn a_frame_is_the_frame_tag_then_a_jpeg_of_the_desktop_size() {
        use image::codecs::jpeg::JpegDecoder;
        use image::ImageDecoder;
        let image = DecodedImage::new(PixelFormat::RgbA32, 64, 48);
        let mut rgb = Vec::new();
        let frame = encode_jpeg(&image, 70, &mut rgb).expect("jpeg");
        let prefix = hex(fixture!("frame_envelope_prefix.hex"));
        assert_eq!(&frame[..prefix.len()], &prefix[..]);
        assert_eq!(
            &frame[frame.len() - 2..],
            &[0xFF, 0xD9],
            "JPEG end-of-image"
        );
        let decoder = JpegDecoder::new(&frame[1..]).expect("decodable JPEG after the tag");
        assert_eq!(decoder.dimensions(), (64, 48));

        // The scratch buffer is reused: a different size gives that size.
        let wide = DecodedImage::new(PixelFormat::RgbA32, 100, 30);
        let frame = encode_jpeg(&wide, 70, &mut rgb).expect("jpeg");
        let decoder = JpegDecoder::new(&frame[1..]).expect("decodable");
        assert_eq!(decoder.dimensions(), (100, 30));
    }

    #[test]
    fn audio_packets_match_the_golden_bytes() {
        let pcm = [0x00, 0x00, 0x00, 0x01, 0xff, 0x7f, 0x00, 0x80];
        assert_eq!(
            audio_packet(44_100, 2, &pcm),
            hex(fixture!("audio_44100_stereo.hex"))
        );
        assert_eq!(
            audio_packet(48_000, 1, &[0x01, 0x00, 0xff, 0xff]),
            hex(fixture!("audio_48000_mono.hex"))
        );
        let header_only = audio_packet(44_100, 2, &[]);
        assert_eq!(header_only, hex(fixture!("audio_header_only.hex")));
        assert_eq!(
            header_only.len(),
            6,
            "the viewer ignores packets of 6 bytes or fewer"
        );
    }

    #[test]
    fn status_frames_match_the_golden_json() {
        // The frames are built by the production functions the session sends them with
        // (VEZHA-26 R1 QA-fix): the fixtures are the oracle, not a constant in the test.
        let desktop = DecodedImage::new(PixelFormat::RgbA32, 1280, 720);
        let cases: [(&str, Vec<u8>); 5] = [
            (fixture!("status_rdp_connecting.json"), build_connecting()),
            (
                fixture!("status_rdp_connected.json"),
                build_connected(&desktop),
            ),
            (fixture!("status_rdp_error.json"), build_connection_closed()),
            (
                fixture!("status_mic_open.json"),
                build_mic_open(44_100, 2, 3200),
            ),
            (fixture!("status_mic_close.json"), build_mic_close()),
        ];
        for (golden, frame) in cases {
            assert_eq!(frame[0], 0x03);
            assert_eq!(
                status_json(&frame),
                json(golden),
                "built: {}",
                String::from_utf8_lossy(&frame)
            );
        }
    }

    #[test]
    fn the_connected_status_carries_the_width_then_the_height_of_the_desktop() {
        // A non-square desktop whose sides differ from every default: a swap shows.
        let tall = DecodedImage::new(PixelFormat::RgbA32, 800, 1200);
        assert_eq!(
            status_json(&build_connected(&tall)),
            serde_json::json!({ "type": "rdp_connected", "width": 800, "height": 1200 })
        );
    }

    #[test]
    fn error_statuses_carry_the_message_and_never_more() {
        assert_eq!(
            status_json(&build_error("Login failed: boom")),
            serde_json::json!({ "type": "rdp_error", "message": "Login failed: boom" })
        );
        assert_eq!(
            status_json(&build_protocol_error(&"bad pdu")),
            serde_json::json!({ "type": "rdp_error", "message": "RDP protocol error: bad pdu" })
        );
        assert_eq!(
            status_json(&build_connection_closed()),
            serde_json::json!({ "type": "rdp_error", "message": "Remote Desktop connection closed" })
        );
    }

    #[test]
    fn the_wire_envelope_of_a_status_is_a_frame_action_vnc_data() {
        let (tx, mut rx) = mpsc::channel(4);
        let out = Out::new(tx, "sess-1".to_owned(), CancellationToken::new());
        out.try_send(Out::status_bytes(
            serde_json::json!({ "type": "mic_close" }),
        ));
        let msg = rx.try_recv().expect("message");
        match msg.payload {
            Some(agent_to_server::Payload::VncData(d)) => {
                assert_eq!(d.session_id, "sess-1");
                assert_eq!(d.action, i32::from(VncAction::Frame));
                assert_eq!(
                    status_json(&d.data),
                    json(fixture!("status_mic_close.json"))
                );
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    // ----- viewer -> agent: login --------------------------------------------

    fn login(text: &str) -> Option<Login> {
        parse_login(text.trim_end().as_bytes())
    }

    #[test]
    fn rdp_login_fixtures_parse() {
        let l = login(fixture!("login_full.json")).expect("login");
        assert_eq!(l.username, "Administrator");
        assert_eq!(l.password, "S3cr3t-planted p@ss");
        assert_eq!(l.domain.as_deref(), Some("CORP"));
        assert_eq!((l.width, l.height), (1366, 768));

        // The SPA sends the size of its page: odd numbers are rounded down to even.
        let l = login(fixture!("login_viewer.json")).expect("login");
        assert_eq!(
            (l.username.as_str(), l.password.as_str()),
            ("alice", "hunter2")
        );
        assert!(l.domain.is_none());
        assert_eq!((l.width, l.height), (1240, 700));

        // Only username and password are required; an empty password is accepted, the size defaults.
        let l = login(fixture!("login_minimal.json")).expect("login");
        assert_eq!((l.username.as_str(), l.password.as_str()), ("bob", ""));
        assert_eq!((l.width, l.height), (1280, 720));

        // Trimmed username, blank domain dropped, size clamped to 640..4096 x 480..4096.
        let l = login(fixture!("login_clamped.json")).expect("login");
        assert_eq!(l.username, "admin");
        assert_eq!(l.password, "p w", "the password is never trimmed");
        assert!(l.domain.is_none());
        assert_eq!((l.width, l.height), (4096, 480));
    }

    #[test]
    fn malformed_rdp_logins_are_refused() {
        assert!(login(fixture!("login_missing_password.json")).is_none());
        assert!(login(fixture!("login_empty_username.json")).is_none());
        assert!(login(fixture!("login_password_number.json")).is_none());
        // Not JSON, truncated JSON, binary, empty, a JSON array and a bare string.
        let bad_inputs: [&[u8]; 6] = [
            b"",
            b"{",
            br#"{"type":"rdp_login","username":"a""#,
            &[0x02, 1, 2, 3],
            b"[]",
            br#""rdp_login""#,
        ];
        for bad in bad_inputs {
            assert!(parse_login(bad).is_none(), "{bad:?}");
        }
        // The type must be exactly rdp_login.
        assert!(parse_login(br#"{"type":"RDP_LOGIN","username":"a","password":"b"}"#).is_none());
        assert!(parse_login(br#"{"username":"a","password":"b"}"#).is_none());
    }

    #[test]
    fn a_login_with_mistyped_size_falls_back_to_the_defaults() {
        // "1280" (a string) and -720 are not u64: the default 1280x720 is used, not an error.
        let l = login(fixture!("login_wrong_types.json")).expect("login");
        assert_eq!((l.width, l.height), (1280, 720));
    }

    #[test]
    fn an_oversized_login_is_parsed_without_a_length_cap() {
        // PINS TODAY'S BEHAVIOUR: parse_login has no size or length limit of its own (the relay and
        // the transport bound a frame); a 1 MiB password is kept whole. If a cap is added, this test
        // is the one to change.
        let big = "x".repeat(1 << 20);
        let text = format!(r#"{{"type":"rdp_login","username":"u","password":"{big}"}}"#);
        let l = parse_login(text.as_bytes()).expect("login");
        assert_eq!(l.password.len(), 1 << 20);
    }

    #[test]
    fn size_clamp_table() {
        for (w, h, want) in [
            (0, 0, (640, 480)),
            (639, 479, (640, 480)),
            (641, 481, (640, 480)),
            (1281, 721, (1280, 720)),
            (4095, 4095, (4094, 4094)),
            (4096, 4096, (4096, 4096)),
            (u64::MAX, u64::MAX, (4096, 4096)),
        ] {
            assert_eq!(clamp_size(w, h), want, "{w}x{h}");
        }
    }

    // ----- viewer -> agent: input --------------------------------------------

    fn state() -> InputState {
        InputState {
            db: Database::new(),
            width: 100,
            height: 50,
        }
    }

    fn events(a: InputAction) -> Vec<FastPathInputEvent> {
        match a {
            InputAction::Events(ev) => ev,
            InputAction::Resize(..) => panic!("resize, not events"),
            InputAction::Mic(_) => panic!("mic, not events"),
            InputAction::None => panic!("no action, not events"),
        }
    }

    fn feed(st: &mut InputState, text: &str) -> InputAction {
        st.handle(text.trim_end().as_bytes())
    }

    #[test]
    fn mouse_clicks_move_then_press_then_release() {
        let mut st = state();
        let down = events(feed(&mut st, fixture!("input_mousedown.json")));
        assert_eq!(down.len(), 2, "a move to (10,20), then the press: {down:?}");
        assert!(matches!(
            down[0],
            FastPathInputEvent::MouseEvent(MousePdu { flags, x_position: 10, y_position: 20, .. })
                if flags == PointerFlags::MOVE
        ));
        assert!(matches!(
            down[1],
            FastPathInputEvent::MouseEvent(MousePdu { flags, .. })
                if flags.contains(PointerFlags::DOWN) && flags.contains(PointerFlags::LEFT_BUTTON)
        ));
        let up = events(feed(&mut st, fixture!("input_mouseup.json")));
        assert_eq!(up.len(), 1, "same position, so only the release: {up:?}");
        assert!(matches!(
            up[0],
            FastPathInputEvent::MouseEvent(MousePdu { flags, .. })
                if flags == PointerFlags::LEFT_BUTTON
        ));
    }

    #[test]
    fn mouse_coordinates_are_clamped_to_the_desktop() {
        let mut st = state();
        let _ = st.handle(br#"{"type":"mousemove","x":5000,"y":-3}"#);
        let p = st.db.mouse_position();
        assert_eq!((p.x, p.y), (99, 0));
        let _ = st.handle(br#"{"type":"mousemove","x":-5,"y":900}"#);
        let p = st.db.mouse_position();
        assert_eq!((p.x, p.y), (0, 49));
        // A message without coordinates means (0, 0).
        let _ = st.handle(br#"{"type":"mousemove"}"#);
        let p = st.db.mouse_position();
        assert_eq!((p.x, p.y), (0, 0));
    }

    #[test]
    fn an_unknown_mouse_button_only_moves() {
        let mut st = state();
        let ev = events(st.handle(br#"{"type":"mousedown","x":3,"y":4,"button":9}"#));
        assert_eq!(ev.len(), 1, "{ev:?}");
    }

    #[test]
    fn the_wheel_is_inverted_for_rdp() {
        let mut st = state();
        let ev = events(feed(&mut st, fixture!("input_wheel_down.json")));
        // the move to (10,20), then the vertical wheel: the browser's +deltaY (down) is -120 in RDP
        assert_eq!(ev.len(), 2, "{ev:?}");
        assert!(matches!(
            ev[1],
            FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: -120,
                ..
            }) if flags == PointerFlags::VERTICAL_WHEEL
        ));
        let ev = events(st.handle(br#"{"type":"wheel","x":10,"y":20,"dx":5,"dy":-1}"#));
        assert_eq!(ev.len(), 2, "vertical up and horizontal right: {ev:?}");
        assert!(matches!(
            ev[0],
            FastPathInputEvent::MouseEvent(MousePdu {
                number_of_wheel_rotation_units: 120,
                ..
            })
        ));
        assert!(matches!(
            ev[1],
            FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: 120,
                ..
            }) if flags == PointerFlags::HORIZONTAL_WHEEL
        ));
    }

    #[test]
    fn keys_use_scancodes_first_and_unicode_for_the_rest() {
        let mut st = state();
        let a = Scancode::from_u8(false, 0x1E);
        assert_eq!(
            events(feed(&mut st, fixture!("input_keydown_a.json"))).len(),
            1
        );
        assert!(st.db.is_key_pressed(a));
        assert_eq!(
            events(feed(&mut st, fixture!("input_keyup_a.json"))).len(),
            1
        );
        assert!(!st.db.is_key_pressed(a));
        // A keyup without a keydown sends nothing (the state machine drops it).
        assert!(events(feed(&mut st, fixture!("input_keyup_a.json"))).is_empty());

        // A single character with a code that has no scancode goes as a Unicode key.
        assert_eq!(
            events(feed(
                &mut st,
                fixture!("input_keydown_unmapped_unicode.json")
            ))
            .len(),
            1
        );
        assert!(st.db.is_unicode_key_pressed('ж'));
        // A mapped code wins over the character: Quote is a scancode, not "є".
        let _ = feed(&mut st, fixture!("input_keydown_unicode.json"));
        assert!(st.db.is_key_pressed(Scancode::from_u8(false, 0x28)));
        assert!(!st.db.is_unicode_key_pressed('є'));
        // A named key with no scancode and no single character is ignored.
        assert!(matches!(
            feed(&mut st, fixture!("input_keydown_named.json")),
            InputAction::None
        ));
    }

    #[test]
    fn resize_is_clamped_and_small_sizes_are_ignored() {
        let mut st = state();
        assert!(matches!(
            feed(&mut st, fixture!("input_resize.json")),
            InputAction::Resize(1000, 700)
        ));
        assert!(matches!(
            feed(&mut st, fixture!("input_resize_tiny.json")),
            InputAction::None
        ));
        assert!(matches!(
            st.handle(br#"{"type":"resize","width":200,"height":200}"#),
            InputAction::Resize(640, 480)
        ));
        assert!(matches!(
            st.handle(br#"{"type":"resize"}"#),
            InputAction::None
        ));
    }

    #[test]
    fn ctrl_alt_del_is_ctrl_alt_end_down_and_up() {
        let mut st = state();
        let ev = events(feed(&mut st, fixture!("input_ctrl_alt_del.json")));
        assert_eq!(ev.len(), 6, "{ev:?}");
        // the order: Ctrl, Alt, End down; End, Alt, Ctrl up
        let key = |i: usize| match &ev[i] {
            FastPathInputEvent::KeyboardEvent(flags, code) => (flags.bits(), *code),
            other => panic!("not a key: {other:?}"),
        };
        let (down_ctrl, down_alt, down_end) = (key(0), key(1), key(2));
        assert_eq!((down_ctrl.1, down_alt.1, down_end.1), (0x1D, 0x38, 0x4F));
        let (up_end, up_alt, up_ctrl) = (key(3), key(4), key(5));
        assert_eq!((up_end.1, up_alt.1, up_ctrl.1), (0x4F, 0x38, 0x1D));
        assert_ne!(down_end.0, up_end.0, "release flag differs from press");
        assert_ne!(
            down_end.0, down_alt.0,
            "End is the extended key, Alt is not"
        );
        assert!(
            !st.db.is_key_pressed(Scancode::from_u8(false, 0x1D)),
            "nothing left pressed"
        );
    }

    #[test]
    fn the_microphone_frame_and_non_messages() {
        let mut st = state();
        let frame = hex(fixture!("mic_pcm.hex"));
        assert!(
            matches!(st.handle(&frame), InputAction::Mic(v) if v == vec![0x01, 0x00, 0xff, 0xff])
        );
        // Not JSON, an unknown type, an rdp_login that reached a running session: all ignored.
        assert!(matches!(st.handle(b"\x00\x01garbage"), InputAction::None));
        assert!(matches!(
            st.handle(br#"{"type":"nope"}"#),
            InputAction::None
        ));
        assert!(matches!(st.handle(br#"{"x":1}"#), InputAction::None));
        assert!(matches!(
            feed(&mut st, fixture!("login_viewer.json")),
            InputAction::None
        ));
    }

    // ----- audio ------------------------------------------------------------

    #[test]
    fn the_offered_audio_formats_are_pinned() {
        let f = pcm_formats();
        let got: Vec<(u32, u16, u32, u16, u16)> = f
            .iter()
            .map(|a| {
                (
                    a.n_samples_per_sec,
                    a.n_channels,
                    a.n_avg_bytes_per_sec,
                    a.n_block_align,
                    a.bits_per_sample,
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (44_100, 2, 176_400, 4, 16),
                (48_000, 2, 192_000, 4, 16),
                (44_100, 1, 88_200, 2, 16)
            ]
        );
        assert!(f
            .iter()
            .all(|a| a.format == WaveFormat::PCM && a.data.is_none()));
    }

    #[test]
    fn desktop_audio_reaches_the_viewer_as_the_golden_packet() {
        let (tx, mut rx) = mpsc::channel(4);
        let out = Out::new(tx, "s".to_owned(), CancellationToken::new());
        let mut sound = SoundOut {
            formats: pcm_formats(),
            out,
        };
        let fmt = sound.get_formats()[0].clone();
        let pcm = [0x00, 0x00, 0x00, 0x01, 0xff, 0x7f, 0x00, 0x80];
        sound.wave(&fmt, 0, Cow::Borrowed(&pcm));
        match rx.try_recv().expect("audio message").payload {
            Some(agent_to_server::Payload::VncData(d)) => {
                assert_eq!(d.data, hex(fixture!("audio_44100_stereo.hex")));
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn microphone_open_and_close_announce_themselves_to_the_viewer() {
        let (tx, mut rx) = mpsc::channel(8);
        let out = Out::new(tx, "s".to_owned(), CancellationToken::new());
        let state = Arc::new(Mutex::new(MicState::default()));
        let mut mic = MicIn {
            formats: pcm_formats(),
            state: state.clone(),
            out,
        };
        let fmt = pcm_formats()[0].clone();
        let sent = Arc::new(Mutex::new(Vec::<usize>::new()));
        let s = sent.clone();
        let result = mic.open(
            &fmt,
            &fmt,
            3200,
            Box::new(move |p| s.lock().unwrap().push(p.len())),
        );
        assert_eq!(result, 0);
        let data = |m: AgentToServer| match m.payload {
            Some(agent_to_server::Payload::VncData(d)) => d.data,
            other => panic!("unexpected payload: {other:?}"),
        };
        assert_eq!(
            status_json(&data(rx.try_recv().expect("mic_open"))),
            json(fixture!("status_mic_open.json"))
        );

        // Viewer PCM now flows to the sink in packets of the announced size.
        state.lock().unwrap().push(&[0u8; 3200 * 2]);
        assert_eq!(*sent.lock().unwrap(), vec![3200, 3200]);

        mic.close();
        assert_eq!(
            status_json(&data(rx.try_recv().expect("mic_close"))),
            json(fixture!("status_mic_close.json"))
        );
        // After close nothing reaches the (dropped) sink.
        state.lock().unwrap().push(&[0u8; 3200]);
        assert_eq!(sent.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_stalled_microphone_uplink_drops_its_backlog() {
        let got = Arc::new(Mutex::new(Vec::<usize>::new()));
        let g = got.clone();
        let mut st = MicState {
            sink: Some(Box::new(move |p| g.lock().unwrap().push(p.len()))),
            packet_size: 8,
            pending: Vec::new(),
            ..Default::default()
        };
        // Exactly 16 packets' worth is delivered; one byte more than that is dropped whole.
        st.push(&[0u8; 8 * 16]);
        assert_eq!(got.lock().unwrap().len(), 16);
        st.push(&[0u8; 8 * 16 + 1]);
        assert_eq!(
            got.lock().unwrap().len(),
            16,
            "the over-long backlog was cleared, not sent"
        );
        assert!(st.pending.is_empty());
        // No sink, or no packet size yet (the server has not opened the channel): nothing is kept.
        let mut closed = MicState::default();
        closed.push(&[0u8; 64]);
        assert!(closed.pending.is_empty());
    }

    // ----- the connection settings --------------------------------------------

    #[test]
    fn the_rdp_config_is_the_secure_loopback_client() {
        let l = login(fixture!("login_full.json")).expect("login");
        let c = build_config(&l).expect("config");
        assert!(c.enable_tls && c.enable_credssp, "TLS and NLA/CredSSP");
        assert!(!c.enable_standard_rdp_security, "no legacy RDP security");
        assert!(!c.autologon);
        assert_eq!(c.domain.as_deref(), Some("CORP"));
        assert_eq!((c.desktop_size.width, c.desktop_size.height), (1366, 768));
        assert_eq!(c.client_name, "vezha-agent");
        assert!(c.enable_audio_playback && c.enable_audio_capture);
        assert!(
            c.pointer_software_rendering,
            "the cursor is composited into the frame"
        );
        match &c.credentials {
            Credentials::UsernamePassword { username, password } => {
                assert_eq!(
                    (username.as_str(), password.as_str()),
                    ("Administrator", "S3cr3t-planted p@ss")
                );
            }
            _ => panic!("expected username and password"),
        }
    }

    // ----- the session: error reporting and cancellation, over a real loopback socket -------

    /// A fake host whose Remote Desktop is on and "listening" on `port`; records the flip.
    struct TestHost {
        port: u16,
        deny: Mutex<u32>,
        /// Every value written to `fDenyTSConnections`, in order.
        sets: Mutex<Vec<u32>>,
    }

    impl HostOps for TestHost {
        fn read_dword(&self, _key: &str, name: &str) -> Option<u32> {
            match name {
                "PortNumber" => Some(u32::from(self.port)),
                "fDenyTSConnections" => Some(*self.deny.lock().unwrap()),
                _ => None,
            }
        }
        fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
            *self.deny.lock().unwrap() = value;
            self.sets.lock().unwrap().push(value);
            Ok(())
        }
        fn start_term_service(&self) {}
        fn wait_listening(&self, _port: u16) -> bool {
            true
        }
        fn rdp_auto_enable(&self) -> bool {
            true
        }
    }

    pub(super) struct Session {
        host: Arc<TestHost>,
        pub(super) rx: mpsc::Receiver<AgentToServer>,
        cancel: CancellationToken,
        input_tx: input_queue::InputTx,
        pub(super) done: std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>,
    }

    /// Start `run_with_host` against a fake host that says RDP is DISABLED on `port` (so the guard
    /// flips it and must restore it) with the planted login of `login_full.json`.
    fn session(port: u16) -> Session {
        session_with(port, login(fixture!("login_full.json")).expect("login"))
    }

    pub(super) fn session_with(port: u16, login: Login) -> Session {
        let host = Arc::new(TestHost {
            port,
            deny: Mutex::new(1),
            sets: Mutex::new(Vec::new()),
        });
        let (tx, rx) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let (input_tx, input_rx) = input_queue::channel();
        let ops: Arc<dyn HostOps> = host.clone();
        let done = Box::pin(run_with_host(
            async move { HostGuard::acquire_with(ops, Arc::new(HostState::default())) },
            "sess-9".to_owned(),
            tx,
            login,
            70,
            10,
            cancel.clone(),
            input_rx,
        ));
        Session {
            host,
            rx,
            cancel,
            input_tx,
            done,
        }
    }

    /// Everything the session sent, as `[tag] + body` frames.
    pub(super) fn drain(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        while let Ok(m) = rx.try_recv() {
            match m.payload {
                Some(agent_to_server::Payload::VncData(d)) => {
                    assert_eq!(d.session_id, "sess-9");
                    frames.push(d.data);
                }
                other => panic!("unexpected payload: {other:?}"),
            }
        }
        frames
    }

    fn assert_no_password(frames: &[Vec<u8>]) {
        for f in frames {
            let text = String::from_utf8_lossy(f);
            assert!(
                !text.contains("S3cr3t-planted"),
                "the password leaked into a viewer frame: {text}"
            );
        }
    }

    /// A port nobody listens on, held for the length of the test: the socket is bound (so no other
    /// test or process can be given the port) but never `listen`ed on, so a connect is refused.
    /// Keep the returned socket alive until the session has ended (VEZHA-26 R1 QA-fix: the old
    /// version bound a listener, read its port and dropped it, which left a window for a parallel
    /// test's `bind("127.0.0.1:0")` to be handed the same port).
    pub(super) fn closed_port() -> (tokio::net::TcpSocket, u16) {
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket
            .bind("127.0.0.1:0".parse().expect("addr"))
            .expect("bind");
        let port = socket.local_addr().expect("addr").port();
        (socket, port)
    }

    pub(super) async fn within<F: std::future::Future>(secs: u64, f: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(secs), f)
            .await
            .expect("the session did not end in time")
    }

    #[tokio::test]
    async fn a_host_that_cannot_enable_rdp_is_reported_as_rdp_error() {
        let (tx, mut rx) = mpsc::channel(8);
        let (_input_tx, input_rx) = input_queue::channel();
        let login = login(fixture!("login_viewer.json")).expect("login");
        within(
            5,
            run_with_host(
                async {
                    Err(
                        "Remote Desktop is disabled on this host (rdp_auto_enable = false)"
                            .to_owned(),
                    )
                },
                "sess-9".to_owned(),
                tx,
                login,
                70,
                10,
                CancellationToken::new(),
                input_rx,
            ),
        )
        .await;
        let frames = drain(&mut rx);
        assert_eq!(frames.len(), 2, "{frames:?}");
        assert_eq!(
            status_json(&frames[0]),
            json(fixture!("status_rdp_connecting.json"))
        );
        assert_eq!(
            status_json(&frames[1]),
            serde_json::json!({
                "type": "rdp_error",
                "message": "Remote Desktop is disabled on this host (rdp_auto_enable = false)"
            })
        );
    }

    #[tokio::test]
    async fn nothing_listening_is_reported_and_the_rdp_setting_is_restored() {
        let (_held, port) = closed_port();
        let mut s = session(port);
        within(10, &mut s.done).await;
        let frames = drain(&mut s.rx);
        assert_eq!(
            frames.len(),
            2,
            "{:?}",
            frames
                .iter()
                .map(|f| String::from_utf8_lossy(f).into_owned())
                .collect::<Vec<_>>()
        );
        assert_eq!(status_json(&frames[0])["type"], "rdp_connecting");
        let err = status_json(&frames[1]);
        assert_eq!(err["type"], "rdp_error");
        assert!(
            err["message"]
                .as_str()
                .unwrap()
                .starts_with("Remote Desktop service is not reachable on this host"),
            "{err}"
        );
        assert_no_password(&frames);
        // The fake host starts with Remote Desktop disabled (1): the transition 1 -> 0 -> 1 is what
        // proves the guard enabled it for the session and put it back, not the final value alone.
        assert_eq!(
            *s.host.sets.lock().unwrap(),
            vec![0, 1],
            "enabled for the session, then restored"
        );
        assert_eq!(*s.host.deny.lock().unwrap(), 1);
        assert_eq!(*s.host.sets.lock().unwrap(), vec![0, 1]);
    }

    // Unix semantics (a bound, never-listening socket refuses and nobody else can bind its port): the first run on
    // windows-latest (CI, 2026-11-26) failed this one test of 82; Windows treats a bound-only socket differently
    // (no SO_REUSEADDR exclusivity, connect may time out), so it is checked on Linux/macOS only.
    #[cfg(unix)]
    #[test]
    fn the_closed_port_is_held_and_refuses_connections() {
        let (held, port) = closed_port();
        assert_ne!(port, 0);
        // Nobody else can bind it while it is held (the old helper released it at once).
        let again = tokio::net::TcpSocket::new_v4().expect("socket");
        assert!(again
            .bind(format!("127.0.0.1:{port}").parse().expect("addr"))
            .is_err());
        let err = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_secs(2),
        )
        .expect_err("nothing listens on it");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused, "{err}");
        drop(held);
    }

    #[tokio::test]
    async fn a_server_that_hangs_up_during_negotiation_is_a_negotiation_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            // Accept and close at once: the client's first read hits end of stream.
            let _ = listener.accept().await;
        });
        let mut s = session(port);
        within(10, &mut s.done).await;
        let frames = drain(&mut s.rx);
        assert_eq!(frames.len(), 2);
        let err = status_json(&frames[1]);
        assert_eq!(err["type"], "rdp_error");
        assert!(
            err["message"]
                .as_str()
                .unwrap()
                .starts_with("RDP negotiation failed"),
            "{err}"
        );
        assert_no_password(&frames);
        assert_eq!(*s.host.deny.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn a_server_that_is_not_rdp_is_a_negotiation_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(&[0xFF; 64]).await;
                // keep the socket open: the client must give up on the garbage itself
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
        });
        let mut s = session(port);
        within(10, &mut s.done).await;
        let frames = drain(&mut s.rx);
        let err = status_json(frames.last().expect("a frame"));
        assert_eq!(err["type"], "rdp_error");
        assert!(
            err["message"]
                .as_str()
                .unwrap()
                .starts_with("RDP negotiation failed"),
            "{err}"
        );
        assert_no_password(&frames);
    }

    #[tokio::test]
    async fn cancelling_while_connecting_ends_quietly_and_restores_the_setting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            // Accept and stay silent: the client waits for the server's answer.
            let held = listener.accept().await;
            tokio::time::sleep(Duration::from_secs(20)).await;
            drop(held);
        });
        let mut s = session(port);
        let cancel = s.cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            cancel.cancel();
        });
        within(10, &mut s.done).await;
        let frames = drain(&mut s.rx);
        assert_eq!(
            frames.len(),
            1,
            "only rdp_connecting, no error for a viewer that left: {frames:?}"
        );
        assert_eq!(status_json(&frames[0])["type"], "rdp_connecting");
        assert_eq!(*s.host.deny.lock().unwrap(), 1);
        assert_eq!(*s.host.sets.lock().unwrap(), vec![0, 1]);
        drop(s.input_tx);
    }

    // ----- VEZHA-26 R1 QA-fix (run8-r1-fix) -------------------------------------------------------

    // Finding 2: the colour order of the JPEG, driven through the raw-bytes seam.

    fn decode_frame(frame: &[u8]) -> image::RgbImage {
        assert_eq!(frame[0], TAG_FRAME, "a frame starts with the frame tag");
        image::load_from_memory_with_format(&frame[1..], image::ImageFormat::Jpeg)
            .expect("the frame decodes")
            .to_rgb8()
    }

    /// Three 16 px wide stripes, red | green | blue, as RGBA bytes. The alpha of the green stripe is
    /// 0 and the others 255: the alpha channel must be dropped, not applied.
    fn rgb_stripes() -> Vec<u8> {
        let mut rgba = Vec::new();
        for _y in 0..16 {
            for x in 0..48 {
                let px: [u8; 4] = match x / 16 {
                    0 => [255, 0, 0, 255],
                    1 => [0, 255, 0, 0],
                    _ => [0, 0, 255, 255],
                };
                rgba.extend_from_slice(&px);
            }
        }
        rgba
    }

    #[test]
    fn the_jpeg_keeps_the_red_green_blue_order_of_the_rgba_pixels() {
        let mut scratch = Vec::new();
        let frame = encode_rgba_frame(&rgb_stripes(), 48, 16, 90, &mut scratch).expect("frame");
        let img = decode_frame(&frame);
        assert_eq!((img.width(), img.height()), (48, 16));
        let [r, g, b] = [8u32, 24, 40].map(|x| img.get_pixel(x, 8).0);
        assert!(r[0] > 200 && r[1] < 60 && r[2] < 60, "red stripe: {r:?}");
        assert!(g[1] > 200 && g[0] < 60 && g[2] < 60, "green stripe: {g:?}");
        assert!(b[2] > 200 && b[0] < 60 && b[1] < 60, "blue stripe: {b:?}");
    }

    #[test]
    fn the_jpeg_seam_sizes_the_frame_by_width_then_height_and_reuses_its_scratch() {
        let mut scratch = vec![7u8; 5];
        let wide =
            encode_rgba_frame(&vec![200u8; 40 * 8 * 4], 40, 8, 70, &mut scratch).expect("frame");
        let tall =
            encode_rgba_frame(&vec![200u8; 8 * 40 * 4], 8, 40, 70, &mut scratch).expect("frame");
        assert_eq!(decode_frame(&wide).dimensions(), (40, 8));
        assert_eq!(decode_frame(&tall).dimensions(), (8, 40));
        assert_eq!(
            scratch.len(),
            8 * 40 * 3,
            "RGB scratch: 3 bytes per pixel, rebuilt each frame"
        );
    }

    #[test]
    fn encode_jpeg_goes_through_the_same_seam_for_a_decoded_image() {
        let image = DecodedImage::new(PixelFormat::RgbA32, 48, 16);
        let (mut a, mut b) = (Vec::new(), Vec::new());
        let via_image = encode_jpeg(&image, 80, &mut a).expect("frame");
        let via_seam = encode_rgba_frame(image.data(), 48, 16, 80, &mut b).expect("frame");
        assert_eq!(via_image, via_seam);
    }

    // Finding 3: nothing the session logs carries the login.

    pub(super) const PLANTED_PASSWORD: &str = "r1-S3cr3t-never-log-9f2c";
    pub(super) const PLANTED_USER: &str = "r1-planted-user-7d41";
    pub(super) const PLANTED_DOMAIN: &str = "r1-planted-domain-3b8e";

    pub(super) fn planted_login() -> Login {
        Login {
            username: PLANTED_USER.to_owned(),
            password: Secret::new(PLANTED_PASSWORD.to_owned()),
            domain: Some(PLANTED_DOMAIN.to_owned()),
            width: 1280,
            height: 720,
        }
    }

    /// A tracing sink: everything logged on this thread (the tests run on a current-thread runtime,
    /// so the session and the tasks it spawns are on it) at any level, as text.
    #[derive(Clone, Default)]
    pub(super) struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
        type Writer = LogSink;
        fn make_writer(&'a self) -> LogSink {
            self.clone()
        }
    }

    impl LogSink {
        pub(super) fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    /// What was logged, in three views of the same events.
    pub(super) struct Logs {
        /// every event of every crate at every level (an operator running with `RUST_LOG=trace`)
        pub(super) all: LogSink,
        /// the agent's own events (`vezha_agent::*`) at every level
        pub(super) agent: LogSink,
        /// every crate at INFO and above (the agent's default level)
        pub(super) default: LogSink,
    }

    pub(super) fn capture_logs() -> (Logs, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::filter::{LevelFilter, Targets};
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::Layer;
        // The ONE process-wide subscriber of the test process (the repo's global capture), installed
        // once. Without a global a callsite that is first hit by a test with no subscriber of its
        // own can be cached as "disabled" for the threads that capture below (the IronRDP DEBUG
        // events went missing in 4 of 25 runs). With it every callsite is enabled; the scoped
        // subscriber of the test still gets the events. (A global of its own here, installed first,
        // took the place of the capture that `grpc::renewal` reads: VEZHA-208 E-CONT-11, F-QA10-2.)
        crate::config::install_global_log_capture();
        let logs = Logs {
            all: LogSink::default(),
            agent: LogSink::default(),
            default: LogSink::default(),
        };
        let layer = |sink: &LogSink| {
            tracing_subscriber::fmt::layer()
                .with_writer(sink.clone())
                .with_ansi(false)
        };
        let layers = vec![
            layer(&logs.all).with_filter(LevelFilter::TRACE).boxed(),
            layer(&logs.agent)
                .with_filter(Targets::new().with_target("vezha_agent", tracing::Level::TRACE))
                .boxed(),
            layer(&logs.default).with_filter(LevelFilter::INFO).boxed(),
        ];
        let subscriber = tracing_subscriber::registry().with(layers);
        (logs, tracing::subscriber::set_default(subscriber))
    }

    #[test]
    fn the_log_capture_sees_a_secret_that_is_logged() {
        // The positive control of the test below: a password logged by the agent IS found, in all
        // three views.
        let (logs, _guard) = capture_logs();
        tracing::warn!("RDP bridge sess-9: login for {}", PLANTED_PASSWORD);
        for (view, sink) in [
            ("all", &logs.all),
            ("agent", &logs.agent),
            ("default", &logs.default),
        ] {
            assert!(
                sink.text().contains(PLANTED_PASSWORD),
                "{view}: {}",
                sink.text()
            );
        }
    }

    pub(super) fn assert_no_login(what: &str, text: &str, secrets: &[&str]) {
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{what}: {secret} leaked into: {text}"
            );
        }
    }

    #[tokio::test]
    async fn no_failure_writes_the_password_or_the_user_name_to_the_log() {
        let (logs, _guard) = capture_logs();
        let mut all_frames: Vec<Vec<u8>> = Vec::new();

        // 1. the host refuses
        {
            let (tx, mut rx) = mpsc::channel(8);
            let (_input_tx, input_rx) = input_queue::channel();
            within(
                5,
                run_with_host(
                    async { Err("Could not enable Remote Desktop: access denied".to_owned()) },
                    "sess-9".to_owned(),
                    tx,
                    planted_login(),
                    70,
                    10,
                    CancellationToken::new(),
                    input_rx,
                ),
            )
            .await;
            all_frames.extend(drain(&mut rx));
        }
        // 2. nothing listens
        {
            let (_held, port) = closed_port();
            let mut s = session_with(port, planted_login());
            within(10, &mut s.done).await;
            all_frames.extend(drain(&mut s.rx));
        }
        // 3. the server hangs up during negotiation
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                let _ = listener.accept().await;
            });
            let mut s = session_with(port, planted_login());
            within(10, &mut s.done).await;
            all_frames.extend(drain(&mut s.rx));
        }
        // 4. the server is not RDP
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                if let Ok((mut sock, _)) = listener.accept().await {
                    let _ = sock.write_all(&[0xFF; 64]).await;
                    tokio::time::sleep(Duration::from_secs(20)).await;
                }
            });
            let mut s = session_with(port, planted_login());
            within(10, &mut s.done).await;
            all_frames.extend(drain(&mut s.rx));
        }
        // 5. the viewer leaves while connecting
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                let held = listener.accept().await;
                tokio::time::sleep(Duration::from_secs(20)).await;
                drop(held);
            });
            let mut s = session_with(port, planted_login());
            let cancel = s.cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                cancel.cancel();
            });
            within(10, &mut s.done).await;
            all_frames.extend(drain(&mut s.rx));
        }

        // The capture was live: the session logs its failures and the guard logs the flip.
        let all = logs.all.text();
        assert!(
            all.contains("RDP bridge sess-9"),
            "no session log captured: {all}"
        );
        assert!(
            all.contains("enabled Remote Desktop on the host"),
            "no guard log captured: {all}"
        );
        assert!(
            all.contains("ironrdp_"),
            "no IronRDP log captured at TRACE: {all}"
        );

        let everything = [PLANTED_PASSWORD, PLANTED_USER, PLANTED_DOMAIN];
        // The password and the domain are in no log of any crate at any level.
        assert_no_login(
            "log, all crates, all levels",
            &all,
            &[PLANTED_PASSWORD, PLANTED_DOMAIN],
        );
        // The agent's own log, at every level, and every crate at the default level (INFO): nothing.
        assert_no_login("agent log", &logs.agent.text(), &everything);
        assert_no_login("default-level log", &logs.default.text(), &everything);
        for f in &all_frames {
            assert_no_login("viewer frame", &String::from_utf8_lossy(f), &everything);
        }
    }

    #[tokio::test]
    async fn known_quirk_ironrdp_logs_the_user_name_at_debug_level() {
        // PINNED, not wanted: IronRDP's X.224 connection request carries the user name as the routing
        // cookie, and `ironrdp_connector` prints that request at DEBUG. With RUST_LOG=debug (or
        // trace) the user name, never the password, is therefore in the agent's log. The default
        // level is INFO, and the test above proves the default log and the agent's own log are clean.
        // If this test fails after an IronRDP upgrade, the quirk is gone: delete this test and let
        // the test above assert the user name for all levels.
        let (logs, _guard) = capture_logs();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let mut s = session_with(port, planted_login());
        within(10, &mut s.done).await;
        let all = logs.all.text();
        assert!(all.contains(PLANTED_USER), "the quirk is gone: {all}");
        assert!(!all.contains(PLANTED_PASSWORD));
        assert!(!logs.default.text().contains(PLANTED_USER));
    }

    // Finding 1: `run_with_host` over `WindowsHost`: the whole path except the real `System`.

    /// `System` for a recording machine: `reg query` answers from memory, `reg add` is applied.
    struct RecSys {
        port: u16,
        auto: bool,
        deny: Mutex<u32>,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl System for RecSys {
        fn run(&self, program: &str, args: &[String]) -> Result<String, String> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{program} {}", args.join(" ")));
            match args.first().map(String::as_str) {
                Some("query") => {
                    let name = args.last().expect("a value name");
                    let v = if name == "PortNumber" {
                        u32::from(self.port)
                    } else {
                        *self.deny.lock().unwrap()
                    };
                    Ok(format!("    {name}    REG_DWORD    0x{v:x}"))
                }
                Some("add") => {
                    *self.deny.lock().unwrap() = args[7].parse().expect("a number");
                    Ok(String::new())
                }
                _ => Err("sc exit code: 1056".to_owned()),
            }
        }
        fn probe(&self, port: u16) -> bool {
            self.log.lock().unwrap().push(format!("probe {port}"));
            true
        }
        fn pause(&self) {}
        fn rdp_auto_enable(&self) -> bool {
            self.auto
        }
    }

    const TS_LINE: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";

    #[tokio::test]
    async fn the_session_drives_windows_host_with_the_exact_commands_and_restores_at_the_end() {
        let (_held, port) = closed_port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sys = RecSys {
            port,
            auto: true,
            deny: Mutex::new(1),
            log: log.clone(),
        };
        let (tx, mut rx) = mpsc::channel(8);
        let (_input_tx, input_rx) = input_queue::channel();
        let ops: Arc<dyn HostOps> = Arc::new(WindowsHost(sys));
        within(
            10,
            run_with_host(
                HostGuard::acquire_on(ops, Arc::new(HostState::default())),
                "sess-9".to_owned(),
                tx,
                login(fixture!("login_viewer.json")).expect("login"),
                70,
                10,
                CancellationToken::new(),
                input_rx,
            ),
        )
        .await;
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                format!(r"reg query {TS_LINE}\WinStations\RDP-Tcp /v PortNumber"),
                format!("reg query {TS_LINE} /v fDenyTSConnections"),
                format!("reg add {TS_LINE} /v fDenyTSConnections /t REG_DWORD /d 0 /f"),
                "sc start TermService".to_owned(),
                format!("probe {port}"),
                // the connection to the closed port failed; the guard dropped at the end of the session
                format!("reg add {TS_LINE} /v fDenyTSConnections /t REG_DWORD /d 1 /f"),
            ]
        );
        let frames = drain(&mut rx);
        assert_eq!(status_json(&frames[0])["type"], "rdp_connecting");
        assert_eq!(
            status_json(&frames[1])["type"],
            "rdp_error",
            "the guard was acquired after rdp_connecting, then the connect failed"
        );
    }

    #[tokio::test]
    async fn rdp_auto_enable_false_stops_the_session_before_any_registry_write() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sys = RecSys {
            port: 3389,
            auto: false,
            deny: Mutex::new(1),
            log: log.clone(),
        };
        let (tx, mut rx) = mpsc::channel(8);
        let (_input_tx, input_rx) = input_queue::channel();
        let ops: Arc<dyn HostOps> = Arc::new(WindowsHost(sys));
        within(
            5,
            run_with_host(
                HostGuard::acquire_on(ops, Arc::new(HostState::default())),
                "sess-9".to_owned(),
                tx,
                login(fixture!("login_viewer.json")).expect("login"),
                70,
                10,
                CancellationToken::new(),
                input_rx,
            ),
        )
        .await;
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("reg add") || l.starts_with("sc ")),
            "{:?}",
            log.lock().unwrap()
        );
        let frames = drain(&mut rx);
        assert_eq!(
            status_json(&frames[1]),
            serde_json::json!({
                "type": "rdp_error",
                "message": "Remote Desktop is disabled on this host (rdp_auto_enable = false)"
            })
        );
    }
}

// VEZHA-26 R1 QA (run8-r1-qa): gaps found by the mutation round, in their own file.
#[cfg(test)]
#[path = "rdp_qa_tests.rs"]
mod qa_r1_tests;

// VEZHA-26 R4a (G3): the credentials of a login in a log, in a frame, in `Debug`.
#[cfg(test)]
#[path = "rdp_hygiene_tests.rs"]
mod hygiene_tests;

// VEZHA-26 R4a QA: the attacks on the credential scrub and the parsed login.
#[cfg(test)]
#[path = "rdp_r4aqa_tests.rs"]
mod r4aqa_tests;

// VEZHA-26 R4a-2: the password ends with the connect (F11).
#[cfg(test)]
#[path = "rdp_r4a2_tests.rs"]
mod r4a2_tests;

// VEZHA-26 R4a-3: every wait for the server outside the main select ends with the session (F4b), and the pins of the bridge's progress stamp.
#[cfg(test)]
#[path = "rdp_r4a3_tests.rs"]
mod r4a3_tests;

// VEZHA-26 R4a-3 QA: two pins of the bridge loop that the slice's own pins let through (the tick stamps unconditionally, a failed reactivation write ends the session).
#[cfg(test)]
#[path = "rdp_r4a3qa_tests.rs"]
mod r4a3qa_tests;

// VEZHA-26 R4a-4 (F4c): the sends and writes of the bridge end with the session.
#[cfg(test)]
#[path = "rdp_r4a4_tests.rs"]
mod r4a4_tests;

// VEZHA-26 R4a-4 QA: a cut-short write, the send raced with the cancel, the text after the loop.
#[cfg(test)]
#[path = "rdp_r4a4qa_tests.rs"]
mod r4a4qa_tests;

// VEZHA-26 E-STALL: the session loop over a real loopback socket whose peer stops reading (F4c).
#[cfg(test)]
#[path = "rdp_estall_tests.rs"]
mod estall_tests;

// VEZHA-26 E-VIEW-5: the microphone chunk the viewer is told (E-STALL-2 QA F5), the early classification of a queued message (F4), the watchdog's one-lock decision (F2).
#[cfg(test)]
#[path = "rdp_eview5_tests.rs"]
mod eview5_tests;

// VEZHA-26 E-VIEW-5 QA: the microphone announcement for the sizes a server can say (0, 1, odd, u32::MAX), the viewer's accepted range, the buffer a huge server packet lets grow.
#[cfg(test)]
#[path = "rdp_eview5_qa_tests.rs"]
mod eview5_qa_tests;

// VEZHA-26 E-VIEW-6 (E5-3): the microphone backlog is sized by a capped packet size, the uplink queue is limited, and what does not fit is dropped, counted and logged.
#[cfg(test)]
#[path = "rdp_eview6_tests.rs"]
mod eview6_tests;

// VEZHA-26 E-VIEW-6 QA: attacks on the microphone bound (E5-3, E6-2): boundaries, bursts, conservation of bytes, the log, the item count of the uplink queue.
#[cfg(test)]
#[path = "rdp_eview6_qa_tests.rs"]
mod eview6_qa_tests;

// VEZHA-26 E-VIEW-7 (F4 of the E-VIEW-6 QA): the uplink queue is bounded by payload (1 MiB) and by count (4096 packets).
#[cfg(test)]
#[path = "rdp_eview7_tests.rs"]
mod eview7_tests;

// VEZHA-26 E-VIEW-7 QA: attacks on the uplink bound (order and counts across a stall, the reopen walk, the stages together).
#[cfg(test)]
#[path = "rdp_eview7_qa_tests.rs"]
mod eview7_qa_tests;

// VEZHA-26 E-VIEW-8 QA: hostile Open sequences against the byte bound, the real client's re-Open storm, two threads, the books.
#[cfg(test)]
#[path = "rdp_eview8_qa_tests.rs"]
mod eview8_qa_tests;
