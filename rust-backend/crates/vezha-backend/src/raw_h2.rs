//! TEST-ONLY raw HTTP/2 client (VEZHA-170 QA): the bytes of one `AgentStream` call written by
//! hand over a TCP socket, so a test decides WHEN every byte of the call goes out.
//!
//! The tonic client of `fake_agent` writes a whole gRPC message at once. The ingress hello
//! deadline has to hold against a client that does not: one byte of the hello per DATA frame
//! (slowloris), half a hello and silence, a hello that is complete but a client whose flow-control
//! window is 0 so it cannot be answered. Nothing here is production code.
//!
//! The client speaks just enough h2c: the preface, a SETTINGS frame (optionally with
//! `INITIAL_WINDOW_SIZE`), one request stream (id 1) with literal HPACK headers, DATA frames; its
//! reader task acknowledges SETTINGS and answers PING (the server's keep-alive) and records what
//! the server did on the stream.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedWriteHalf;

use crate::socket_harness::{STEP, within};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 4;

/// What the server has done on the call (stream 1) and on the connection so far.
#[derive(Default, Clone, Debug)]
pub(crate) struct RawState {
    /// The response HEADERS arrived.
    pub(crate) response_headers: bool,
    /// The payload bytes of the DATA frames the server sent (gRPC-framed messages).
    pub(crate) data: Vec<u8>,
    /// The server ended its side of the call (END_STREAM on a HEADERS or DATA frame).
    pub(crate) ended: bool,
    /// The server reset the call with this error code.
    pub(crate) rst: Option<u32>,
    /// The server sent GOAWAY.
    pub(crate) goaway: bool,
    /// The TCP connection is closed.
    pub(crate) closed: bool,
    /// How many PING frames the server sent (its keep-alive).
    pub(crate) pings: u32,
    /// The (identifier, value) pairs of the server's SETTINGS frames (VEZHA-192 QA).
    pub(crate) settings: Vec<(u16, u32)>,
    /// The (stream, increment) of the WINDOW_UPDATE frames the server sent (stream 0 is the
    /// connection; VEZHA-192 QA).
    pub(crate) window_updates: Vec<(u32, u32)>,
}

impl RawState {
    /// The call is over for the client: the server ended it, reset it, or the connection is gone.
    pub(crate) fn over(&self) -> bool {
        self.ended || self.rst.is_some() || self.goaway || self.closed
    }
}

/// One TCP connection with one call on it.
pub(crate) struct RawH2 {
    write: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
    state: Arc<Mutex<RawState>>,
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// One HPACK header, literal, not indexed, new name (names and values are short).
fn header(out: &mut Vec<u8>, name: &str, value: &str) {
    assert!(name.len() < 127 && value.len() < 127);
    out.push(0x00);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out.push(value.len() as u8);
    out.extend_from_slice(value.as_bytes());
}

/// `message` as one gRPC message: no compression, 4 bytes of length, the bytes.
pub(crate) fn grpc_message(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out
}

impl RawH2 {
    /// Connects and says hello at the h2 level. `initial_window` is the client's
    /// `INITIAL_WINDOW_SIZE` (the room the server has to send on the call): `Some(0)` is a client
    /// that cannot be written to.
    pub(crate) async fn connect(addr: SocketAddr, initial_window: Option<u32>) -> RawH2 {
        let socket = within("the raw h2 connect", STEP, TcpStream::connect(addr))
            .await
            .expect("connect to the ingress");
        let (mut read, write) = socket.into_split();
        let write = Arc::new(tokio::sync::Mutex::new(write));
        let state = Arc::new(Mutex::new(RawState::default()));
        {
            let mut w = write.lock().await;
            w.write_all(PREFACE).await.expect("preface");
            let mut settings = Vec::new();
            if let Some(window) = initial_window {
                settings.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
                settings.extend_from_slice(&window.to_be_bytes());
            }
            w.write_all(&frame(4, 0, 0, &settings))
                .await
                .expect("settings");
        }
        let reader_write = write.clone();
        let reader_state = state.clone();
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 9];
                if read.read_exact(&mut head).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                let (kind, flags) = (head[3], head[4]);
                let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
                let mut payload = vec![0u8; len];
                if read.read_exact(&mut payload).await.is_err() {
                    break;
                }
                match kind {
                    // SETTINGS: acknowledge the server's
                    4 if flags & 1 == 0 => {
                        {
                            let mut state = reader_state.lock().unwrap();
                            for entry in payload.as_chunks::<6>().0 {
                                state.settings.push((
                                    u16::from_be_bytes([entry[0], entry[1]]),
                                    u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]),
                                ));
                            }
                        }
                        let mut w = reader_write.lock().await;
                        let _ = w.write_all(&frame(4, 1, 0, &[])).await;
                    }
                    // PING: answer it (the keep-alive of the server)
                    6 if flags & 1 == 0 => {
                        reader_state.lock().unwrap().pings += 1;
                        let mut w = reader_write.lock().await;
                        let _ = w.write_all(&frame(6, 1, 0, &payload)).await;
                    }
                    // DATA
                    0 if stream == 1 => {
                        let mut state = reader_state.lock().unwrap();
                        let mut body: &[u8] = &payload;
                        if flags & 0x8 != 0 && !body.is_empty() {
                            let pad = body[0] as usize;
                            body = &body[1..body.len().saturating_sub(pad)];
                        }
                        state.data.extend_from_slice(body);
                        if flags & 1 != 0 {
                            state.ended = true;
                        }
                    }
                    // HEADERS
                    1 if stream == 1 => {
                        let mut state = reader_state.lock().unwrap();
                        state.response_headers = true;
                        if flags & 1 != 0 {
                            state.ended = true;
                        }
                    }
                    // RST_STREAM
                    3 if stream == 1 && payload.len() == 4 => {
                        reader_state.lock().unwrap().rst = Some(u32::from_be_bytes([
                            payload[0], payload[1], payload[2], payload[3],
                        ]));
                    }
                    // WINDOW_UPDATE
                    8 if payload.len() == 4 => {
                        reader_state.lock().unwrap().window_updates.push((
                            stream,
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                                & 0x7fff_ffff,
                        ));
                    }
                    // GOAWAY
                    7 => {
                        reader_state.lock().unwrap().goaway = true;
                    }
                    _ => {}
                }
            }
            reader_state.lock().unwrap().closed = true;
        });
        RawH2 { write, state }
    }

    /// Opens the call (`AgentStream`, stream 1) with extra request headers.
    pub(crate) async fn open_call(&self, extra: &[(&str, &str)]) {
        let mut block = Vec::new();
        header(&mut block, ":method", "POST");
        header(&mut block, ":scheme", "http");
        header(&mut block, ":path", "/vezha.v1.AgentControl/AgentStream");
        header(&mut block, ":authority", "ingress.test");
        header(&mut block, "content-type", "application/grpc");
        header(&mut block, "te", "trailers");
        for (name, value) in extra {
            header(&mut block, name, value);
        }
        // END_HEADERS (0x4), no END_STREAM: the request body follows
        self.write(&frame(1, 0x4, 1, &block)).await;
    }

    /// Writes bytes as ONE DATA frame of the call.
    pub(crate) async fn send_data(&self, bytes: &[u8], end_stream: bool) {
        self.write(&frame(0, u8::from(end_stream), 1, bytes)).await;
    }

    /// RESETS the call (an RST_STREAM frame with `code`, 8 is CANCEL): what a client that gives up
    /// on a call looks like to the server (VEZHA-173 QA).
    pub(crate) async fn reset_call(&self, code: u32) {
        self.write(&frame(3, 0, 1, &code.to_be_bytes())).await;
    }

    /// Closes the TCP connection under the call without a word (a client that died or a network
    /// that went away; VEZHA-173 QA): the write half is shut down, which the server reads as the
    /// end of the connection in the middle of the call.
    pub(crate) async fn close_connection(&self) {
        let mut w = self.write.lock().await;
        let _ = w.shutdown().await;
    }

    async fn write(&self, bytes: &[u8]) {
        let mut w = self.write.lock().await;
        // a closed connection is a result the test reads from the state, not a panic here
        let _ = w.write_all(bytes).await;
        let _ = w.flush().await;
    }

    /// What the server has done so far.
    pub(crate) fn state(&self) -> RawState {
        self.state.lock().unwrap().clone()
    }

    /// A short real-time pause so the sockets and the server's tasks run (the clock is running:
    /// the tests move it with `jump_clock`, which resumes it).
    pub(crate) async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    /// The Welcome messages in the DATA the server sent (admission and rejection message).
    pub(crate) fn welcome(&self) -> Option<crate::proto::v1::Welcome> {
        let data = self.state().data;
        if data.len() < 5 {
            return None;
        }
        let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
        if data.len() < 5 + len {
            return None;
        }
        let message: crate::proto::v1::ServerToAgent =
            prost::Message::decode(&data[5..5 + len]).ok()?;
        match message.payload {
            Some(crate::proto::v1::server_to_agent::Payload::Welcome(welcome)) => Some(welcome),
            _ => None,
        }
    }
}
