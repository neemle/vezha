//! A recording SMTP server for the tests of the adapter: a loopback listener that speaks enough ESMTP for lettre (EHLO, STARTTLS with
//! a real TLS handshake, AUTH PLAIN and LOGIN, MAIL, RCPT, DATA, RSET, NOOP, QUIT), RECORDS the wire dialogue of every connection
//! (every client line, every server reply, whether it was in clear or inside TLS, the DATA section as it came and un-stuffed) and
//! misbehaves on demand (a reply of the test's choosing, silence, a dropped connection, garbage) at each stage.
//!
//! No mail server image is cached on the machines that run these tests (no MailHog, mailpit or smtp4dev), so this is the "real" server:
//! its dialogue is checked against lettre's own client and against the RFC 5321 shapes the golden tests pin; it is NOT an independent
//! SMTP implementation (see rust-backend/TESTING.md, `## VEZHA-36 O4`, residuals).

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// What the server does at a stage of the dialogue.
#[derive(Clone, Debug, Default)]
pub enum Act {
    /// The normal reply.
    #[default]
    Normal,
    /// These bytes instead of the normal reply (a refusal, garbage: the test says).
    Reply(Vec<u8>),
    /// Reads the command and never answers (the connection stays open).
    Stall,
    /// Closes the connection without a word.
    Drop,
}

impl Act {
    pub fn reply(text: &str) -> Act {
        Act::Reply(format!("{text}\r\n").into_bytes())
    }
}

/// How the server behaves.
#[derive(Clone)]
pub struct Script {
    pub greeting: Act,
    pub ehlo: Act,
    pub starttls: Act,
    pub auth: Act,
    pub mail: Act,
    pub rcpt: Act,
    /// The reply to `DATA` (normally `354`).
    pub data: Act,
    /// The reply to the end of the data (normally `250`).
    pub body: Act,
    pub quit: Act,
    /// The extension lines of the EHLO reply before the TLS upgrade (or always, when there is no TLS).
    pub caps_plain: Vec<String>,
    /// The extension lines of the EHLO reply after the TLS upgrade.
    pub caps_tls: Vec<String>,
    /// The server side of STARTTLS; `None`: the server says "220 go ahead" and does not speak TLS.
    pub tls: Option<Arc<ServerConfig>>,
    /// The only credentials that log in (`None`: any).
    pub accept_creds: Option<(String, String)>,
    /// Bytes written in the SAME write as the `220` of STARTTLS (a response injection: they arrive in clear, before the handshake).
    pub starttls_extra: Vec<u8>,
    /// After `354` the server stops reading (a relay that takes the connection and never takes the data).
    pub deaf_after_data: bool,
    /// The server closes the connection after this many octets of the message (a relay that dies in the middle of the data).
    pub drop_after_data_bytes: Option<usize>,
}

impl Script {
    /// A relay without TLS that offers AUTH, 8BITMIME and SMTPUTF8 in clear (for the loopback-plaintext mode of the adapter).
    pub fn open() -> Script {
        let caps = vec![
            "8BITMIME".to_string(),
            "SMTPUTF8".to_string(),
            "AUTH PLAIN LOGIN".to_string(),
        ];
        Script {
            greeting: Act::Normal,
            ehlo: Act::Normal,
            starttls: Act::Normal,
            auth: Act::Normal,
            mail: Act::Normal,
            rcpt: Act::Normal,
            data: Act::Normal,
            body: Act::Normal,
            quit: Act::Normal,
            caps_plain: caps.clone(),
            caps_tls: caps,
            tls: None,
            accept_creds: None,
            starttls_extra: Vec::new(),
            deaf_after_data: false,
            drop_after_data_bytes: None,
        }
    }

    /// A relay like a real submission server: STARTTLS first, AUTH only inside TLS.
    pub fn starttls(config: Arc<ServerConfig>) -> Script {
        Script {
            caps_plain: vec!["STARTTLS".to_string(), "8BITMIME".to_string()],
            caps_tls: vec![
                "8BITMIME".to_string(),
                "SMTPUTF8".to_string(),
                "AUTH PLAIN LOGIN".to_string(),
            ],
            tls: Some(config),
            ..Script::open()
        }
    }
}

/// One thing that happened on a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ev {
    Connected,
    /// A line the client sent (no CRLF); `tls`: inside the TLS tunnel.
    Client {
        tls: bool,
        line: String,
    },
    /// Bytes the server sent.
    Server {
        tls: bool,
        text: String,
    },
    /// The DATA section as the client sent it (dot-stuffed, with the CRLF, without the terminating `.` line).
    Data {
        tls: bool,
        stuffed: Vec<u8>,
    },
    /// The TLS handshake of STARTTLS completed.
    TlsUp,
    /// The TLS handshake failed (the client refused the certificate or spoke no TLS).
    TlsFailed,
    /// The client closed the connection (or it was reset).
    ClientClosed,
}

/// A message the server accepted: the envelope and the data.
#[derive(Clone, Debug)]
pub struct Received {
    pub tls: bool,
    pub mail_from: String,
    pub rcpts: Vec<String>,
    /// The data, dot-unstuffed, as the relay would store it.
    pub data: Vec<u8>,
    /// The credentials the connection logged in with.
    pub auth: Option<(String, String)>,
}

/// What the server saw on one connection.
#[derive(Clone, Debug, Default)]
pub struct Conn {
    pub events: Vec<Ev>,
    pub received: Vec<Received>,
    pub auth: Option<(String, String)>,
    /// Bytes the client sent after its STARTTLS command and before the TLS handshake (a pipelined command).
    pub pipelined_after_starttls: bool,
    pub quit: bool,
    pub closed: bool,
}

impl Conn {
    /// Every client line, in order, in clear or not.
    pub fn client_lines(&self) -> Vec<String> {
        self.events
            .iter()
            .filter_map(|e| match e {
                Ev::Client { line, .. } => Some(line.clone()),
                _ => None,
            })
            .collect()
    }

    /// Whether the client sent an `AUTH` command in clear (before any TLS), or any line of an authentication exchange.
    pub fn auth_in_clear(&self) -> bool {
        self.events
            .iter()
            .any(|e| matches!(e, Ev::Client { tls: false, line } if line.to_ascii_uppercase().starts_with("AUTH")))
    }

    /// Whether the client sent a `MAIL FROM` or the data in clear.
    pub fn mail_in_clear(&self) -> bool {
        self.events.iter().any(|e| match e {
            Ev::Client { tls: false, line } => line.to_ascii_uppercase().starts_with("MAIL FROM"),
            Ev::Data { tls: false, .. } => true,
            _ => false,
        })
    }

    /// The commands (the first word of each client line outside the data), in order.
    pub fn verbs(&self) -> Vec<String> {
        self.client_lines()
            .iter()
            .map(|l| {
                l.split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase()
            })
            .collect()
    }
}

/// A recording server on a loopback port.
pub struct Server {
    addr: SocketAddr,
    conns: Arc<Mutex<Vec<Conn>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl Server {
    pub async fn start(script: Script) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let conns: Arc<Mutex<Vec<Conn>>> = Arc::new(Mutex::new(Vec::new()));
        let shared = conns.clone();
        let task = tokio::spawn(async move {
            let mut handlers = JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let index = {
                    let mut all = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    all.push(Conn::default());
                    all.len() - 1
                };
                let log = Log {
                    conns: shared.clone(),
                    index,
                };
                handlers.spawn(handle(script.clone(), stream, log));
            }
        });
        Server {
            addr,
            conns,
            _task: task,
        }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Conn>> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn connections(&self) -> Vec<Conn> {
        self.lock().clone()
    }

    /// Every message accepted, over all connections, in order.
    pub fn received(&self) -> Vec<Received> {
        self.lock()
            .iter()
            .flat_map(|c| c.received.clone())
            .collect()
    }

    /// Waits until `cond` holds for the connections or `limit` passes; returns whether it held.
    pub async fn wait_for(&self, limit: Duration, cond: impl Fn(&[Conn]) -> bool) -> bool {
        let end = Instant::now() + limit;
        loop {
            if cond(&self.lock()) {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

struct Log {
    conns: Arc<Mutex<Vec<Conn>>>,
    index: usize,
}

impl Log {
    fn with(&self, f: impl FnOnce(&mut Conn)) {
        let mut all = self.conns.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut all[self.index]);
    }
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    /// Moved out while the TLS handshake runs.
    Gone,
}

impl Stream {
    fn is_tls(&self) -> bool {
        matches!(self, Stream::Tls(_))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Stream::Gone => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Stream::Gone => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Stream::Gone => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Stream::Gone => Poll::Ready(Ok(())),
        }
    }
}

/// One connection: the stream, what was read ahead, the log.
struct Wire {
    stream: Stream,
    buf: Vec<u8>,
    log: Log,
}

impl Wire {
    /// The next line (without its CRLF); `None` when the client closed the connection.
    async fn line(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(at) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let mut line: Vec<u8> = self.buf.drain(..at + 2).collect();
                line.truncate(at);
                return Some(line);
            }
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk).await {
                Ok(0) | Err(_) => {
                    self.log.with(|c| {
                        c.events.push(Ev::ClientClosed);
                        c.closed = true;
                    });
                    return None;
                }
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> bool {
        let tls = self.stream.is_tls();
        self.log.with(|c| {
            c.events.push(Ev::Server {
                tls,
                text: String::from_utf8_lossy(bytes).into_owned(),
            });
        });
        self.stream.write_all(bytes).await.is_ok() && self.stream.flush().await.is_ok()
    }

    /// Applies `act` with `normal` as the normal reply. `false`: the connection must end.
    async fn act(&mut self, act: &Act, normal: &[u8]) -> bool {
        match act {
            Act::Normal => self.send(normal).await,
            Act::Reply(bytes) => self.send(bytes).await,
            Act::Stall => {
                // never answers, but keeps reading, so that the client closing the connection is seen
                let mut sink = [0u8; 4096];
                loop {
                    match self.stream.read(&mut sink).await {
                        Ok(0) | Err(_) => {
                            self.log.with(|c| {
                                c.events.push(Ev::ClientClosed);
                                c.closed = true;
                            });
                            return false;
                        }
                        Ok(_) => {}
                    }
                }
            }
            Act::Drop => false,
        }
    }
}

fn b64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.trim().bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

async fn handle(script: Script, tcp: TcpStream, log: Log) {
    log.with(|c| c.events.push(Ev::Connected));
    let mut w = Wire {
        stream: Stream::Plain(tcp),
        buf: Vec::new(),
        log,
    };
    if !w
        .act(&script.greeting, b"220 recorder ESMTP ready\r\n")
        .await
    {
        return;
    }
    let mut mail_from = String::new();
    let mut rcpts: Vec<String> = Vec::new();
    let mut auth: Option<(String, String)> = None;
    while let Some(raw) = w.line().await {
        let line = String::from_utf8_lossy(&raw).into_owned();
        let tls = w.stream.is_tls();
        w.log.with(|c| {
            c.events.push(Ev::Client {
                tls,
                line: line.clone(),
            })
        });
        let upper = line.to_ascii_uppercase();
        let proceed = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            let caps = if tls {
                &script.caps_tls
            } else {
                &script.caps_plain
            };
            let mut reply = String::from("250-recorder greets you\r\n");
            for (i, cap) in caps.iter().enumerate() {
                let sep = if i + 1 == caps.len() { ' ' } else { '-' };
                reply.push_str(&format!("250{sep}{cap}\r\n"));
            }
            if caps.is_empty() {
                reply = "250 recorder greets you\r\n".to_string();
            }
            w.act(&script.ehlo, reply.as_bytes()).await
        } else if upper == "STARTTLS" {
            match &script.starttls {
                Act::Normal => {
                    let mut go_ahead = b"220 2.0.0 go ahead\r\n".to_vec();
                    go_ahead.extend_from_slice(&script.starttls_extra);
                    let Some(config) = script.tls.clone() else {
                        // advertised, answered 220, and then not spoken: the client's ClientHello is answered in clear and the line is closed
                        if !w.send(&go_ahead).await {
                            return;
                        }
                        let mut hello = [0u8; 4096];
                        let _ = w.stream.read(&mut hello).await;
                        let _ = w.send(b"554 5.5.0 no TLS here\r\n").await;
                        return;
                    };
                    if !w.send(&go_ahead).await {
                        return;
                    }
                    if !w.buf.is_empty() {
                        w.log.with(|c| c.pipelined_after_starttls = true);
                    }
                    let Stream::Plain(plain) = std::mem::replace(&mut w.stream, Stream::Gone)
                    else {
                        return;
                    };
                    match TlsAcceptor::from(config).accept(plain).await {
                        Ok(up) => {
                            w.stream = Stream::Tls(Box::new(up));
                            w.log.with(|c| c.events.push(Ev::TlsUp));
                            mail_from.clear();
                            rcpts.clear();
                            true
                        }
                        Err(_) => {
                            w.log.with(|c| c.events.push(Ev::TlsFailed));
                            return;
                        }
                    }
                }
                other => w.act(other, b"").await,
            }
        } else if upper.starts_with("AUTH") {
            let mut parts = line.split_whitespace();
            let _ = parts.next();
            let mech = parts.next().unwrap_or("").to_ascii_uppercase();
            let initial = parts.next().map(str::to_string);
            let creds: Option<(String, String)> = match mech.as_str() {
                "PLAIN" => {
                    let blob = match initial {
                        Some(b) => Some(b),
                        None => {
                            if !w.send(b"334 \r\n").await {
                                return;
                            }
                            w.line()
                                .await
                                .map(|l| String::from_utf8_lossy(&l).into_owned())
                        }
                    };
                    blob.map(|b| {
                        let raw = b64_decode(&b);
                        let mut fields = raw.split(|c| *c == 0);
                        let _authzid = fields.next();
                        let user =
                            String::from_utf8_lossy(fields.next().unwrap_or_default()).into_owned();
                        let pass =
                            String::from_utf8_lossy(fields.next().unwrap_or_default()).into_owned();
                        (user, pass)
                    })
                }
                "LOGIN" => {
                    if !w.send(b"334 VXNlcm5hbWU6\r\n").await {
                        return;
                    }
                    let Some(user) = w.line().await else { return };
                    if !w.send(b"334 UGFzc3dvcmQ6\r\n").await {
                        return;
                    }
                    let Some(pass) = w.line().await else { return };
                    Some((
                        String::from_utf8_lossy(&b64_decode(&String::from_utf8_lossy(&user)))
                            .into_owned(),
                        String::from_utf8_lossy(&b64_decode(&String::from_utf8_lossy(&pass)))
                            .into_owned(),
                    ))
                }
                _ => None,
            };
            match creds {
                None => {
                    w.send(b"504 5.5.4 unrecognized authentication type\r\n")
                        .await
                }
                Some(c) => {
                    let ok = script.accept_creds.as_ref().is_none_or(|want| *want == c);
                    if ok {
                        auth = Some(c.clone());
                        w.log.with(|conn| conn.auth = Some(c));
                        w.act(&script.auth, b"235 2.7.0 authentication successful\r\n")
                            .await
                    } else {
                        w.act(
                            &Act::Normal,
                            b"535 5.7.8 authentication credentials invalid\r\n",
                        )
                        .await
                    }
                }
            }
        } else if upper.starts_with("MAIL FROM") {
            mail_from = line.clone();
            rcpts.clear();
            w.act(&script.mail, b"250 2.1.0 sender ok\r\n").await
        } else if upper.starts_with("RCPT TO") {
            rcpts.push(line.clone());
            w.act(&script.rcpt, b"250 2.1.5 recipient ok\r\n").await
        } else if upper == "DATA" {
            if !w
                .act(&script.data, b"354 end data with <CRLF>.<CRLF>\r\n")
                .await
            {
                return;
            }
            if !matches!(script.data, Act::Normal) {
                // a refusal to DATA: the client does not send the message
                continue;
            }
            if script.deaf_after_data {
                std::future::pending::<()>().await;
            }
            let mut stuffed = Vec::new();
            let mut data = Vec::new();
            loop {
                let Some(l) = w.line().await else { return };
                if l == b"." {
                    break;
                }
                stuffed.extend_from_slice(&l);
                stuffed.extend_from_slice(b"\r\n");
                if script
                    .drop_after_data_bytes
                    .is_some_and(|limit| stuffed.len() >= limit)
                {
                    // hangs up in the middle of the message
                    w.log.with(|c| {
                        c.events.push(Ev::Data {
                            tls,
                            stuffed: stuffed.clone(),
                        })
                    });
                    return;
                }
                let unstuffed: &[u8] = if l.first() == Some(&b'.') {
                    &l[1..]
                } else {
                    &l
                };
                data.extend_from_slice(unstuffed);
                data.extend_from_slice(b"\r\n");
            }
            let tls = w.stream.is_tls();
            w.log.with(|c| c.events.push(Ev::Data { tls, stuffed }));
            if matches!(script.body, Act::Normal) {
                let record = Received {
                    tls,
                    mail_from: mail_from.clone(),
                    rcpts: rcpts.clone(),
                    data,
                    auth: auth.clone(),
                };
                w.log.with(|c| c.received.push(record));
            }
            w.act(&script.body, b"250 2.0.0 queued as TESTID\r\n").await
        } else if upper == "RSET" {
            mail_from.clear();
            rcpts.clear();
            w.send(b"250 2.0.0 ok\r\n").await
        } else if upper == "NOOP" {
            w.send(b"250 2.0.0 ok\r\n").await
        } else if upper == "QUIT" {
            w.log.with(|c| c.quit = true);
            let _ = w.act(&script.quit, b"221 2.0.0 bye\r\n").await;
            return;
        } else {
            w.send(b"500 5.5.2 command not recognized\r\n").await
        };
        if !proceed {
            return;
        }
    }
}
