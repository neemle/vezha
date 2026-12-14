// Copy of rust-backend/crates/vezha-backend/src/db_fault_harness.rs lines 37-483 (the test module and the PgPool-bound tests dropped).
#![allow(dead_code, unused_imports)]
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What the endpoint does with a connection it accepts.
enum Role {
    /// Relay to the real server `host:port`.
    Forward(String),
    /// Speak the protocol just far enough to answer every statement with an error.
    ErrorOnEveryQuery,
    /// Speak the protocol just far enough to connect, then swallow every statement.
    SilentOnEveryQuery,
    /// Like `SilentOnEveryQuery`, but every statement is answered (with the error) once the
    /// test calls `release` (VEZHA-218 QA: an answer that is slow, not absent).
    HeldUntilReleased,
}

/// What the endpoint does with a NEW connection (`Shared::mode`).
const MODE_UP: u8 = 0;
/// Accept and close at once.
const MODE_CUT: u8 = 1;
/// Accept and swallow everything, never connect upstream, never answer.
const MODE_BLACKHOLE: u8 = 2;

struct Shared {
    role: Role,
    /// `MODE_UP`, `MODE_CUT` or `MODE_BLACKHOLE`.
    mode: AtomicU8,
    /// Connections accepted so far, up, cut or blackholed.
    accepted: AtomicUsize,
    /// Connections (by the `accepted` count) from this one on are accepted and closed at once while
    /// the mode is up, as in `MODE_CUT`; `usize::MAX`: no limit ([`FaultyPostgres::serve_only`]).
    serve_limit: AtomicUsize,
    /// A forwarding endpoint waits this long (milliseconds) before it relays a NEW connection: the
    /// connect of a loaded host ([`FaultyPostgres::delay_new_connections`]).
    connect_delay_ms: AtomicU64,
    /// Chunks of bytes read from a client (or a server) and dropped on purpose: by a
    /// blackhole, or by a fake server that never answers. A test reads it to know that a
    /// statement really reached the dead end.
    swallowed: AtomicUsize,
    /// Chunks a forwarding endpoint relayed (either direction) while it was up: a test reads it to
    /// know that a statement of its own reached the real server. It only grows.
    relayed: AtomicUsize,
    /// `true` once `release` was called (`Role::HeldUntilReleased`).
    release: tokio::sync::watch::Sender<bool>,
    /// One entry per accepted connection: its task (aborted by `cut`) and the switch a
    /// blackhole flips to make a relayed connection stop relaying.
    connections: Mutex<Vec<(tokio::task::JoinHandle<()>, Arc<AtomicBool>)>>,
    /// A tap on what clients send through a forwarding endpoint ([`FaultyPostgres::tap_statement`]).
    tap: Mutex<Option<Tap>>,
}

/// VEZHA-29 S-RAW-1b: what the E-INC-8 QA did with a global diesel instrumentation (see a statement go by, pause it, let a writer commit)
/// cannot be done that way any more: since PG2c-8 every pool puts its OWN counting instrumentation on each connection after it is
/// established, which replaces the global default, so a hook installed with `set_default_instrumentation` sees the connection's setup
/// statements and nothing after. The endpoint sees the bytes of every statement instead: it records what clients send and, the first time ONE
/// chunk holds all the needles, runs `on_match` (blocking, off the runtime) BEFORE that chunk is relayed to the server.
struct Tap {
    seen: Vec<u8>,
    needles: Vec<Vec<u8>>,
    fired: bool,
    on_match: Arc<dyn Fn() + Send + Sync>,
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub(crate) struct FaultyPostgres {
    addr: SocketAddr,
    shared: Arc<Shared>,
    acceptor: tokio::task::JoinHandle<()>,
    /// The URL a `PgPool` connects to (the original credentials and database
    /// name when forwarding).
    url: String,
}

impl Drop for FaultyPostgres {
    fn drop(&mut self) {
        self.acceptor.abort();
        for (handle, _) in self.shared.connections.lock().unwrap().drain(..) {
            handle.abort();
        }
    }
}

/// `(scheme, userinfo with its '@' or "", host:port, path with its '/' or "")` of a
/// `postgres://` URL.
fn split_url(url: &str) -> (&str, &str, &str, &str) {
    let (scheme, rest) = url.split_once("://").expect("a postgres:// URL");
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    match authority.rfind('@') {
        Some(at) => (scheme, &authority[..=at], &authority[at + 1..], path),
        None => (scheme, "", authority, path),
    }
}

impl FaultyPostgres {
    /// An endpoint in front of the server `database_url` names. [`url`](Self::url)
    /// is that URL with the host and port of the endpoint.
    pub(crate) async fn forwarding(database_url: &str) -> FaultyPostgres {
        let (scheme, userinfo, upstream, path) = split_url(database_url);
        let (listener, addr) = bind().await;
        let url = format!("{scheme}://{userinfo}{addr}{path}");
        Self::serve(listener, addr, Role::Forward(upstream.to_string()), url)
    }

    /// An endpoint that lets a client connect and fails every statement.
    pub(crate) async fn answering_every_query_with_an_error() -> FaultyPostgres {
        let (listener, addr) = bind().await;
        let url = format!("postgres://postgres@{addr}/fake");
        Self::serve(listener, addr, Role::ErrorOnEveryQuery, url)
    }

    /// An endpoint that lets a client connect and never answers a statement.
    pub(crate) async fn never_answering_a_query() -> FaultyPostgres {
        let (listener, addr) = bind().await;
        let url = format!("postgres://postgres@{addr}/silent");
        Self::serve(listener, addr, Role::SilentOnEveryQuery, url)
    }

    /// An endpoint that lets a client connect, holds every statement and answers the held and
    /// the later ones (with an error) once [`release`](Self::release) is called: a database
    /// that is slow, as opposed to one that never answers.
    pub(crate) async fn answering_after_release() -> FaultyPostgres {
        let (listener, addr) = bind().await;
        let url = format!("postgres://postgres@{addr}/held");
        Self::serve(listener, addr, Role::HeldUntilReleased, url)
    }

    /// Lets a [`answering_after_release`](Self::answering_after_release) endpoint answer.
    pub(crate) fn release(&self) {
        self.shared.release.send_replace(true);
    }

    fn serve(listener: TcpListener, addr: SocketAddr, role: Role, url: String) -> FaultyPostgres {
        let shared = Arc::new(Shared {
            role,
            mode: AtomicU8::new(MODE_UP),
            accepted: AtomicUsize::new(0),
            serve_limit: AtomicUsize::new(usize::MAX),
            connect_delay_ms: AtomicU64::new(0),
            swallowed: AtomicUsize::new(0),
            relayed: AtomicUsize::new(0),
            release: tokio::sync::watch::channel(false).0,
            connections: Mutex::new(Vec::new()),
            tap: Mutex::new(None),
        });
        let acceptor = tokio::spawn(accept_loop(listener, shared.clone()));
        FaultyPostgres {
            addr,
            shared,
            acceptor,
            url,
        }
    }

    /// The URL to hand to `PgPool::new` / `AppConfig::business_db_url`.
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// Address of the endpoint (a dead address once it is dropped).
    #[allow(dead_code)]
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Connections the endpoint has accepted so far, whether it was up or down:
    /// a test reads it to see that the pool really tried to reconnect.
    pub(crate) fn accepted(&self) -> usize {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    /// The database goes away: every live connection is closed and every new one
    /// is accepted and closed at once, until [`restore`](Self::restore).
    pub(crate) fn cut(&self) {
        let mut connections = self.shared.connections.lock().unwrap();
        // under the lock, so the accept loop cannot register a connection that
        // this call would miss
        self.shared.mode.store(MODE_CUT, Ordering::SeqCst);
        for (handle, _) in connections.drain(..) {
            handle.abort();
        }
    }

    /// New connections are accepted and closed at once (a server at its connection limit, a
    /// listener that is going away) while the live ones are left alone, until
    /// [`restore`](Self::restore). Unlike [`cut`](Self::cut) nothing that is open is closed.
    pub(crate) fn refuse_new_connections(&self) {
        let _connections = self.shared.connections.lock().unwrap();
        // under the lock, like `cut`
        self.shared.mode.store(MODE_CUT, Ordering::SeqCst);
    }

    /// A forwarding endpoint takes `delay` to establish every NEW connection from now on (what a
    /// connect costs on a loaded host: the TCP accept, the authentication round trips); the live
    /// connections are not slowed.
    pub(crate) fn delay_new_connections(&self, delay: std::time::Duration) {
        self.shared
            .connect_delay_ms
            .store(delay.as_millis() as u64, Ordering::SeqCst);
    }

    /// Serves the next `n` connections (counted from now) and accepts and closes every one after
    /// them, until [`restore`](Self::restore): a server that took the first connection(s) and is at
    /// its limit. Deterministic, where a poll that calls `refuse_new_connections` after the first
    /// accept would race with the next connect.
    pub(crate) fn serve_only(&self, n: usize) {
        let _connections = self.shared.connections.lock().unwrap();
        self.shared
            .serve_limit
            .store(self.accepted() + n, Ordering::SeqCst);
    }

    /// The network drops every packet (VEZHA-218): no connection is closed and none is
    /// refused. Every relayed connection stops relaying (what the client sends is read and
    /// dropped, what the server sends is read and dropped) and every new one is accepted,
    /// read and never answered, until [`restore`](Self::restore). Only a forwarding
    /// endpoint relays, so only there is anything to swallow on the live connections.
    pub(crate) fn blackhole(&self) {
        let connections = self.shared.connections.lock().unwrap();
        // under the lock, like `cut`
        self.shared.mode.store(MODE_BLACKHOLE, Ordering::SeqCst);
        for (_, frozen) in connections.iter() {
            frozen.store(true, Ordering::SeqCst);
        }
    }

    /// The database is back: new connections go through again. Connections cut
    /// before stay closed (the pool reconnects on its next use), connections
    /// swallowed by a blackhole stay swallowed (their packets are gone).
    pub(crate) fn restore(&self) {
        self.shared.mode.store(MODE_UP, Ordering::SeqCst);
        self.shared.serve_limit.store(usize::MAX, Ordering::SeqCst);
    }

    /// Records everything clients send through this forwarding endpoint from now on and, the first time one chunk of it holds every
    /// `needles` text (the statement of a step, whose bytes the driver sends as they are), calls `on_match` and waits for it before the
    /// chunk goes on to the server: the test's pause between two statements.
    pub(crate) fn tap_statement(
        &self,
        needles: &[&str],
        on_match: impl Fn() + Send + Sync + 'static,
    ) {
        *self.shared.tap.lock().unwrap() = Some(Tap {
            seen: Vec::new(),
            needles: needles.iter().map(|n| n.as_bytes().to_vec()).collect(),
            fired: false,
            on_match: Arc::new(on_match),
        });
    }

    /// What the tap has seen the clients send (lossy text), and whether it fired.
    pub(crate) fn tapped(&self) -> (String, bool) {
        match self.shared.tap.lock().unwrap().as_ref() {
            Some(tap) => (String::from_utf8_lossy(&tap.seen).into_owned(), tap.fired),
            None => (String::new(), false),
        }
    }

    /// Chunks the endpoint has read and dropped on purpose (a blackhole, or a fake that
    /// never answers). A statement that reached the dead end counts at least one.
    pub(crate) fn swallowed(&self) -> usize {
        self.shared.swallowed.load(Ordering::SeqCst)
    }

    /// Chunks a forwarding endpoint has relayed (to the real server or back) while it was up. A
    /// statement that was sent and answered counts at least two; a test that needs "the tick has
    /// begun" watches it grow.
    pub(crate) fn relayed(&self) -> usize {
        self.shared.relayed.load(Ordering::SeqCst)
    }
}

async fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the fault endpoint on a loopback port");
    let addr = listener.local_addr().expect("local address");
    (listener, addr)
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let seen = shared.accepted.fetch_add(1, Ordering::SeqCst);
        let mut connections = shared.connections.lock().unwrap();
        let frozen = Arc::new(AtomicBool::new(false));
        let mode = match shared.mode.load(Ordering::SeqCst) {
            MODE_UP if seen >= shared.serve_limit.load(Ordering::SeqCst) => MODE_CUT,
            other => other,
        };
        let handle = match mode {
            MODE_CUT => {
                drop(connections);
                drop(socket); // accepted and closed: what a dead server looks like
                continue;
            }
            // accepted and swallowed: what a network that drops packets looks like
            MODE_BLACKHOLE => {
                frozen.store(true, Ordering::SeqCst);
                tokio::spawn(swallow(socket, shared.clone()))
            }
            _ => match &shared.role {
                Role::Forward(upstream) => tokio::spawn(forward(
                    socket,
                    upstream.clone(),
                    frozen.clone(),
                    shared.clone(),
                )),
                Role::ErrorOnEveryQuery => tokio::spawn(answer_with_errors(socket, None, false)),
                Role::SilentOnEveryQuery => {
                    tokio::spawn(answer_with_errors(socket, Some(shared.clone()), false))
                }
                Role::HeldUntilReleased => {
                    tokio::spawn(answer_with_errors(socket, Some(shared.clone()), true))
                }
            },
        };
        connections.push((handle, frozen));
    }
}

/// Reads and drops everything the client sends, forever: the connection is open and nobody
/// answers (the endpoint is blackholed).
async fn swallow(mut socket: tokio::net::TcpStream, shared: Arc<Shared>) {
    let mut buf = [0_u8; 8192];
    while let Ok(n) = socket.read(&mut buf).await {
        if n == 0 {
            return;
        }
        shared.swallowed.fetch_add(1, Ordering::SeqCst);
    }
}

/// Relays between the client and the upstream server until one side closes, unless the
/// connection is `frozen` (a blackhole): then every chunk, in both directions, is read and
/// dropped, and neither side is told anything (not even that the other one closed).
async fn forward(
    client: tokio::net::TcpStream,
    upstream: String,
    frozen: Arc<AtomicBool>,
    shared: Arc<Shared>,
) {
    // a loaded host: every new connection takes this long to be established (zero: no delay)
    let delay = shared.connect_delay_ms.load(Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
        return;
    };
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    tokio::join!(
        pump(&mut client_read, &mut server_write, &frozen, &shared, true),
        pump(&mut server_read, &mut client_write, &frozen, &shared, false),
    );
}

async fn pump(
    from: &mut tokio::net::tcp::OwnedReadHalf,
    to: &mut tokio::net::tcp::OwnedWriteHalf,
    frozen: &AtomicBool,
    shared: &Shared,
    from_client: bool,
) {
    let mut buf = [0_u8; 8192];
    loop {
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if from_client {
                    let pause = {
                        let mut guard = shared.tap.lock().unwrap();
                        match guard.as_mut() {
                            Some(tap) => {
                                if tap.seen.len() < (4 << 20) {
                                    tap.seen.extend_from_slice(&buf[..n]);
                                }
                                if !tap.fired
                                    && tap.needles.iter().all(|needle| contains(&buf[..n], needle))
                                {
                                    tap.fired = true;
                                    Some(tap.on_match.clone())
                                } else {
                                    None
                                }
                            }
                            None => None,
                        }
                    };
                    if let Some(on_match) = pause {
                        // the callback blocks (a channel of the test): off the runtime, and the chunk waits for it
                        let _ = tokio::task::spawn_blocking(move || on_match()).await;
                    }
                }
                if frozen.load(Ordering::SeqCst) {
                    shared.swallowed.fetch_add(1, Ordering::SeqCst);
                } else if to.write_all(&buf[..n]).await.is_err() {
                    break;
                } else {
                    shared.relayed.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    }
    if !frozen.load(Ordering::SeqCst) {
        let _ = to.shutdown().await;
    }
}

/// `ErrorResponse` (severity ERROR, SQLSTATE 57014, a message that must never
/// reach an HTTP body) followed by `ReadyForQuery`.
fn error_then_ready() -> Vec<u8> {
    let mut fields = Vec::new();
    for (tag, text) in [
        (b'S', "ERROR"),
        (b'V', "ERROR"),
        (b'C', "57014"),
        (
            b'M',
            "canceling statement due to statement timeout [fault-endpoint-secret]",
        ),
        // what a real constraint failure carries besides its message (VEZHA-239): the failing
        // row or key, a hint, the context and the constraint's name. Only the name and the
        // message are meant for a log.
        (
            b'D',
            "Failing row contains (fault-detail-secret-row, 424242)",
        ),
        (b'H', "fault-hint-secret"),
        (b'W', "fault-where-secret"),
        (b'n', "fault_check_name"),
    ] {
        fields.push(tag);
        fields.extend_from_slice(text.as_bytes());
        fields.push(0);
    }
    fields.push(0);
    let mut out = vec![b'E'];
    out.extend_from_slice(&((fields.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(&fields);
    out.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
    out
}

/// A Postgres server that accepts any startup and fails every statement. The
/// client (`tokio_postgres`, `NoTls`) sends no SSL request; after the startup
/// message every frontend message is `tag, length, body`, and a statement ends
/// with `Sync` (`S`), which is where the error is answered. With `silent` the statement is
/// swallowed instead (counted in `Shared::swallowed`) and nothing is ever answered, unless
/// `held`: then the statement is answered (with the error) once `Shared::release` is true.
async fn answer_with_errors(
    mut socket: tokio::net::TcpStream,
    silent: Option<Arc<Shared>>,
    held: bool,
) {
    let mut len = [0_u8; 4];
    if socket.read_exact(&mut len).await.is_err() {
        return;
    }
    let startup = i32::from_be_bytes(len) as usize;
    let mut body = vec![0_u8; startup.saturating_sub(4)];
    if socket.read_exact(&mut body).await.is_err() {
        return;
    }
    // AuthenticationOk, then ReadyForQuery (idle)
    let hello = [
        b'R', 0, 0, 0, 8, 0, 0, 0, 0, //
        b'Z', 0, 0, 0, 5, b'I',
    ];
    if socket.write_all(&hello).await.is_err() {
        return;
    }
    loop {
        let mut tag = [0_u8; 1];
        if socket.read_exact(&mut tag).await.is_err() {
            return;
        }
        let mut len = [0_u8; 4];
        if socket.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut body = vec![0_u8; (i32::from_be_bytes(len) as usize).saturating_sub(4)];
        if socket.read_exact(&mut body).await.is_err() {
            return;
        }
        if tag[0] == b'S'
            && let Some(shared) = &silent
        {
            shared.swallowed.fetch_add(1, Ordering::SeqCst);
            if !held {
                continue;
            }
            // a slow database: the statement is answered once the test lets it
            let mut released = shared.release.subscribe();
            if released.wait_for(|open| *open).await.is_err() {
                return;
            }
        }
        // Terminate, or Sync (the end of a statement) whose answer cannot be sent
        if tag[0] == b'X'
            || (tag[0] == b'S' && socket.write_all(&error_then_ready()).await.is_err())
        {
            return;
        }
    }
}
