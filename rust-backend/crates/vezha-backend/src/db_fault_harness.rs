//! TEST-ONLY database fault injection (VEZHA-96).
//!
//! The auth path asks the business database twice per request (who is this
//! token, is the account blocked or deleted). To test what the code does when
//! the SECOND answer cannot be had, a test needs a database that can go away
//! (and come back) at a chosen moment, on the pool the application really uses.
//! [`FaultyPostgres`] is a TCP endpoint in the test process that the pool
//! connects to instead of the database; it comes in two shapes:
//!
//! * [`FaultyPostgres::forwarding`] sits in front of the real disposable
//!   Postgres and relays bytes. [`FaultyPostgres::cut`] kills every relayed
//!   connection and makes the endpoint accept and drop every new one, which is
//!   what a database that is down looks like to the pool (the client sees its
//!   connection close, the reconnect in `PgPool::get` is refused);
//!   [`FaultyPostgres::restore`] lets connections through again, so a test can
//!   assert the recovery on the SAME pool. [`FaultyPostgres::blackhole`] is the
//!   other way a database can be unreachable (VEZHA-218): nothing is refused or
//!   closed, every byte of every connection, the live ones and the new ones, is
//!   read and dropped, as by a firewall that drops packets. The client's socket
//!   stays open and a statement on it is never answered. `restore` lets NEW
//!   connections through again; the connections that were swallowed stay dead
//!   (their packets are gone for good), which is what a client sees once the
//!   network is back but its old socket is not.
//! * [`FaultyPostgres::answering_every_query_with_an_error`] needs no server at
//!   all: it speaks just enough of the Postgres wire protocol to let a client
//!   connect and answers every statement with an `ErrorResponse`. That is what a
//!   live connection whose statements fail (timeout, lock, missing relation)
//!   looks like, and it is deterministic. The plain test tier uses it.
//! * [`FaultyPostgres::never_answering_a_query`] is the same fake server that
//!   answers the startup and then swallows every statement without a word: a
//!   connection that is open and a database that does not answer, with no
//!   server at all. The plain test tier uses it for the blackhole.
//!
//! Nothing here touches production code.

use super::*;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    /// How many of the NEW connections the delay above still applies to (`usize::MAX`: every one, the default; VEZHA-35 PG2c-9:
    /// [`FaultyPostgres::delay_first_connections`] sets a count, so that a stall can be ONE connect, as it is on a loaded host).
    connect_delay_budget: AtomicUsize,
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
            connect_delay_budget: AtomicUsize::new(usize::MAX),
            swallowed: AtomicUsize::new(0),
            relayed: AtomicUsize::new(0),
            release: tokio::sync::watch::channel(false).0,
            connections: Mutex::new(Vec::new()),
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
            .connect_delay_budget
            .store(usize::MAX, Ordering::SeqCst);
        self.shared
            .connect_delay_ms
            .store(delay.as_millis() as u64, Ordering::SeqCst);
    }

    /// [`delay_new_connections`](Self::delay_new_connections) for the next `n` connections only: a stall of ONE connect (a checkpoint, a
    /// paused VM, a starved host: the PG2c-8 QA's mechanism for the unattributed failure of the streaming snapshot test), after which
    /// connects take what they always took. Deterministic: the count is taken at the moment the connection is relayed.
    pub(crate) fn delay_first_connections(&self, n: usize, delay: std::time::Duration) {
        self.shared.connect_delay_budget.store(n, Ordering::SeqCst);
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
    let delayed = delay > 0
        && shared
            .connect_delay_budget
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                // (`usize::MAX` is "every connection": it is never counted down)
                match left {
                    0 => None,
                    usize::MAX => Some(usize::MAX),
                    n => Some(n - 1),
                }
            })
            .is_ok();
    if delayed {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
        return;
    };
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    tokio::join!(
        pump(&mut client_read, &mut server_write, &frozen, &shared),
        pump(&mut server_read, &mut client_write, &frozen, &shared),
    );
}

async fn pump(
    from: &mut tokio::net::tcp::OwnedReadHalf,
    to: &mut tokio::net::tcp::OwnedWriteHalf,
    frozen: &AtomicBool,
    shared: &Shared,
) {
    let mut buf = [0_u8; 8192];
    loop {
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_split_and_rebuilt() {
        assert_eq!(
            split_url("postgres://postgres@pg:5432/vezha_t_1"),
            ("postgres", "postgres@", "pg:5432", "/vezha_t_1")
        );
        assert_eq!(
            split_url("postgres://u:p@127.0.0.1:54330/postgres?sslmode=disable"),
            (
                "postgres",
                "u:p@",
                "127.0.0.1:54330",
                "/postgres?sslmode=disable"
            )
        );
        assert_eq!(
            split_url("postgresql://host:1"),
            ("postgresql", "", "host:1", "")
        );
    }

    /// The fake server is a real enough Postgres for the production pool: it
    /// connects, a statement fails with the server's error, and the connection
    /// stays usable for the next statement.
    #[tokio::test]
    async fn the_error_endpoint_connects_and_fails_every_statement() {
        let fake = FaultyPostgres::answering_every_query_with_an_error().await;
        let pool = PgPool::new(fake.url(), "fault-test")
            .await
            .expect("the pool connects to the fake");
        for _ in 0..2 {
            let guard = pool.get().await.expect("a live client");
            let err = guard
                .query_opt("SELECT 1", &[])
                .await
                .expect_err("every statement fails");
            let db_error = err.as_db_error().expect("an ErrorResponse from the server");
            assert!(
                db_error.message().contains("fault-endpoint-secret"),
                "the database error text is what a log would show: {err:?}"
            );
            assert_eq!(db_error.code().code(), "57014");
        }
    }

    /// `cut` closes the connection the pool holds and refuses the reconnect;
    /// `restore` lets the very same pool come back.
    #[tokio::test]
    async fn cut_closes_the_pool_and_restore_lets_it_reconnect() {
        let fake = FaultyPostgres::answering_every_query_with_an_error().await;
        let pool = PgPool::new(fake.url(), "fault-test").await.unwrap();
        fake.cut();
        for _ in 0..200 {
            if pool.all_connections_closed() {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        assert!(pool.all_connections_closed(), "the connection died");
        assert!(pool.get().await.is_err(), "the reconnect is refused");
        fake.restore();
        assert!(pool.get().await.is_ok(), "the same pool reconnects");
    }

    /// A blackholed endpoint (VEZHA-218) closes and refuses nothing: the bytes of a live
    /// connection are dropped in both directions, a NEW connection is accepted and never
    /// answered, and after `restore` only new connections are relayed again (the swallowed
    /// ones stay dead). Proved with a plain echo server behind it.
    #[tokio::test]
    async fn a_blackholed_endpoint_drops_every_packet_and_restore_relays_new_connections_only() {
        async fn echoes(socket: &mut tokio::net::TcpStream, text: &[u8]) -> bool {
            socket.write_all(text).await.unwrap();
            let mut got = vec![0_u8; text.len()];
            matches!(
                tokio::time::timeout(StdDuration::from_millis(400), socket.read_exact(&mut got))
                    .await,
                Ok(Ok(_)) if got == text
            )
        }
        let (listener, upstream) = bind().await;
        let echo = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        let endpoint = FaultyPostgres::forwarding(&format!("postgres://u@{upstream}/db")).await;
        let mut live = tokio::net::TcpStream::connect(endpoint.addr())
            .await
            .unwrap();
        assert!(echoes(&mut live, b"one").await, "relayed while up");
        assert_eq!(endpoint.swallowed(), 0);

        endpoint.blackhole();
        assert!(
            !echoes(&mut live, b"two").await,
            "a live connection is swallowed"
        );
        let mut during = tokio::net::TcpStream::connect(endpoint.addr())
            .await
            .unwrap();
        assert!(
            !echoes(&mut during, b"three").await,
            "a new one is swallowed"
        );
        assert!(endpoint.swallowed() >= 2, "{}", endpoint.swallowed());
        // nothing was closed: a read times out, it does not see an end of stream
        let mut probe = [0_u8; 1];
        assert!(
            tokio::time::timeout(StdDuration::from_millis(200), live.read(&mut probe))
                .await
                .is_err(),
            "a blackhole sends no FIN and no RST"
        );

        endpoint.restore();
        let mut after = tokio::net::TcpStream::connect(endpoint.addr())
            .await
            .unwrap();
        assert!(
            echoes(&mut after, b"four").await,
            "a new connection is relayed again"
        );
        assert!(
            !echoes(&mut live, b"five").await,
            "a swallowed connection stays dead"
        );
        assert!(
            !echoes(&mut during, b"six").await,
            "so does one accepted in the hole"
        );
        assert_eq!(endpoint.accepted(), 3);
        echo.abort();
    }

    /// A database that accepts the TCP connection and never answers (what a
    /// blackhole or a hung postmaster looks like to the client) fails the connect
    /// when the bound runs out, with a message that says so, instead of waiting for
    /// the operating system (VEZHA-96 tech lead review).
    #[tokio::test]
    async fn a_database_that_never_answers_fails_the_connect_within_its_bound() {
        let (listener, addr) = bind().await;
        let silent = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket); // accepted, never read, never answered
            }
        });
        let started = Instant::now();
        // The guard makes a regression (no bound at all) FAIL here instead of hanging
        // the plain tier until the operating system gives up.
        let err = tokio::time::timeout(
            StdDuration::from_secs(10),
            connect_postgres_within(
                &format!("postgres://postgres@{addr}/silent"),
                "silent-test",
                StdDuration::from_millis(300),
            ),
        )
        .await
        .expect("the connect must give up by itself within its bound")
        .expect_err("no answer, no connection");
        let waited = started.elapsed();
        silent.abort();
        assert!(
            err.to_string().contains("timed out after 300ms"),
            "the message names the bound: {err:#}"
        );
        assert!(
            waited >= StdDuration::from_millis(300) && waited < StdDuration::from_secs(10),
            "waited {waited:?}"
        );
    }

    /// A test process connects with a 300 s bound, a production build with 10 s (VEZHA-228: the
    /// two `cfg` constants in `main.rs`), and the tests above go through
    /// `connect_postgres_within` with their own limit, so nothing in a test run would notice if
    /// the production value were changed or the `cfg` attributes were swapped. This pins them by
    /// the source, as the other pins of this crate do. (VEZHA-35 PG2c-7, F-9: the production
    /// constant is now `PRODUCTION_CONNECT_TIMEOUT`, which a unit test reads as a VALUE,
    /// `pg2c7_tests`; the line below is that the `cfg(not(test))` constant IS that constant, the
    /// pin of the value moved to the new constant: rulebook 701.1, the text was
    /// `StdDuration::from_secs(10)`.)
    #[test]
    fn a_production_build_keeps_the_ten_second_connect_bound() {
        let main = include_str!("pg_pool.rs").replace("\r\n", "\n");
        assert_eq!(
            main.matches("const POSTGRES_CONNECT_TIMEOUT").count(),
            2,
            "exactly one production and one test constant"
        );
        assert_eq!(
            main.matches(
                "#[cfg(not(test))]\nconst POSTGRES_CONNECT_TIMEOUT: StdDuration = PRODUCTION_CONNECT_TIMEOUT;\n"
            )
            .count(),
            1,
            "a production build waits PRODUCTION_CONNECT_TIMEOUT (10 s, `pg2c7_tests`) for a database that does not answer"
        );
        assert_eq!(
            main.matches(
                "pub(crate) const PRODUCTION_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(10);\n"
            )
            .count(),
            1,
            "the production bound is 10 s, in one place"
        );
        assert_eq!(
            main.matches(
                "#[cfg(test)]\nconst POSTGRES_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(300);\n"
            )
            .count(),
            1,
            "a test process waits 300 s"
        );
        assert!(
            main.contains(
                "connect_postgres_within(connection, label, POSTGRES_CONNECT_TIMEOUT).await"
            ),
            "connect_postgres takes the bound from the constant"
        );
    }

    /// The bound does not slow a refusal: a port nobody listens on fails at once,
    /// with the connect error and not the timeout, even with a long bound.
    #[tokio::test]
    async fn a_refused_connection_still_fails_at_once() {
        let (listener, addr) = bind().await;
        drop(listener);
        let started = Instant::now();
        let err = connect_postgres_within(
            &format!("postgres://postgres@{addr}/closed"),
            "closed-test",
            StdDuration::from_secs(60),
        )
        .await
        .expect_err("nobody listens");
        assert!(
            started.elapsed() < StdDuration::from_secs(10),
            "a refusal must not wait for the bound"
        );
        assert!(
            !err.to_string().contains("timed out"),
            "a refusal is not a timeout: {err:#}"
        );
    }
}
