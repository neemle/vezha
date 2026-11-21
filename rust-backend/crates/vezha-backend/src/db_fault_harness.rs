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
//!   assert the recovery on the SAME pool.
//! * [`FaultyPostgres::answering_every_query_with_an_error`] needs no server at
//!   all: it speaks just enough of the Postgres wire protocol to let a client
//!   connect and answers every statement with an `ErrorResponse`. That is what a
//!   live connection whose statements fail (timeout, lock, missing relation)
//!   looks like, and it is deterministic. The plain test tier uses it.
//!
//! Nothing here touches production code.

use super::*;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What the endpoint does with a connection it accepts.
enum Role {
    /// Relay to the real server `host:port`.
    Forward(String),
    /// Speak the protocol just far enough to answer every statement with an error.
    ErrorOnEveryQuery,
}

struct Shared {
    role: Role,
    up: AtomicBool,
    /// Connections accepted so far, up or down.
    accepted: AtomicUsize,
    /// One task per accepted connection, aborted by `cut`.
    connections: Mutex<Vec<tokio::task::JoinHandle<()>>>,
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
        for handle in self.shared.connections.lock().unwrap().drain(..) {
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

    fn serve(listener: TcpListener, addr: SocketAddr, role: Role, url: String) -> FaultyPostgres {
        let shared = Arc::new(Shared {
            role,
            up: AtomicBool::new(true),
            accepted: AtomicUsize::new(0),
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
        self.shared.up.store(false, Ordering::SeqCst);
        for handle in connections.drain(..) {
            handle.abort();
        }
    }

    /// The database is back: new connections go through again. Connections cut
    /// before stay closed (the pool reconnects on its next use).
    pub(crate) fn restore(&self) {
        self.shared.up.store(true, Ordering::SeqCst);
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
        shared.accepted.fetch_add(1, Ordering::SeqCst);
        let mut connections = shared.connections.lock().unwrap();
        if !shared.up.load(Ordering::SeqCst) {
            drop(connections);
            drop(socket); // accepted and closed: what a dead server looks like
            continue;
        }
        let handle = match &shared.role {
            Role::Forward(upstream) => tokio::spawn(forward(socket, upstream.clone())),
            Role::ErrorOnEveryQuery => tokio::spawn(answer_with_errors(socket)),
        };
        connections.push(handle);
    }
}

async fn forward(mut client: tokio::net::TcpStream, upstream: String) {
    let Ok(mut server) = tokio::net::TcpStream::connect(&upstream).await else {
        return;
    };
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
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
/// with `Sync` (`S`), which is where the error is answered.
async fn answer_with_errors(mut socket: tokio::net::TcpStream) {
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
            if pool.client.read().await.is_closed() {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        assert!(pool.client.read().await.is_closed(), "the connection died");
        assert!(pool.get().await.is_err(), "the reconnect is refused");
        fake.restore();
        assert!(pool.get().await.is_ok(), "the same pool reconnects");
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
    /// the source, as the other pins of this crate do.
    #[test]
    fn a_production_build_keeps_the_ten_second_connect_bound() {
        let main = include_str!("main.rs").replace("\r\n", "\n");
        assert_eq!(
            main.matches("const POSTGRES_CONNECT_TIMEOUT").count(),
            2,
            "exactly one production and one test constant"
        );
        assert_eq!(
            main.matches(
                "#[cfg(not(test))]\nconst POSTGRES_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(10);\n"
            )
            .count(),
            1,
            "a production build waits 10 s for a database that does not answer"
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
