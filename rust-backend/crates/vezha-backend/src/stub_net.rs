//! TEST-ONLY shared loopback plumbing of the in-process stubs (VEZHA-136).
//!
//! The mail, NATS, Redis, Telegram and OIDC stubs each used to bind their own
//! `127.0.0.1:0` listener, run their own accept loop and abort it on drop. They
//! share this one implementation instead:
//!
//! * [`bind_loopback`] binds an ephemeral loopback port;
//! * [`accept_loop`] serves every accepted connection with a callback (the raw
//!   protocol stubs: SMTP, NATS, Redis);
//! * [`serve_http`] serves an axum router on the listener, and closes a new
//!   connection at once while the stub's `dropping` flag is set (the HTTP
//!   stubs: Telegram, OIDC);
//! * [`StubTask`] aborts the server task when the stub is dropped.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::{TcpListener, TcpStream};

/// Binds `127.0.0.1:0` for the `what` stub; panics with the stub's name on failure.
pub(crate) async fn bind_loopback(what: &str) -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind the {what} stub on a loopback port: {e}"));
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

/// The server task of a stub: aborted when dropped.
pub(crate) struct StubTask(tokio::task::JoinHandle<()>);

impl StubTask {
    /// Stops the accept loop now (new connections are refused afterwards).
    pub(crate) fn abort(&self) {
        self.0.abort();
    }
}

impl Drop for StubTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Accepts connections on `listener` until the task is aborted, handing each
/// to `on_connection` (which spawns its own task).
pub(crate) fn accept_loop<F>(listener: TcpListener, on_connection: F) -> StubTask
where
    F: Fn(TcpStream) + Send + 'static,
{
    StubTask(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            on_connection(stream);
        }
    }))
}

/// A listener that accepts a connection and closes it at once, without
/// reading a request, while `dropping` is set.
struct DroppingListener {
    inner: TcpListener,
    dropping: Arc<AtomicBool>,
}

impl axum::serve::Listener for DroppingListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (io, addr) = axum::serve::Listener::accept(&mut self.inner).await;
            if self.dropping.load(Ordering::SeqCst) {
                drop(io);
                continue;
            }
            return (io, addr);
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Serves `router` on `listener`, closing new connections while `dropping` is set.
pub(crate) fn serve_http(
    listener: TcpListener,
    dropping: Arc<AtomicBool>,
    router: axum::Router,
) -> StubTask {
    let listener = DroppingListener {
        inner: listener,
        dropping,
    };
    StubTask(tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_accept_loop_serves_each_connection_and_stops_on_drop() {
        let (listener, addr) = bind_loopback("test").await;
        assert!(addr.ip().is_loopback());
        let seen = Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        let task = accept_loop(listener, move |_stream| {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        for _ in 0..2 {
            TcpStream::connect(addr).await.unwrap();
        }
        for _ in 0..200 {
            if seen.load(Ordering::SeqCst) == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(seen.load(Ordering::SeqCst), 2);
        drop(task);
        let mut refused = false;
        for _ in 0..200 {
            if TcpStream::connect(addr).await.is_err() {
                refused = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            refused,
            "the port must refuse connections once the stub is dropped"
        );
    }

    /// VEZHA-136 QA: the five stubs share this module's abort-on-drop, so a stub that is dropped
    /// frees its port for good (a stub that forgot to hold its `StubTask` would keep serving).
    #[tokio::test]
    async fn every_stub_stops_listening_when_it_is_dropped() {
        use crate::mail_stub::SmtpStub;
        use crate::nats_stub::NatsStub;
        use crate::oidc_stub::OidcStub;
        use crate::redis_stub::RedisStub;
        use crate::telegram_stub::{TelegramStub, base_for};

        fn port_of(url: &str) -> u16 {
            url.trim_end_matches('/')
                .rsplit(':')
                .next()
                .and_then(|p| p.split('/').next())
                .and_then(|p| p.parse().ok())
                .unwrap_or_else(|| panic!("no port in {url}"))
        }
        async fn listens(port: u16) -> bool {
            TcpStream::connect(("127.0.0.1", port)).await.is_ok()
        }

        let smtp = SmtpStub::start().await;
        let nats = NatsStub::start().await;
        let redis = RedisStub::start().await;
        let telegram = TelegramStub::start().await;
        let oidc = OidcStub::start().await;
        let ports = [
            ("SMTP", smtp.port()),
            ("NATS", port_of(&nats.url())),
            ("Redis", port_of(&redis.url())),
            ("Telegram", port_of(&base_for(&telegram.token))),
            (
                "OIDC",
                port_of(oidc.issuer().split("/realms/").next().unwrap()),
            ),
        ];
        for (name, port) in ports {
            assert!(
                listens(port).await,
                "the {name} stub listens while it lives"
            );
        }
        drop((smtp, nats, redis, telegram, oidc));
        for (name, port) in ports {
            let mut refused = false;
            for _ in 0..200 {
                if !listens(port).await {
                    refused = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(refused, "the {name} stub must stop listening once dropped");
        }
    }

    #[tokio::test]
    async fn a_dropping_http_listener_closes_new_connections_at_once() {
        let (listener, addr) = bind_loopback("test").await;
        let dropping = Arc::new(AtomicBool::new(true));
        let _task = serve_http(listener, dropping.clone(), axum::Router::new());
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 8];
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("the dropped connection is closed promptly");
        assert!(matches!(read, Ok(0) | Err(_)), "closed without a response");
        dropping.store(false, Ordering::SeqCst);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await
        .expect("served promptly");
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 404"));
    }
}
