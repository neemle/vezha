//! The sockets the browsers' WebSockets run on (VEZHA-241 TL).
//!
//! WHY THIS EXISTS. A terminal, VNC or docker-exec session sends the agent's output to the
//! browser through a channel (2048 frames) into the relay of the browser socket. The hub bounds
//! how long a frame from the agent waits for ROOM in that channel
//! ([`crate::grpc_modes::TUNNEL_SEND_TIMEOUT`]): a browser that stops reading is cut off, a slow
//! browser that keeps reading is not. Room appears when the relay's `socket.send` of an earlier
//! frame completes, and that is where the Linux kernel gets in the way: a socket is reported
//! writable again only after about HALF of the bytes queued in its send buffer (4 MiB at most) are
//! gone. A steady reader of a few hundred KB/s under a sustained flood therefore kept one frame
//! waiting for tens of seconds although it never stopped reading, and the bound cut it off (the
//! QA of VEZHA-241: 107 KB/s stopped at 5.7 s, 360 KB/s at 18.7 s).
//!
//! `TCP_NOTSENT_LOWAT` is the kernel's own answer: the socket is writable only while fewer than
//! that many bytes are queued and NOT YET SENT (bytes in flight are not counted), and it is
//! reported writable again as soon as the backlog has dropped to half of it. With the limit at
//! [`NOTSENT_LOWAT`] the relay's send completes each time about one frame has been taken by the
//! network, so "no room for the bound" now means "the browser took about a frame in the bound,
//! plus what its own TCP stack holds back", which is what the policy says. The option does not cap the send buffer or the
//! throughput: data in flight does not count against it, and a fast reader never has more than a
//! few segments queued.
//!
//! The option is set on every connection of the business API listener, when the connection is
//! accepted ([`BrowserListener`]): the WebSocket upgrade happens inside hyper and the socket is
//! not reachable from the handler. It is harmless for plain requests (the same option HTTP/2
//! servers set against head-of-line delay). Linux only: other systems (the Windows and macOS
//! development machines) keep the kernel's own behaviour, where the bound can cut off a very
//! slow reader sooner than the policy says; production is Linux.

use std::io;

use tokio::net::{TcpListener, TcpStream};

/// How many bytes may sit in a browser socket, written but not yet sent, before the socket stops
/// being writable (and half of it before it is writable again): 32 KiB, eight frames of 4 KiB.
/// Large enough that a fast browser is never held up (data in flight does not count, and the
/// writer is woken again at 16 KiB), small enough that a slow one frees a slot of the tunnel
/// channel at the pace it reads. Measured on the real stack: with 16 KiB the floor of a steady
/// reader was a little lower than with 128 KiB (a reader of 10 frames/s kept its session for 35 s
/// where it lost it after 10 s), the rest of the floor is the client's own chunking.
pub(crate) const NOTSENT_LOWAT: u32 = 32 * 1024;

/// A `TcpListener` whose accepted sockets carry [`NOTSENT_LOWAT`]. It is axum's own `TapIo`
/// wrapper around the listener, because only for that wrapper does axum provide
/// `ConnectInfo<SocketAddr>` (the client-address layer of VEZHA-209 needs the TCP peer, and the
/// orphan rule keeps a crate from adding that impl for a listener type of its own).
pub(crate) type BrowserListener = axum::serve::TapIo<TcpListener, fn(&mut TcpStream)>;

/// Wraps `inner` so that every accepted connection is tuned by [`tune`].
pub(crate) fn browser_listener(inner: TcpListener) -> BrowserListener {
    use axum::serve::ListenerExt;
    inner.tap_io(tune_accepted as fn(&mut TcpStream))
}

fn tune_accepted(stream: &mut TcpStream) {
    if let Err(error) = tune(stream) {
        warn_once(&error);
    }
}

/// Sets [`NOTSENT_LOWAT`] on `stream` (Linux; elsewhere it does nothing and succeeds).
pub(crate) fn tune(stream: &TcpStream) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        socket2::SockRef::from(stream).set_tcp_notsent_lowat(NOTSENT_LOWAT)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        Ok(())
    }
}

/// One warning per process: a kernel that refuses the option refuses it for every connection, and
/// the tunnels then keep the kernel's coarse writability (a very slow reader may be cut off
/// sooner than the policy says), which is no reason to log a line per request.
fn warn_once(error: &io::Error) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            %error, lowat = NOTSENT_LOWAT,
            "TCP_NOTSENT_LOWAT could not be set on an accepted connection: a browser that reads \
             a terminal very slowly may be cut off sooner than the tunnel policy says",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_accepted_connection_carries_the_notsent_lowat() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut listener = browser_listener(listener);
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (accepted, _) = axum::serve::Listener::accept(&mut listener).await;
        let client_stream = client.await.unwrap();
        assert_eq!(
            socket2::SockRef::from(&accepted)
                .tcp_notsent_lowat()
                .unwrap(),
            NOTSENT_LOWAT,
            "an accepted browser socket must report writable by its unsent backlog"
        );
        drop(client_stream);
    }
}
