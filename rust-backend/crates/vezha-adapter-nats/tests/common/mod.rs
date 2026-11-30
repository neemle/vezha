//! Shared by the test targets of the NATS adapter that need a LOCAL port of their own (VEZHA-36 O1b integration, F8 of the O1b QA).
//!
//! The hazard: a test that "closes a port and opens it again" (a stoppable proxy, a model server that starts later) used to take its
//! port from `bind("127.0.0.1:0")`, that is from the OS's EPHEMERAL range, and to give it back. While nothing listens there a client that
//! connects to that port can be handed the very same number as its own source port, and a TCP simultaneous open then connects the client
//! to ITSELF (a "server" that echoes the client's own bytes): rare, never reproduced, and a flake of the worst kind. The port of these
//! helpers comes from a range BELOW the ephemeral one (a source port is always from the ephemeral range, so it cannot equal it), chosen
//! deterministically (a start derived from the process id and a counter, then the first port that binds: two test processes running
//! side by side do not fight for the same one) and HELD from the moment it is chosen: a socket that is bound and does not listen refuses
//! every connection (a "refused port") and keeps every other process off the number, and `listen` turns that same socket into the
//! listener (no gap in which somebody else could take the port).
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::net::{TcpListener, TcpSocket};

/// The lowest port of the first range the helpers use (well above the registered ports of the usual services).
const LOWEST: u16 = 15_000;
/// The highest port the helpers use, whatever the ephemeral range says (it must stay below the IANA range 49152 and the Linux default
/// 32768 as well).
const HIGHEST: u16 = 29_999;

/// The first port of the OS's ephemeral range: Linux says so in `/proc`, everywhere else the lowest default of the platforms is used.
pub fn ephemeral_low() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|text| text.split_whitespace().next().and_then(|n| n.parse().ok()))
        .unwrap_or(32_768)
}

/// The inclusive range the helpers choose from: `LOWEST..=min(HIGHEST, ephemeral_low() - 1)`.
pub fn range() -> (u16, u16) {
    (
        LOWEST,
        HIGHEST.min(ephemeral_low().saturating_sub(1)).max(LOWEST),
    )
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A local port that is HELD (bound, not listening: connections to it are refused) until [`Port::listen`] or [`Port::release`].
pub struct Port {
    addr: SocketAddr,
    held: Option<TcpSocket>,
}

impl Port {
    /// Holds a free port of [`range`]. Deterministic for a process (a start from the process id and a counter, then upwards), so two
    /// calls never return the same port while the first is held, and two test processes start from different places.
    pub fn reserve() -> Port {
        let (low, high) = range();
        let span = u32::from(high - low) + 1;
        let start = std::process::id().wrapping_mul(7919) % span
            + NEXT.fetch_add(1, Ordering::Relaxed).wrapping_mul(131);
        for step in 0..span {
            let port = low + u16::try_from((start + step) % span).unwrap_or(0);
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            let Ok(socket) = TcpSocket::new_v4() else {
                continue;
            };
            // no SO_REUSEADDR on purpose: with it two sockets could both "hold" the number
            if socket.bind(addr).is_ok() {
                return Port {
                    addr,
                    held: Some(socket),
                };
            }
        }
        panic!("no free port in {low}..={high}");
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("nats://{}", self.addr)
    }

    /// Starts listening on the held port (the same socket: nothing else could have taken the number meanwhile). The socket gets
    /// SO_REUSEADDR only NOW (the hold was exclusive without it): the connections it accepts inherit the option, so that their
    /// TIME_WAIT leftovers do not keep a later [`rebind`] of the number out for a minute.
    pub fn listen(&mut self) -> TcpListener {
        let socket = self
            .held
            .take()
            .expect("the port is not held (already listening or released)");
        socket.set_reuseaddr(true).expect("SO_REUSEADDR");
        socket.listen(1024).expect("listen on the held port")
    }

    /// Gives the number up (the next `bind` of it is the caller's to make).
    pub fn release(&mut self) {
        self.held = None;
    }
}

/// Binds `addr` again after a listener on it was dropped (the number is below the ephemeral range, so only a test of this repository
/// could have it: a few retries cover the close of the old sockets).
pub async fn rebind(addr: SocketAddr) -> TcpListener {
    for _ in 0..100 {
        if let Ok(listener) = TcpListener::bind(addr).await {
            return listener;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the port {addr} could not be bound again");
}
