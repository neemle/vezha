//! VEZHA-36 O1b integration, F8 of the O1b QA, plain tier: the helper of the adapter's tests that gives a test a LOCAL port of its own
//! (`tests/common`: `Port`, `rebind`) keeps out of the OS's ephemeral range, is deterministic, holds the number from the moment it is
//! chosen, and lets a server that stops and starts again on it bind it at once.
//!
//! The hazard it closes: the stoppable proxy of `real_nats_startup.rs` (and the "server that starts later" of `startup_o1b.rs`) took its
//! port from `bind("127.0.0.1:0")`, i.e. from the ephemeral range, and gave it back. While nothing listens there, a client that
//! connects to that port can be handed the very same number as its SOURCE port, and a TCP simultaneous open then connects the client to
//! ITSELF (a "server" that echoes its own bytes and never answers a handshake): rare (one in the width of the range per attempt, and
//! the bus retries every pause), never reproduced in the QA's twelve runs, and a flake of the worst kind. `the_hazard_is_real`
//! reproduces it on purpose with an explicit source port, so that the pin below it means something.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{Port, ephemeral_low, range, rebind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

/// What the hazard IS: a client socket bound to port P that connects to P itself (no listener there) is connected to itself on Linux:
/// what it writes it reads back. This is what the OS does by chance to a client whose ephemeral source port equals the number it
/// connects to; the test forces the chance. (Skipped elsewhere than Linux: the behaviour is Linux's simultaneous open.)
#[tokio::test]
async fn the_hazard_is_real_a_client_can_connect_to_its_own_port() {
    if !cfg!(target_os = "linux") {
        return;
    }
    // a port of the ephemeral range, free right now
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    assert!(
        addr.port() >= ephemeral_low(),
        "{addr}: the OS gave a port outside its own range"
    );
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(addr).unwrap();
    let Ok(mut stream) = tokio::time::timeout(Duration::from_secs(2), socket.connect(addr))
        .await
        .expect("the connect to a closed local port did not end in 2 s")
    else {
        // the port was taken meanwhile by something else: the hazard needs a free port, nothing to show
        return;
    };
    stream.write_all(b"echo?").await.unwrap();
    let mut back = [0u8; 5];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(
        &back, b"echo?",
        "a client connected to its own port reads its own bytes"
    );
    eprintln!(
        "ports_o1b: a client bound to {addr} connected to ITSELF and read its own bytes back"
    );
}

/// The pin: a port of the helper is below the ephemeral range (so no client's source port can be that number), unique among the ports
/// held at the same time, in the helper's range, and refuses every connection while it is only held.
#[tokio::test]
async fn held_ports_are_below_the_ephemeral_range_unique_and_refuse_connections() {
    let (low, high) = range();
    assert!(
        high < ephemeral_low() || ephemeral_low() <= 15_000,
        "the range {low}..={high} reaches the ephemeral range starting at {}",
        ephemeral_low()
    );
    let held: Vec<Port> = (0..300).map(|_| Port::reserve()).collect();
    let numbers: BTreeSet<u16> = held.iter().map(|p| p.addr().port()).collect();
    assert_eq!(numbers.len(), held.len(), "two held ports were the same");
    for port in &held {
        let n = port.addr().port();
        assert!((low..=high).contains(&n), "{n} is outside {low}..={high}");
        assert!(n < ephemeral_low(), "{n} is in the ephemeral range");
    }
    for port in held.iter().step_by(37) {
        // held: nobody else can bind it and a connection is refused (a bound socket that does not listen answers a SYN with a reset)
        assert!(std::net::TcpListener::bind(port.addr()).is_err());
        let refused = TcpStream::connect(port.addr()).await;
        assert!(refused.is_err(), "a held port accepted a connection");
    }
}

/// `listen` turns the held socket into the listener (no gap in which somebody else could take the number), and a server that stops
/// after serving a connection and starts again binds the number AT ONCE (SO_REUSEADDR, set when the listening starts: the old
/// connection's TIME_WAIT must not keep `bind` out for a minute: the first version of this helper lacked it and `rebind` timed out).
#[tokio::test]
async fn a_held_port_listens_and_a_stopped_server_binds_it_again_at_once() {
    let mut port = Port::reserve();
    let addr = port.addr();
    let listener = port.listen();
    let mut client = TcpStream::connect(addr)
        .await
        .expect("the listener accepts");
    let (mut served, _) = listener.accept().await.unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    served.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    // the server side closes FIRST (its socket goes to TIME_WAIT), then the listener goes away
    served.shutdown().await.unwrap();
    drop(served);
    drop(listener);
    let started = std::time::Instant::now();
    let again = tokio::time::timeout(Duration::from_secs(5), rebind(addr))
        .await
        .expect("the port could not be bound again");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the rebind took {:?}",
        started.elapsed()
    );
    drop(again);
}
