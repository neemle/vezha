//! The receive loop of the `statsd` source on every system (VEZHA-208 S4c): what Windows reports for a datagram
//! that does not fit (WSAEMSGSIZE) and for the ICMP answer to an earlier send (WSAECONNRESET), made on any
//! system by a scripted source of datagrams, and the real socket on loopback.

use std::collections::VecDeque;
use std::io;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::statsd::*;
use super::sources::Source;
use super::testkit::*;

fn source() -> StatsdSource {
    StatsdSource::new(&plan(STATSD_DEF, "listen = \"127.0.0.1:0\"")).unwrap()
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

fn send(to: std::net::SocketAddr, payload: &[u8]) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.send_to(payload, to).unwrap();
}

#[test]
fn a_receive_is_sorted_into_a_datagram_an_oversize_a_reset_an_idle_or_a_failure() {
    assert_eq!(classify(Ok(0)), Recv::Datagram(0));
    assert_eq!(classify(Ok(1234)), Recv::Datagram(1234));
    assert_eq!(
        classify(Err(io::Error::from_raw_os_error(WSAEMSGSIZE))),
        Recv::Oversize
    );
    assert_eq!(
        classify(Err(io::Error::from_raw_os_error(WSAECONNRESET))),
        Recv::Reset
    );
    assert_eq!(classify(Err(io::ErrorKind::WouldBlock.into())), Recv::Idle);
    assert_eq!(classify(Err(io::ErrorKind::TimedOut.into())), Recv::Idle);
    assert_eq!(
        classify(Err(io::ErrorKind::ConnectionRefused.into())),
        Recv::Failed
    );
    assert_eq!(classify(Err(io::ErrorKind::Other.into())), Recv::Failed);
    assert_eq!(classify(Err(io::Error::from_raw_os_error(5))), Recv::Failed);
}

#[test]
fn the_windows_codes_are_the_winsock_numbers() {
    assert_eq!(WSAEMSGSIZE, 10040);
    assert_eq!(WSAECONNRESET, 10054);
    assert_eq!(MAX_DATAGRAM, 8192, "the size policy of the format");
}

// the largest UDP payload over IPv4 (65,507 bytes) fits the buffer, and the buffer holds the policy size
const _: () = assert!(RECV_BUFFER > 65_507);
const _: () = assert!(RECV_BUFFER >= MAX_DATAGRAM);

/// What `serve` did with a script of receive results; the script ends by raising the stop flag.
struct Served {
    views: Vec<View>,
    datagrams: u64,
    dropped: u64,
    bad: u64,
}

fn serve_script(script: Vec<io::Result<Vec<u8>>>) -> Served {
    let stop = AtomicBool::new(false);
    let shared = Mutex::new(Aggregator::new(100));
    let datagrams = AtomicU64::new(0);
    let wanted = vec![
        parse_expr("app.queue").unwrap(),
        parse_expr("app.hits").unwrap(),
    ];
    let mut script: VecDeque<_> = script.into();
    serve(
        |buf| match script.pop_front() {
            Some(Ok(bytes)) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            Some(Err(e)) => Err(e),
            None => {
                stop.store(true, Ordering::Release);
                Err(io::ErrorKind::TimedOut.into())
            }
        },
        &stop,
        &shared,
        &datagrams,
        &wanted,
    );
    let mut agg = shared.lock().unwrap();
    let dropped = agg.dropped_events;
    let bad = agg.bad_lines;
    Served {
        views: agg.drain(),
        datagrams: datagrams.load(Ordering::SeqCst),
        dropped,
        bad,
    }
}

fn gauge(s: &Served, name: &str) -> Option<f64> {
    s.views.iter().find(|v| v.name == name).map(|v| v.gauge)
}

fn msgsize() -> io::Error {
    io::Error::from_raw_os_error(WSAEMSGSIZE)
}

fn connreset() -> io::Error {
    io::Error::from_raw_os_error(WSAECONNRESET)
}

#[test]
fn an_oversize_datagram_is_counted_as_a_drop_and_the_loop_goes_on() {
    let s = serve_script(vec![
        Ok(b"app.queue:1|g\n".to_vec()),
        Err(msgsize()),
        Ok(b"app.queue:2|g\n".to_vec()),
    ]);
    assert_eq!(s.dropped, 1, "counted with the other drops");
    assert_eq!(s.datagrams, 2, "the two datagrams that arrived");
    assert_eq!(
        gauge(&s, "app.queue"),
        Some(2.0),
        "the one after it was read"
    );
}

#[test]
fn every_oversize_datagram_is_counted_and_none_ends_the_loop() {
    let script = (0..25)
        .map(|_| Err(msgsize()))
        .chain([Ok(b"app.queue:9|g".to_vec())])
        .collect();
    let s = serve_script(script);
    assert_eq!(s.dropped, 25);
    assert_eq!(gauge(&s, "app.queue"), Some(9.0));
}

#[test]
fn a_connection_reset_is_ignored_and_the_datagrams_around_it_are_read() {
    let s = serve_script(vec![
        Ok(b"app.hits:1|c\n".to_vec()),
        Err(connreset()),
        Ok(b"app.hits:1|c\n".to_vec()),
    ]);
    assert_eq!(s.datagrams, 2);
    assert_eq!(s.dropped, 0, "a reset is no lost datagram");
    let hits = s.views.iter().find(|v| v.name == "app.hits").unwrap();
    assert_eq!(hits.counter_total, 2.0);
}

#[test]
fn a_long_run_of_resets_does_not_end_the_loop_and_does_not_spin() {
    let started = Instant::now();
    let script = (0..(MAX_RESETS_IN_A_ROW as usize + 3))
        .map(|_| Err(connreset()))
        .chain([Ok(b"app.queue:4|g".to_vec())])
        .collect();
    let s = serve_script(script);
    assert_eq!(gauge(&s, "app.queue"), Some(4.0));
    // the three over the limit each waited 50 ms
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_reset_run_is_counted_from_zero_after_a_datagram() {
    let mut script = Vec::new();
    for _ in 0..3 {
        for _ in 0..(MAX_RESETS_IN_A_ROW as usize - 1) {
            script.push(Err(connreset()));
        }
        script.push(Ok(b"app.queue:1|g".to_vec()));
    }
    let started = Instant::now();
    let s = serve_script(script);
    assert_eq!(s.datagrams, 3);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "no sleep: every run is under the limit: {:?}",
        started.elapsed()
    );
}

#[test]
fn another_error_waits_a_moment_and_the_loop_goes_on() {
    let started = Instant::now();
    let s = serve_script(vec![
        Err(io::ErrorKind::ConnectionAborted.into()),
        Ok(b"app.queue:3|g".to_vec()),
    ]);
    assert_eq!(gauge(&s, "app.queue"), Some(3.0));
    assert!(started.elapsed() >= Duration::from_millis(50));
}

#[test]
fn a_timeout_is_not_an_error_and_does_not_wait() {
    let started = Instant::now();
    // eighty idle reads: a sleep of 50 ms on each would take four seconds, on one kind two
    let mut script: Vec<io::Result<Vec<u8>>> = (0..40)
        .flat_map(|_| {
            [
                Err(io::ErrorKind::WouldBlock.into()),
                Err(io::ErrorKind::TimedOut.into()),
            ]
        })
        .collect();
    script.push(Ok(b"app.queue:3|g".to_vec()));
    let s = serve_script(script);
    assert_eq!(gauge(&s, "app.queue"), Some(3.0));
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_datagram_is_parsed_up_to_the_size_of_the_format_and_not_a_byte_further() {
    // a line that ends before 8192 is read; a line that starts after it is not
    let mut big = b"app.queue:1|g\n".to_vec();
    big.resize(MAX_DATAGRAM - 1, b'x');
    big.push(b'\n');
    assert_eq!(big.len(), MAX_DATAGRAM);
    big.extend_from_slice(b"app.hits:5|c\n");
    let s = serve_script(vec![Ok(big)]);
    assert_eq!(gauge(&s, "app.queue"), Some(1.0));
    assert!(
        s.views.iter().all(|v| v.name != "app.hits"),
        "after the cut"
    );
    assert_eq!(s.datagrams, 1);
    assert_eq!(s.bad, 1, "the filler line is one bad line");
}

#[test]
fn a_line_that_straddles_the_cut_is_cut_with_it() {
    let mut big = vec![b'x'; MAX_DATAGRAM - 6];
    big.extend_from_slice(b"\napp.hits:5|c\n"); // the line is cut after `app.hi`
    let s = serve_script(vec![Ok(big)]);
    assert!(s.views.iter().all(|v| v.name != "app.hits"));
}

#[test]
fn the_largest_datagram_is_taken_whole_from_the_buffer_and_cut_to_the_policy() {
    let mut big = b"app.queue:7|g\n".to_vec();
    big.resize(65_507, b'y');
    let s = serve_script(vec![Ok(big)]);
    assert_eq!(s.datagrams, 1);
    assert_eq!(gauge(&s, "app.queue"), Some(7.0));
}

#[test]
fn an_empty_datagram_is_counted_and_parses_to_nothing() {
    let s = serve_script(vec![Ok(Vec::new())]);
    assert_eq!(s.datagrams, 1);
    assert!(s.views.is_empty());
}

#[test]
fn the_listener_reads_a_65_kb_datagram_and_the_next_one_on_a_real_socket() {
    let src = source();
    src.start();
    let addr = src.local_addr().unwrap();
    let mut big = b"app.queue:5|g\n".to_vec();
    big.resize(65_507, b'z');
    send(addr, &big);
    wait_for("the big one", || src.datagrams.load(Ordering::SeqCst) >= 1);
    send(addr, b"app.queue:6|g\n");
    wait_for("the next", || src.datagrams.load(Ordering::SeqCst) >= 2);
    std::thread::sleep(Duration::from_millis(50));
    let mut em = Emitter::new("statsdapp", "inst", 50);
    src.run(&mut em, Instant::now() + Duration::from_secs(1))
        .unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.statsdapp.queue", ""), Some(6.0));
    src.stop();
}

#[test]
fn the_system_accepts_the_switch_on_a_udp_socket() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(quiet_connreset(&socket));
}

#[test]
fn the_listener_socket_gets_a_read_timeout_so_that_the_loop_can_see_stop() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(socket.read_timeout().unwrap(), None);
    configure_listener(&socket);
    assert_eq!(
        socket.read_timeout().unwrap(),
        Some(Duration::from_millis(500))
    );
}

/// A socket that sent a datagram to a port nobody listens on, and has had the time to be answered.
fn socket_refused_once(quiet: bool) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    if quiet {
        // what `start` gives the listener's socket
        configure_listener(&socket);
    }
    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let closed = {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    };
    let _ = socket.send_to(b"x", closed);
    std::thread::sleep(Duration::from_millis(100));
    socket
}

#[test]
fn a_socket_keeps_receiving_after_a_send_to_a_closed_port_with_the_switch_on() {
    // the Windows quirk: the ICMP answer to a send of the same socket is raised by a later receive
    // (WSAECONNRESET); the listener never sends, but the socket must survive it all the same
    let listener = socket_refused_once(true);
    let mut buf = [0u8; 16];
    let first = classify(listener.recv_from(&mut buf).map(|(n, _)| n));
    assert_eq!(first, Recv::Idle, "no error is raised for the refused send");
    send(listener.local_addr().unwrap(), b"hello");
    let got = classify(listener.recv_from(&mut buf).map(|(n, _)| n));
    assert_eq!(got, Recv::Datagram(5));
}

/// A datagram of 60,000 bytes received into a buffer of 8,192: the S2 listener's own buffer.
fn receive_into_the_old_buffer() -> io::Result<usize> {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener
        .set_read_timeout(Some(Duration::from_millis(2000)))
        .unwrap();
    send(listener.local_addr().unwrap(), &vec![b'x'; 60_000]);
    let mut small = vec![0u8; MAX_DATAGRAM];
    listener.recv_from(&mut small).map(|(n, _)| n)
}

#[cfg(windows)]
#[test]
fn control_windows_reports_a_datagram_that_does_not_fit_as_wsaemsgsize() {
    // the number of the constant, and the bug of the old buffer: the datagram is an error, not a cut
    let r = receive_into_the_old_buffer();
    let e = r.expect_err("Windows does not cut a datagram silently");
    assert_eq!(e.raw_os_error(), Some(WSAEMSGSIZE));
    assert_eq!(classify(Err(e)), Recv::Oversize);
}

#[cfg(unix)]
#[test]
fn control_unix_cuts_a_datagram_that_does_not_fit_without_an_error() {
    assert_eq!(receive_into_the_old_buffer().unwrap(), MAX_DATAGRAM);
}

#[cfg(windows)]
#[test]
fn control_without_the_switch_windows_raises_the_reset_on_the_next_receive() {
    let listener = socket_refused_once(false);
    let mut buf = [0u8; 16];
    let first = classify(listener.recv_from(&mut buf).map(|(n, _)| n));
    assert_eq!(first, Recv::Reset, "this is what the switch removes");
}

// ── batch 6 integration: the S4a packet budget inside the S4c receive loop (the merge of the two) ──

#[test]
fn the_receive_loop_applies_the_packet_budget_to_a_scripted_source() {
    // S4a's budget (`serve_budgeted`) runs in S4c's loop (`classify` and the Windows errors): with two
    // datagrams a second the first two are parsed, the next two are read and dropped unparsed and counted
    let stop = AtomicBool::new(false);
    let shared = Mutex::new(Aggregator::new(100));
    let datagrams = AtomicU64::new(0);
    let budget_dropped = AtomicU64::new(0);
    let wanted = vec![parse_expr("app.queue").unwrap()];
    let mut script: VecDeque<io::Result<Vec<u8>>> = VecDeque::from(vec![
        Ok(b"app.queue:1|g\n".to_vec()),
        Err(io::Error::from_raw_os_error(WSAECONNRESET)),
        Ok(b"app.queue:2|g\n".to_vec()),
        Ok(b"app.queue:3|g\n".to_vec()),
        Err(io::Error::from_raw_os_error(WSAEMSGSIZE)),
        Ok(b"app.queue:4|g\n".to_vec()),
    ]);
    // S4c-2: the clock of the budget is held by the test (it moves only when the loop rests), so the split
    // below is exact on every host, however long it stalled
    let base = Instant::now();
    let offset = std::cell::Cell::new(Duration::ZERO);
    serve_paced(
        |buf| match script.pop_front() {
            Some(Ok(bytes)) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            Some(Err(e)) => Err(e),
            None => {
                stop.store(true, Ordering::Release);
                Err(io::ErrorKind::TimedOut.into())
            }
        },
        &stop,
        &shared,
        &datagrams,
        &budget_dropped,
        &wanted,
        2,
        || base + offset.get(),
        |left, _| offset.set(offset.get() + left),
    );
    let mut agg = shared.lock().unwrap();
    let oversize = agg.dropped_events;
    let views = agg.drain();
    let last = views
        .iter()
        .find(|v| v.name == "app.queue")
        .map(|v| v.gauge);
    let budget_dropped = budget_dropped.load(Ordering::SeqCst);
    let datagrams = datagrams.load(Ordering::SeqCst);
    // the four datagrams that arrived are counted (a reset is not a datagram, an oversize is not one that
    // was taken). Since S4c-2 the oversize one goes through the budget like the others (the note of batch 6:
    // it bypassed it): with two a second, d1 and d2 are parsed, d3 and the oversize are read and dropped,
    // d4 is the one that makes the loop rest
    assert_eq!(datagrams, 4, "the four datagrams that arrived");
    assert_eq!(
        oversize, 0,
        "the oversize datagram came over the allowance: it is a budget drop"
    );
    assert_eq!(
        budget_dropped, 3,
        "d3, the oversize, and d4 over the allowance of two a second"
    );
    assert_eq!(
        last,
        Some(2.0),
        "the first two were parsed, the rest dropped unparsed"
    );
}
