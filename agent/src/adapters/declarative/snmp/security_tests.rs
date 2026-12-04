//! The security rules of the SNMP source (VEZHA-208 S4b), each as a test that tries to break it:
//! who may answer (the source address and port, the request id, the community, the PDU type), what may
//! be asked (read operations only, one operator-configured address), what a hostile device costs
//! (retries, flood, deadline), what is secret (the community in no output), and what a definition and a
//! binding may and may not say.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::config::{parse_target, read_community, same_endpoint, Community};
use super::message::{RequestKind, Value, VarBind};
use super::testkit::*;
use super::transport::{
    classify, IdSource, OsIds, Session, SnmpError, UdpSession, Verdict, MAX_DATAGRAMS_PER_EXCHANGE,
};
use crate::adapters::declarative::definition::Definition;
use crate::adapters::declarative::testkit::{capture_logs_at, collector, run_once, try_plan};

const COMM: &str = "c0mmunity";

fn open(agent: &FakeAgent, total_ms: u64, ids: &[i32]) -> UdpSession {
    UdpSession::open(
        agent.addr,
        Community::from_bytes(COMM.as_bytes().to_vec()).unwrap(),
        Duration::from_millis(total_ms),
        Box::new(FixedIds(ids.iter().copied().collect())),
    )
    .unwrap()
    .with_attempt(Duration::from_millis(total_ms / 3))
}

fn ask(session: &mut UdpSession) -> Result<super::message::Response, SnmpError> {
    session.exchange(RequestKind::Get, &[oid("1.3.6.1.2.1.1.1.0")], 4)
}

fn answer(id: i32, text: &str) -> Vec<u8> {
    answer_with(COMM, id, text)
}

fn answer_with(community: &str, id: i32, text: &str) -> Vec<u8> {
    encode_response(
        community.as_bytes(),
        id,
        0,
        0,
        &[VarBind {
            name: oid("1.3.6.1.2.1.1.1.0"),
            value: s(text),
        }],
    )
}

fn text_of(r: &super::message::Response) -> String {
    match &r.varbinds[0].value {
        Value::OctetString(b) => String::from_utf8_lossy(b).to_string(),
        other => panic!("{other:?}"),
    }
}

// ---- who may answer --------------------------------------------------------------------------------------------

#[test]
fn a_reply_from_another_address_or_port_is_never_read() {
    let spoofer = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let s2 = Arc::clone(&spoofer);
    // the device answers from the right socket AFTER a forgery with the right id and community from another one
    let agent = FakeAgent::start(move |d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        let _ = s2.send_to(&answer(req.request_id, "FORGED"), src);
        let _ = socket.send_to(&answer(req.request_id, "real"), src);
    });
    let mut session = open(&agent, 1500, &[1001]);
    let r = ask(&mut session).unwrap();
    assert_eq!(text_of(&r), "real");
    assert_eq!(session.stats.wrong_source, 1);
    assert_eq!(session.stats.accepted, 1);
}

#[test]
fn a_device_that_only_a_stranger_answers_for_is_a_timeout() {
    let spoofer = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let s2 = Arc::clone(&spoofer);
    let agent = FakeAgent::start(move |d, _socket, src| {
        if let Some(req) = parse_request(d) {
            let _ = s2.send_to(&answer(req.request_id, "FORGED"), src);
        }
    });
    let mut session = open(&agent, 600, &[1001, 1002, 1003]);
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    assert_eq!(session.stats.accepted, 0);
    assert!(session.stats.wrong_source >= 1);
}

#[test]
fn the_source_decision_is_made_before_the_message_is_read() {
    let peer: SocketAddr = "192.0.2.10:161".parse().unwrap();
    let good = answer(7, "x");
    let table: Vec<(&str, SocketAddr, Verdict)> = vec![
        (
            "another host",
            "192.0.2.11:161".parse().unwrap(),
            Verdict::WrongSource,
        ),
        (
            "another port",
            "192.0.2.10:162".parse().unwrap(),
            Verdict::WrongSource,
        ),
        (
            "port 0",
            "192.0.2.10:0".parse().unwrap(),
            Verdict::WrongSource,
        ),
        (
            "loopback",
            "127.0.0.1:161".parse().unwrap(),
            Verdict::WrongSource,
        ),
        (
            "an IPv6 host",
            "[2001:db8::1]:161".parse().unwrap(),
            Verdict::WrongSource,
        ),
    ];
    for (what, src, verdict) in table {
        assert_eq!(
            classify(&good, src, peer, COMM.as_bytes(), &[7], 4),
            verdict,
            "{what}"
        );
        // even a datagram that is not a message is only a wrong source
        assert_eq!(
            classify(b"\xff\xff", src, peer, COMM.as_bytes(), &[7], 4),
            Verdict::WrongSource
        );
    }
    assert!(matches!(
        classify(&good, peer, peer, COMM.as_bytes(), &[7], 4),
        Verdict::Accepted(_)
    ));
    // an IPv4-mapped IPv6 source is the IPv4 address
    let mapped: SocketAddr = "[::ffff:192.0.2.10]:161".parse().unwrap();
    assert!(matches!(
        classify(&good, mapped, peer, COMM.as_bytes(), &[7], 4),
        Verdict::Accepted(_)
    ));
}

#[test]
fn same_endpoint_table() {
    let a = |t: &str| -> SocketAddr { t.parse().unwrap() };
    for (x, y, same) in [
        ("1.2.3.4:161", "1.2.3.4:161", true),
        ("1.2.3.4:161", "1.2.3.4:162", false),
        ("1.2.3.4:161", "1.2.3.5:161", false),
        ("[::ffff:1.2.3.4]:161", "1.2.3.4:161", true),
        ("[::1]:161", "127.0.0.1:161", false),
        ("[::1]:161", "[::1]:161", true),
        ("[fe80::1]:161", "[fe80::2]:161", false),
        ("[::ffff:1.2.3.4]:161", "1.2.3.5:161", false),
    ] {
        assert_eq!(same_endpoint(a(x), a(y)), same, "{x} {y}");
    }
}

#[test]
fn a_response_to_a_request_that_was_not_sent_is_dropped() {
    let peer: SocketAddr = "192.0.2.10:161".parse().unwrap();
    for id in [0, 1, 6, 8, -7, i32::MAX] {
        assert_eq!(
            classify(&answer(id, "x"), peer, peer, COMM.as_bytes(), &[7, 9], 4),
            Verdict::WrongId,
            "{id}"
        );
    }
    assert!(matches!(
        classify(&answer(9, "x"), peer, peer, COMM.as_bytes(), &[7, 9], 4),
        Verdict::Accepted(_)
    ));
    // no ids sent: nothing is accepted
    assert_eq!(
        classify(&answer(7, "x"), peer, peer, COMM.as_bytes(), &[], 4),
        Verdict::WrongId
    );
}

#[test]
fn a_reply_with_another_request_id_is_dropped_and_the_right_one_is_taken() {
    let agent = FakeAgent::start(|d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        let _ = socket.send_to(&answer(req.request_id.wrapping_add(1), "WRONG"), src);
        let _ = socket.send_to(&answer(req.request_id, "right"), src);
    });
    let mut session = open(&agent, 1500, &[500]);
    assert_eq!(text_of(&ask(&mut session).unwrap()), "right");
    assert_eq!(session.stats.wrong_id, 1);
    let agent = FakeAgent::start(|d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        let _ = socket.send_to(&answer(req.request_id.wrapping_add(1), "WRONG"), src);
    });
    let mut session = open(&agent, 500, &[500, 501, 502]);
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    assert!(session.stats.wrong_id >= 1 && session.stats.accepted == 0);
}

#[test]
fn a_replayed_or_duplicated_reply_of_an_earlier_exchange_is_not_taken_for_the_next() {
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::clone(&calls);
    let agent = FakeAgent::start(move |d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        let n = c2.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            // the first exchange: the answer twice
            let a = answer(req.request_id, "first");
            let _ = socket.send_to(&a, src);
            let _ = socket.send_to(&a, src);
        } else {
            // the second: the earlier answer replayed (right source, community, shape; id of exchange 1)
            let _ = socket.send_to(&answer(11, "REPLAY"), src);
            let _ = socket.send_to(&answer(req.request_id, "second"), src);
        }
    });
    let mut session = open(&agent, 2000, &[11, 22]);
    assert_eq!(text_of(&ask(&mut session).unwrap()), "first");
    assert_eq!(text_of(&ask(&mut session).unwrap()), "second");
    assert_eq!(session.stats.wrong_id, 2, "the duplicate and the replay");
}

#[test]
fn a_reply_with_another_community_is_not_ours() {
    let agent = FakeAgent::start(|d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        let _ = socket.send_to(&answer_with("other", req.request_id, "x"), src);
    });
    let mut session = open(&agent, 500, &[1, 2, 3]);
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    assert!(session.stats.malformed >= 1 && session.stats.accepted == 0);
}

#[test]
fn reports_traps_informs_requests_and_the_write_pdu_are_never_taken_for_an_answer() {
    for tag in [0xA0u8, 0xA1, 0xA3, 0xA5, 0xA6, 0xA7, 0xA8] {
        let agent = FakeAgent::start(move |d, socket, src| {
            let Some(req) = parse_request(d) else { return };
            // a well-formed message with the right id and community whose PDU has another tag
            let mut wire = answer(req.request_id, "x");
            let at = wire.iter().position(|b| *b == 0xA2).unwrap();
            wire[at] = tag;
            let _ = socket.send_to(&wire, src);
        });
        let mut session = open(&agent, 400, &[1, 2, 3]);
        assert_eq!(ask(&mut session), Err(SnmpError("timeout")), "{tag:#x}");
        assert_eq!(session.stats.accepted, 0);
        assert!(session.stats.malformed >= 1);
    }
}

#[test]
fn junk_then_the_answer_still_gets_the_answer() {
    let agent = FakeAgent::start(|d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        for junk in [
            &b""[..],
            b"\x00",
            b"hello",
            b"\x30\x80",
            b"\x30\x05\x02\x01\x01",
        ] {
            let _ = socket.send_to(junk, src);
        }
        let _ = socket.send_to(&answer(req.request_id, "ok"), src);
    });
    let mut session = open(&agent, 1500, &[5]);
    assert_eq!(text_of(&ask(&mut session).unwrap()), "ok");
    assert_eq!(session.stats.malformed, 5);
}

// ---- what a hostile device costs ----------------------------------------------------------------------------

#[test]
fn a_silent_device_gets_three_requests_and_never_a_fourth() {
    let agent = FakeAgent::start(|_, _, _| {});
    let mut session = open(&agent, 1500, &[1, 2, 3, 4, 5]);
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    assert_eq!(session.stats.sent, 3);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(agent.received.lock().unwrap().len(), 3);
    // and each try has its own id
    let ids: Vec<i32> = agent.requests().iter().map(|r| r.request_id).collect();
    assert_eq!(ids, vec![1, 2, 3]);
}

#[test]
fn a_lost_request_is_sent_again_and_any_answer_of_the_exchange_is_taken() {
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::clone(&calls);
    let agent = FakeAgent::start(move |d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        if c2.fetch_add(1, Ordering::SeqCst) >= 1 {
            let _ = socket.send_to(&answer(req.request_id, "second try"), src);
        }
    });
    let mut session = open(&agent, 1500, &[41, 42, 43]);
    assert_eq!(text_of(&ask(&mut session).unwrap()), "second try");
    assert_eq!(session.stats.sent, 2);
    // a LATE answer to the first try is taken too: the device answers the first request after the retry
    let held = Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
    let h2 = Arc::clone(&held);
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = Arc::clone(&n);
    let agent = FakeAgent::start(move |d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        if n2.fetch_add(1, Ordering::SeqCst) == 0 {
            *h2.lock().unwrap() = Some(answer(req.request_id, "late"));
        } else if let Some(late) = h2.lock().unwrap().take() {
            let _ = socket.send_to(&late, src);
        }
    });
    let mut session = open(&agent, 1500, &[51, 52, 53]);
    assert_eq!(text_of(&ask(&mut session).unwrap()), "late");
}

#[test]
fn the_run_deadline_cuts_a_wait_and_ends_the_sends() {
    // a try that would wait longer than what is left is cut at the deadline: one request, no more
    let agent = FakeAgent::start(|_, _, _| {});
    let mut session = open(&agent, 400, &[1, 2, 3]).with_attempt(Duration::from_millis(3000));
    let t = Instant::now();
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    assert!(
        t.elapsed() < Duration::from_millis(2000),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(session.stats.sent, 1);
    // two tries of 600 ms: the second is cut at the 1000 ms deadline, and the third is never sent
    let mut session = open(&agent, 1000, &[1, 2, 3]).with_attempt(Duration::from_millis(600));
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    assert_eq!(session.stats.sent, 2);
}

#[test]
fn with_no_retries_there_is_one_request() {
    let agent = FakeAgent::start(|_, _, _| {});
    let mut session = open(&agent, 300, &[1, 2, 3]).with_retries(0);
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    assert_eq!(session.stats.sent, 1);
}

#[test]
fn the_retries_are_capped_at_two_whatever_is_asked() {
    let agent = FakeAgent::start(|_, _, _| {});
    let mut session = open(&agent, 1500, &[1, 2, 3, 4, 5, 6]).with_retries(50);
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    assert_eq!(session.stats.sent, 3);
}

#[test]
fn an_endless_stream_of_datagrams_is_bounded_work() {
    let agent = FakeAgent::start(|_, socket, src| {
        for _ in 0..(MAX_DATAGRAMS_PER_EXCHANGE * 3) {
            let _ = socket.send_to(b"junk", src);
        }
    });
    let mut session = open(&agent, 3000, &[1, 2, 3]);
    let t = Instant::now();
    let r = ask(&mut session);
    assert!(
        matches!(r, Err(SnmpError("flood")) | Err(SnmpError("timeout"))),
        "{r:?}"
    );
    assert!(t.elapsed() < Duration::from_secs(10));
    assert!(session.stats.malformed as usize <= MAX_DATAGRAMS_PER_EXCHANGE);
}

#[test]
fn a_slow_device_costs_the_deadline_and_no_more() {
    let agent = FakeAgent::start(|d, socket, src| {
        let Some(req) = parse_request(d) else { return };
        std::thread::sleep(Duration::from_millis(900));
        let _ = socket.send_to(&answer(req.request_id, "late"), src);
    });
    let mut session = open(&agent, 300, &[1, 2, 3]);
    let t = Instant::now();
    assert_eq!(ask(&mut session), Err(SnmpError("timeout")));
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(250), "{took:?}");
    assert!(took < Duration::from_millis(2500), "{took:?}");
}

#[test]
fn a_refused_port_is_a_class_not_a_hang() {
    // a port with nobody on it: on Linux an unconnected UDP socket hears nothing back and times out; on
    // systems that report the ICMP error it is `refused`: both are a class and both are bounded
    let free = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let mut session = UdpSession::open(
        addr,
        Community::from_bytes(COMM.as_bytes().to_vec()).unwrap(),
        Duration::from_millis(400),
        Box::new(OsIds),
    )
    .unwrap();
    let t = Instant::now();
    let r = ask(&mut session);
    assert!(
        matches!(r, Err(SnmpError("timeout")) | Err(SnmpError("refused"))),
        "{r:?}"
    );
    assert!(t.elapsed() < Duration::from_secs(5));
}

// ---- what is asked and where it goes ------------------------------------------------------------------------

#[test]
fn request_ids_come_from_the_os_generator_and_are_spread() {
    let mut ids = OsIds;
    let n = 20_000;
    let drawn: Vec<i32> = (0..n).map(|_| ids.next_id().unwrap()).collect();
    assert!(drawn.iter().all(|id| *id >= 1));
    let mut sorted = drawn.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert!(sorted.len() >= n - 5, "{} distinct of {n}", sorted.len());
    let ascending = drawn.windows(2).filter(|w| w[1] > w[0]).count();
    assert!(
        (ascending as f64 / n as f64 - 0.5).abs() < 0.05,
        "not counting up or down: {ascending}"
    );
    let mean = drawn.iter().map(|v| f64::from(*v)).sum::<f64>() / n as f64;
    assert!((mean / f64::from(i32::MAX) - 0.5).abs() < 0.03, "{mean}");
    let low = drawn.iter().filter(|v| **v < i32::MAX / 2).count();
    assert!((low as f64 / n as f64 - 0.5).abs() < 0.03, "{low}");
}

#[test]
fn only_read_operations_ever_reach_the_wire() {
    let rig =
        super::source_tests::Rig::new(super::source_tests::DEMO, super::source_tests::demo_mib());
    assert_eq!(rig.run_at(0).0, Ok(()));
    let got = rig.agent.received.lock().unwrap().clone();
    assert!(got.len() >= 2, "{}", got.len());
    let mut seen = std::collections::BTreeSet::new();
    for d in &got {
        let p = parse_request(d).expect("every datagram sent is a request");
        assert_eq!(p.version, 1);
        assert_eq!(p.community, b"demo-community");
        assert!(matches!(p.tag, 0xA0 | 0xA1 | 0xA5), "{:#x}", p.tag);
        // the variable bindings carry NULL: the request holds no value to write
        assert!(!p.oids.is_empty());
        seen.insert(p.tag);
    }
    assert!(
        seen.contains(&0xA0) && seen.contains(&0xA5),
        "GET for the scalars, GETBULK for the table"
    );
}

#[test]
fn nothing_is_sent_to_any_address_but_the_target() {
    let spy = UdpSocket::bind("127.0.0.1:0").unwrap();
    spy.set_nonblocking(true).unwrap();
    let rig =
        super::source_tests::Rig::new(super::source_tests::DEMO, super::source_tests::demo_mib());
    assert_eq!(rig.run_at(0).0, Ok(()));
    let mut buf = [0u8; 2048];
    assert!(
        spy.recv_from(&mut buf).is_err(),
        "a datagram reached a socket that is not the target"
    );
    // and the socket of a run is not the agent's own port and is not a well-known one
    let session = open(&rig.agent, 300, &[1]);
    let local = session.local_addr().unwrap();
    assert_ne!(local.port(), rig.agent.addr.port());
    assert!(local.port() >= 1024);
}

#[test]
fn the_target_is_one_ip_address_and_never_a_name_a_broadcast_or_a_multicast() {
    let ok: Vec<(&str, &str)> = vec![
        ("192.168.1.2", "192.168.1.2:161"),
        ("192.168.1.2:1161", "192.168.1.2:1161"),
        ("10.0.0.1:161", "10.0.0.1:161"),
        ("127.0.0.1", "127.0.0.1:161"),
        ("127.0.0.1:16100", "127.0.0.1:16100"),
        ("[::1]", "[::1]:161"),
        ("[::1]:161", "[::1]:161"),
        ("[2001:db8::7]:1161", "[2001:db8::7]:1161"),
        ("2001:db8::7", "[2001:db8::7]:161"),
        ("fe80::1", "[fe80::1]:161"),
        ("::ffff:10.1.2.3", "10.1.2.3:161"),
        ("[::ffff:10.1.2.3]:161", "10.1.2.3:161"),
        ("  10.1.2.3  ", "10.1.2.3:161"),
        ("100.64.0.1", "100.64.0.1:161"),
        ("169.254.169.254", "169.254.169.254:161"),
    ];
    for (input, canonical) in ok {
        let got = parse_target(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(got, canonical.parse::<SocketAddr>().unwrap(), "{input}");
    }
    for input in [
        "",
        " ",
        "router",
        "router:161",
        "localhost",
        "localhost:161",
        "example.invalid",
        "snmp.example.net:161",
        "0.0.0.0",
        "0.0.0.0:161",
        "0.1.2.3",
        "[::]",
        "[::]:161",
        "::",
        "255.255.255.255",
        "255.255.255.255:161",
        "224.0.0.1",
        "224.0.0.251:161",
        "239.255.255.250",
        "[ff02::1]",
        "[ff02::1]:161",
        "ff05::2",
        "[::ffff:224.0.0.1]:161",
        "[::ffff:255.255.255.255]",
        "[::ffff:0.0.0.0]:161",
        "1.2.3.4:0",
        "1.2.3.4:65536",
        "1.2.3.4:-1",
        "1.2.3.4:abc",
        "1.2.3.4:161:161",
        "1.2.3.4/24",
        "1.2.3",
        "1.2.3.4.5",
        "999.1.1.1",
        "http://1.2.3.4/",
        "udp://1.2.3.4:161",
        "1.2.3.4,5.6.7.8",
        "1.2.3.4 5.6.7.8",
        "0x7f.0.0.1",
        "2130706433",
        &"1".repeat(100)[..],
        "[1.2.3.4]",
        "[::1",
        "::1]",
        "1.2.3.4\n",
    ] {
        let r = parse_target(input);
        // a trailing newline is trimmed like any space: the one input that is read as a good address
        if input == "1.2.3.4\n" {
            assert!(r.is_ok());
        } else {
            assert!(r.is_err(), "{input:?} -> {r:?}");
        }
    }
}

#[test]
fn the_errors_about_a_target_do_not_repeat_it() {
    for input in ["secret-host.internal", "0.0.0.0:161", "224.1.2.3"] {
        let e = parse_target(input).unwrap_err();
        assert!(
            !e.contains("secret-host") && !e.contains("224.1.2.3"),
            "{e}"
        );
    }
}

// ---- what a definition and a binding may say ----------------------------------------------------------------

const MIN_DEF: &str = r#"
schema = 1
id = "snmp_min"
name = "min"
category = "test"
[source]
kind = "snmp"
[metrics.up_s]
expr = "get 1.3.6.1.2.1.1.3.0 scale 0.01"
"#;

fn def_with(source_extra: &str, top_extra: &str, metric_extra: &str) -> String {
    format!(
        "schema = 1\nid = \"snmp_min\"\nname = \"min\"\ncategory = \"test\"\n{top_extra}\n[source]\nkind = \"snmp\"\n{source_extra}\n[metrics.up_s]\nexpr = \"get 1.3.6.1.2.1.1.3.0 scale 0.01\"\n{metric_extra}\n"
    )
}

#[test]
fn a_definition_cannot_carry_a_target_a_community_or_a_credential() {
    assert!(Definition::from_toml(MIN_DEF).is_ok());
    for (what, text) in [
        (
            "top-level target",
            def_with("", "target = \"10.0.0.1\"", ""),
        ),
        (
            "top-level community",
            def_with("", "community = \"public\"", ""),
        ),
        (
            "top-level snmp binding",
            def_with("", "snmp = { community_file = \"/x\" }", ""),
        ),
        ("source target", def_with("target = \"10.0.0.1\"", "", "")),
        ("source address", def_with("address = \"10.0.0.1\"", "", "")),
        ("source host", def_with("host = \"10.0.0.1\"", "", "")),
        ("source port", def_with("port = 161", "", "")),
        (
            "source community",
            def_with("community = \"public\"", "", ""),
        ),
        (
            "source community_file",
            def_with("community_file = \"/etc/x\"", "", ""),
        ),
        ("source version", def_with("version = 3", "", "")),
        ("source username", def_with("username = \"u\"", "", "")),
        (
            "source auth",
            def_with("auth = { kind = \"bearer\", token_file = \"/x\" }", "", ""),
        ),
        ("metric target", def_with("", "", "target = \"10.0.0.1\"")),
        (
            "metric community",
            def_with("", "", "community = \"public\""),
        ),
        ("a write kind", def_with("write = true", "", "")),
        ("set", def_with("set = true", "", "")),
    ] {
        assert!(Definition::from_toml(&text).is_err(), "{what}");
    }
    // the error names the key and no value
    let e = Definition::from_toml(&def_with("community = \"hunter2-value\"", "", "")).unwrap_err();
    assert!(!e.0.contains("hunter2"), "{}", e.0);
}

#[test]
fn the_binding_of_an_snmp_collector_is_checked_key_by_key() {
    let dir = tempfile::tempdir().unwrap();
    let file = community_file(dir.path(), "x");
    let ok = format!(
        "target = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\" }}\n"
    );
    assert!(try_plan("i", MIN_DEF, &ok).is_ok());
    let src = |plan: Result<crate::adapters::declarative::binding::Plan, String>| {
        plan.and_then(|p| super::source::SnmpSource::new(&p).map(|_| ()))
    };
    assert!(src(try_plan("i", MIN_DEF, &ok)).is_ok());
    for (what, binding) in [
        ("no snmp key", "target = \"10.1.2.3\"\ninterval_secs = 30\n".to_string()),
        ("no target", format!("interval_secs = 30\nsnmp = {{ community_file = \"{file}\" }}\n")),
        ("a name as the target", format!("target = \"router.lan\"\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\" }}\n")),
        ("a relative community file", "target = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = { community_file = \"secrets/community\" }\n".to_string()),
        ("an interval under the minimum", format!("target = \"10.1.2.3\"\ninterval_secs = 5\nsnmp = {{ community_file = \"{file}\" }}\n")),
        ("a minimum of 0", format!("target = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\", min_interval_secs = 0 }}\n")),
        ("a minimum over a day", format!("target = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\", min_interval_secs = 86401 }}\n")),
        ("an unknown snmp key", format!("target = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\", community = \"public\" }}\n")),
        ("the community inline", "target = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = { community = \"public\" }\n".to_string()),
        ("auth on snmp", format!("target = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\" }}\nauth = {{ kind = \"bearer\", token_file = \"/x\" }}\n")),
        ("targets on snmp", format!("targets = [{{ name = \"a\", address = \"10.1.2.3\" }}]\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\" }}\n")),
        ("listen on snmp", format!("listen = \"127.0.0.1:8125\"\ntarget = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\" }}\n")),
        ("a file on snmp", format!("file = \"/var/log/x\"\ntarget = \"10.1.2.3\"\ninterval_secs = 30\nsnmp = {{ community_file = \"{file}\" }}\n")),
    ] {
        assert!(src(try_plan("i", MIN_DEF, &binding)).is_err(), "{what}");
    }
    // a lower minimum, the operator's choice, lets a shorter interval through
    let fast = format!("target = \"10.1.2.3\"\ninterval_secs = 2\nsnmp = {{ community_file = \"{file}\", min_interval_secs = 2 }}\n");
    assert!(src(try_plan("i", MIN_DEF, &fast)).is_ok());
    // the snmp key on a definition of another kind
    let other = crate::adapters::declarative::testkit::SCRAPE_DEF;
    let b = format!(
        "target = \"http://127.0.0.1:9100/metrics\"\nsnmp = {{ community_file = \"{file}\" }}\n"
    );
    assert!(try_plan("i", other, &b).is_err());
}

#[test]
fn the_community_is_never_in_a_debug_an_error_a_log_or_a_point() {
    const CANARY: &str = "CANARY-C0MMUN1TY-5ecret";
    let dir = tempfile::tempdir().unwrap();
    let file = community_file(dir.path(), CANARY);
    assert!(!format!(
        "{:?}",
        Community::from_bytes(CANARY.as_bytes().to_vec()).unwrap()
    )
    .contains("CANARY"));
    let (_guard, logs) = capture_logs_at(tracing::Level::TRACE);
    let mut outputs: Vec<String> = Vec::new();
    // (a) a working collector: the community is on the wire, to the device, and nowhere else
    {
        let agent = FakeAgent::serving(Responder::new(super::source_tests::demo_mib(), CANARY));
        let binding = binding_toml(agent.addr, &file, "");
        let plan = try_plan("inst", super::source_tests::DEMO, &binding).unwrap();
        outputs.push(format!("{plan:?}"));
        outputs.push(format!("{:?}", plan.binding));
        let c = collector(super::source_tests::DEMO, &binding);
        let rows = run_once(&c);
        assert!(!rows.is_empty(), "the control run works");
        for r in &rows {
            outputs.push(format!("{r:?}"));
        }
        let on_the_wire = agent
            .received
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));
        assert!(
            on_the_wire,
            "positive control: the device is told the community"
        );
    }
    // (b) a device that wants another community (silent): a timeout
    {
        let agent = FakeAgent::serving(Responder::new(super::source_tests::demo_mib(), "another"));
        let binding =
            binding_toml(agent.addr, &file, "timeout_secs = 1").replace("timeout_secs = 2\n", "");
        let c = collector(super::source_tests::DEMO, &binding);
        for r in run_once(&c) {
            outputs.push(format!("{r:?}"));
        }
    }
    // (c) a device that echoes the community in a reply that is refused, and one that answers junk
    {
        let agent = FakeAgent::start(|d, socket, src| {
            let Some(req) = parse_request(d) else { return };
            let mut wire = answer_with(
                std::str::from_utf8(&req.community).unwrap(),
                req.request_id,
                "x",
            );
            wire.push(0); // trailing byte: refused, with the community inside it
            let _ = socket.send_to(&wire, src);
        });
        let binding =
            binding_toml(agent.addr, &file, "timeout_secs = 1").replace("timeout_secs = 2\n", "");
        let c = collector(super::source_tests::DEMO, &binding);
        for r in run_once(&c) {
            outputs.push(format!("{r:?}"));
        }
    }
    // (d) a community file the group can read: refused with a class
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose = dir.path().join("loose");
        std::fs::write(&loose, format!("{CANARY}\n")).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        let agent = FakeAgent::start(|_, _, _| {});
        let binding = binding_toml(agent.addr, &loose.to_string_lossy(), "");
        let c = collector(super::source_tests::DEMO, &binding);
        for r in run_once(&c) {
            outputs.push(format!("{r:?}"));
        }
        assert!(
            agent.received.lock().unwrap().is_empty(),
            "nothing is sent with a refused file"
        );
        assert_eq!(
            read_community(&loose.to_string_lossy()).unwrap_err(),
            SnmpError("auth_mode")
        );
        outputs.push(format!("{:?}", read_community(&loose.to_string_lossy())));
    }
    outputs.push(logs.text());
    let log_text = logs.text();
    assert!(
        log_text.contains("declarative collector run failed"),
        "the failures were logged: {log_text}"
    );
    for (i, out) in outputs.iter().enumerate() {
        assert!(
            !out.contains("CANARY"),
            "output {i} holds the community: {out}"
        );
    }
}

// ---- the community file ---------------------------------------------------------------------------------------

#[cfg(unix)]
mod files {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write(dir: &std::path::Path, name: &str, bytes: &[u8], mode: u32) -> String {
        let p = dir.join(name);
        // a file left by the earlier call has a mode without the owner's write bit (0o400): only root may
        // write over it, so a non-root run (the hosted runner) takes it away first
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p.to_string_lossy().to_string()
    }

    #[test]
    fn the_mode_decides_every_bit_of_group_and_others() {
        let dir = tempfile::tempdir().unwrap();
        for mode in 0o000..=0o777u32 {
            // a mode that cannot be read by its owner cannot be opened by a non-root test run either:
            // only the modes the owner can read are judged
            if mode & 0o400 == 0 {
                continue;
            }
            let path = write(dir.path(), "c", b"secret\n", mode);
            let r = read_community(&path);
            if mode & 0o077 == 0 {
                assert_eq!(r.unwrap().as_bytes(), b"secret", "{mode:o}");
            } else {
                assert_eq!(r.unwrap_err(), SnmpError("auth_mode"), "{mode:o}");
            }
        }
    }

    #[test]
    fn the_owner_must_be_root_or_the_agents_user() {
        // chown needs root; the rule is read as code otherwise
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "c", b"secret\n", 0o600);
        std::os::unix::fs::chown(&path, Some(12345), Some(12345)).unwrap();
        assert_eq!(read_community(&path).unwrap_err(), SnmpError("auth_owner"));
        std::os::unix::fs::chown(&path, Some(0), Some(0)).unwrap();
        assert!(read_community(&path).is_ok());
    }

    #[test]
    fn only_a_private_regular_file_of_one_short_line_is_a_community() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str, b: &[u8]| write(dir.path(), n, b, 0o600);
        for (name, bytes, ok) in [
            ("plain", &b"public"[..], Some("public")),
            ("lf", b"public\n", Some("public")),
            ("crlf", b"public\r\n", Some("public")),
            ("spaces", b"my secret ", Some("my secret ")),
            ("utf8", "grüße".as_bytes(), Some("grüße")),
            ("empty", b"", None),
            ("only_newline", b"\n", None),
            ("two_lines", b"a\nb\n", None),
            ("nul", b"a\0b", None),
            ("tab", b"a\tb", None),
            ("bad_utf8", &[0xff, 0xfe, 0x41], None),
        ] {
            let r = read_community(&p(name, bytes));
            match ok {
                Some(t) => assert_eq!(r.unwrap().as_bytes(), t.as_bytes(), "{name}"),
                None => assert_eq!(r.unwrap_err(), SnmpError("auth"), "{name}"),
            }
        }
        assert!(read_community(&p("max", &vec![b'a'; 255])).is_ok());
        assert_eq!(
            read_community(&p("over", &vec![b'a'; 256])).unwrap_err(),
            SnmpError("auth")
        );
        assert_eq!(
            read_community(&p("huge", &vec![b'a'; 5000])).unwrap_err(),
            SnmpError("auth")
        );
        assert_eq!(
            read_community("/nonexistent/community").unwrap_err(),
            SnmpError("auth")
        );
        assert_eq!(
            read_community(&dir.path().to_string_lossy()).unwrap_err(),
            SnmpError("auth")
        );
    }

    #[test]
    fn a_fifo_is_refused_at_once_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let c = std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path and a plain mode.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t = Instant::now();
        assert_eq!(
            read_community(&path.to_string_lossy()).unwrap_err(),
            SnmpError("auth")
        );
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_link_to_a_private_file_is_read_and_the_target_is_judged() {
        let dir = tempfile::tempdir().unwrap();
        let private = write(dir.path(), "real", b"secret\n", 0o600);
        let loose = write(dir.path(), "loose", b"secret\n", 0o644);
        let l1 = dir.path().join("l1");
        let l2 = dir.path().join("l2");
        std::os::unix::fs::symlink(&private, &l1).unwrap();
        std::os::unix::fs::symlink(&loose, &l2).unwrap();
        assert!(read_community(&l1.to_string_lossy()).is_ok());
        assert_eq!(
            read_community(&l2.to_string_lossy()).unwrap_err(),
            SnmpError("auth_mode")
        );
    }
}

#[test]
fn a_community_is_one_to_255_printable_octets() {
    assert!(Community::from_bytes(b"public".to_vec()).is_ok());
    for bad in [&b""[..], b"a\0", b"a\x1f", b"a\x7f", &[b'a'; 256]] {
        assert!(Community::from_bytes(bad.to_vec()).is_err());
    }
    assert!(Community::from_bytes(vec![b'a'; 255]).is_ok());
}
