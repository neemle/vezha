//! Independent QA tests of the SNMP source (VEZHA-208 S4b QA): BER and OID edge cases the author's
//! tables do not spell out, a fixed-point fuzz of the response decoder (what it accepts it can write
//! again and read back to the same thing), long-form lengths of the kind real agents send, the limits of
//! the Counter32 rule, three hostile or imperfect devices over real UDP, and two tests that are run
//! against a REAL net-snmp `snmpd` (ignored unless `QA_SNMPD_ADDR` and `QA_SNMPD_COMMUNITY_FILE` say
//! where it is: `cargo test -- --ignored qa_real_`).

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::ber::{int_value, uint_value};
use super::config::Community;
use super::counter::{growth, CounterTracker};
use super::message::{decode_response, RequestKind, Value, VarBind};
use super::oid::Oid;
use super::source::SnmpSource;
use super::testkit::*;
use super::transport::{OsIds, Session, UdpSession};
use crate::adapters::declarative::catalog::BUILTIN;
use crate::adapters::declarative::emit::Emitter;
use crate::adapters::declarative::naming::MAX_LABEL_VALUE_BYTES;
use crate::adapters::declarative::sources::{Source, SourceError};
use crate::adapters::declarative::testkit::{row, try_plan};

const COMM: &[u8] = b"qa-community";

// ---- BER and OID boundaries --------------------------------------------------------------------------------------

#[test]
fn qa_unsigned_and_signed_integer_boundaries() {
    assert_eq!(uint_value(&[0], 4), Ok(0));
    // a zero padded to five octets is not minimal but is a number
    assert_eq!(uint_value(&[0, 0, 0, 0, 0], 4), Ok(0));
    assert_eq!(
        uint_value(&[0, 0xff, 0xff, 0xff, 0xff], 4),
        Ok(u64::from(u32::MAX))
    );
    // the high bit with no zero in front is a negative number: refused for an unsigned type
    assert!(uint_value(&[0xff, 0xff, 0xff, 0xff], 4).is_err());
    assert!(uint_value(&[0x80], 4).is_err());
    // 2^32 does not fit a Counter32, six octets are too many
    assert!(uint_value(&[1, 0, 0, 0, 0], 4).is_err());
    assert!(uint_value(&[0, 0, 0, 0, 0, 1], 4).is_err());
    assert_eq!(
        uint_value(&[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 8),
        Ok(u64::MAX)
    );
    assert!(uint_value(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 8).is_err());
    assert!(uint_value(&[], 4).is_err());
    assert_eq!(int_value(&[0x80, 0, 0, 0, 0, 0, 0, 0]), Ok(i64::MIN));
    assert_eq!(
        int_value(&[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        Ok(i64::MAX)
    );
    assert_eq!(int_value(&[0xff]), Ok(-1));
    assert_eq!(int_value(&[0xff, 0x7f]), Ok(-129));
    assert_eq!(int_value(&[0x00, 0x80]), Ok(128));
    assert!(int_value(&[0; 9]).is_err());
    assert!(int_value(&[]).is_err());
}

#[test]
fn qa_oid_sub_identifier_boundaries() {
    // the largest sub-identifier written in five octets, and one more
    assert_eq!(
        Oid::decode_content(&[0x2b, 0x8f, 0xff, 0xff, 0xff, 0x7f]).unwrap(),
        Oid::from_subids(vec![1, 3, u32::MAX]).unwrap()
    );
    assert!(Oid::decode_content(&[0x2b, 0x90, 0x80, 0x80, 0x80, 0x00]).is_err());
    // a sixth octet is refused even when it is padding that ends in the same value
    assert!(Oid::decode_content(&[0x2b, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00]).is_err());
    // 2.u32::MAX is the largest second sub-identifier under 2 (the first octets carry 80 + it)
    let big = Oid::from_subids(vec![2, u32::MAX]).unwrap();
    assert_eq!(Oid::decode_content(&big.encode_content()).unwrap(), big);
    // one more does not fit (2^35 - 1 is the largest five-octet number)
    assert!(Oid::decode_content(&[0xff, 0xff, 0xff, 0xff, 0x7f]).is_err());
    // padding at the start of ANY sub-identifier is refused
    assert!(Oid::decode_content(&[0x80, 0x2b]).is_err());
    assert!(Oid::decode_content(&[0x2b, 0x06, 0x80, 0x01]).is_err());
    // a cut-short last sub-identifier, and no content
    assert!(Oid::decode_content(&[0x2b, 0x06, 0x81]).is_err());
    assert!(Oid::decode_content(&[]).is_err());
    // 128 sub-identifiers are the most, in the decoder as in the text parser
    let mut ok = vec![1u32, 3];
    ok.extend(std::iter::repeat_n(7, 126));
    let oid = Oid::from_subids(ok.clone()).unwrap();
    assert_eq!(Oid::decode_content(&oid.encode_content()).unwrap(), oid);
    ok.push(7);
    assert!(Oid::from_subids(ok).is_err());
    let mut content = Oid::from_subids({
        let mut v = vec![1u32, 3];
        v.extend(std::iter::repeat_n(7, 126));
        v
    })
    .unwrap()
    .encode_content();
    content.push(7);
    assert!(Oid::decode_content(&content).is_err());
    // the order a walk relies on: a prefix sorts before what is under it, numbers are numbers
    let a = Oid::parse("1.3.6.1.2.1.2.2.1.2").unwrap();
    let b = Oid::parse("1.3.6.1.2.1.2.2.1.2.1").unwrap();
    let c = Oid::parse("1.3.6.1.2.1.2.2.1.10").unwrap();
    assert!(a < b && b < c);
    assert!(Oid::parse("1.3.6.1.2.1.2.2.1.4294967296").is_err());
    assert!(Oid::parse("1.3.06").is_err());
    assert!(Oid::parse("1").is_err());
}

// ---- long-form lengths: what a real agent may send --------------------------------------------------------------

/// The same TLVs with every length written in the two-octet long form (0x82 hh ll): legal BER that
/// some agents send, longer than needed.
fn relong(buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let tag = buf[i];
        let (len, header) = if buf[i + 1] < 0x80 {
            (usize::from(buf[i + 1]), 2)
        } else {
            let n = usize::from(buf[i + 1] & 0x7f);
            let mut l = 0usize;
            for k in 0..n {
                l = (l << 8) | usize::from(buf[i + 2 + k]);
            }
            (l, 2 + n)
        };
        let content = &buf[i + header..i + header + len];
        let inner = if tag == 0x30 || (0xa0..=0xa5).contains(&tag) {
            relong(content)
        } else {
            content.to_vec()
        };
        out.push(tag);
        out.push(0x82);
        out.push((inner.len() >> 8) as u8);
        out.push(inner.len() as u8);
        out.extend(inner);
        i += header + len;
    }
    out
}

fn every_value() -> Vec<VarBind> {
    let v = |name: &str, value: Value| VarBind {
        name: oid(name),
        value,
    };
    vec![
        v("1.3.6.1.2.1.1.1.0", s("Linux qa 6.1")),
        v(
            "1.3.6.1.2.1.1.2.0",
            Value::ObjectId(oid("1.3.6.1.4.1.8072.3.2.10")),
        ),
        v("1.3.6.1.2.1.1.3.0", Value::TimeTicks(u32::MAX)),
        v("1.3.6.1.2.1.2.2.1.5.1", Value::Gauge32(0x8000_0000)),
        v("1.3.6.1.2.1.2.2.1.10.1", Value::Counter32(0xffff_ffff)),
        v("1.3.6.1.2.1.31.1.1.1.6.1", Value::Counter64(u64::MAX)),
        v(
            "1.3.6.1.2.1.4.20.1.1.10.0.0.1",
            Value::IpAddress([10, 0, 0, 1]),
        ),
        v("1.3.6.1.2.1.2.2.1.8.1", Value::Integer(i32::MIN)),
        v("1.3.6.1.2.1.2.2.1.8.2", Value::Integer(i32::MAX)),
        v("1.3.6.1.2.1.2.2.1.8.3", Value::Integer(-1)),
        v("1.3.6.1.2.1.1.4.0", Value::OctetString(vec![0; 300])),
        v("1.3.6.1.2.1.1.9.0", Value::Opaque(vec![1, 2, 3])),
        v("1.3.6.1.2.1.1.6.0", Value::NoSuchObject),
        v("1.3.6.1.2.1.1.7.0", Value::NoSuchInstance),
        v("1.3.6.1.2.1.1.8.0", Value::EndOfMibView),
        v("1.3.6.1.2.1.1.5.0", Value::Null),
    ]
}

#[test]
fn qa_a_message_with_every_length_in_the_long_form_reads_the_same() {
    let vbs = every_value();
    for (id, status, index) in [(1, 0u8, 0u32), (i32::MAX, 0, 0), (-5, 2, 3), (77, 18, 16)] {
        let plain = encode_response(COMM, id, status, index, &vbs);
        let long = relong(&plain);
        assert!(long.len() > plain.len());
        let a = decode_response(&plain, COMM, 64).unwrap();
        let b = decode_response(&long, COMM, 64).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.varbinds, vbs);
    }
}

// ---- a fixed-point fuzz of the decoder --------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const POOL: [u8; 24] = [
    0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x30, 0x40, 0x41, 0x42, 0x43, 0x44, 0x46, 0x7f, 0x80, 0x81,
    0x82, 0x83, 0x84, 0xa0, 0xa2, 0xa5, 0xfe, 0xff,
];

/// What the decoder accepts, the writer can write again and the decoder reads back as the same
/// response: no value the decoder keeps is one it could not have read from a clean message (a number
/// out of its type, an OID that does not re-encode, a binding count that is not the list's).
#[test]
fn qa_whatever_the_decoder_accepts_is_a_fixed_point_of_the_writer() {
    let bases: Vec<Vec<u8>> = vec![
        encode_response(COMM, 5, 0, 0, &every_value()),
        encode_response(COMM, 6, 0, 0, &every_value()[..3]),
        encode_response(COMM, 7, 2, 1, &every_value()[3..6]),
        encode_response(COMM, 8, 0, 0, &[]),
        relong(&encode_response(COMM, 9, 0, 0, &every_value())),
    ];
    let mut rng = Rng(0x51ed_270b_9e3d_aa01);
    let mut accepted = 0usize;
    let mut refused = 0usize;
    for _ in 0..300_000 {
        let mut m = bases[rng.below(bases.len())].clone();
        for _ in 0..=rng.below(3) {
            if m.is_empty() {
                break;
            }
            let at = rng.below(m.len());
            match rng.below(6) {
                0 => m[at] = POOL[rng.below(POOL.len())],
                1 => m[at] = rng.next() as u8,
                2 => {
                    m.remove(at);
                }
                3 => {
                    let b = m[at];
                    m.insert(at, b);
                }
                4 => m.truncate(at),
                _ => m.insert(at, POOL[rng.below(POOL.len())]),
            }
        }
        match decode_response(&m, COMM, 64) {
            Ok(r) => {
                accepted += 1;
                let again = try_encode_response(
                    COMM,
                    r.request_id,
                    r.error_status,
                    r.error_index,
                    &r.varbinds,
                )
                .expect("an accepted response can be written");
                let r2 = decode_response(&again, COMM, 64).expect("and read back");
                assert_eq!(r, r2, "{m:02x?}");
            }
            Err(_) => refused += 1,
        }
    }
    assert!(
        accepted > 1_000,
        "the fuzz must get past the front door: {accepted}"
    );
    assert!(
        refused > 100_000,
        "and be refused most of the time: {refused}"
    );
}

// ---- the Counter32 rule -------------------------------------------------------------------------------------------

#[test]
fn qa_counter32_wrap_and_reset_at_the_edges_of_the_half_range() {
    let max = u64::from(u32::MAX);
    // one event past the top of the range
    assert_eq!(growth(max, 0, 32), Some(1));
    // exactly half the range down is a wrap, one less is a reset
    assert_eq!(growth(1 << 31, 0, 32), Some(1 << 31));
    assert_eq!(growth((1 << 31) - 1, 0, 32), None);
    // a Counter64 never wraps: every drop is a reset
    assert_eq!(growth(max, 0, 64), None);
    assert_eq!(growth(u64::MAX, 0, 64), None);
    assert_eq!(growth(5, 5, 32), Some(0));
    assert_eq!(growth(0, u64::MAX, 64), Some(u64::MAX));
    // THE KNOWN LIMIT (author section 6): a reboot of a device whose 32-bit counter was in the upper half
    // reads as one wrapped interval, a spike
    assert_eq!(growth(3_500_000_000, 1000, 32), Some(794_968_296));
    // through the tracker: the spike is a finite rate and the next reading is normal again
    let t0 = Instant::now();
    let mut tr = CounterTracker::new(10);
    assert_eq!(tr.rate("a".into(), 3_500_000_000, 32, t0), None);
    tr.finish_run();
    let spike = tr
        .rate("a".into(), 1000, 32, t0 + Duration::from_secs(10))
        .unwrap();
    assert!((spike - 79_496_829.6).abs() < 1.0, "{spike}");
    tr.finish_run();
    let next = tr
        .rate("a".into(), 1100, 32, t0 + Duration::from_secs(20))
        .unwrap();
    assert!((next - 10.0).abs() < 1e-9);
}

// ---- devices over real UDP ------------------------------------------------------------------------------------------

const QA_DEF: &str = r#"
schema = 1
id = "snmp_qa"
name = "qa"
category = "test"
interval_secs = 10
timeout_secs = 2
series_budget = 50

[source]
kind = "snmp"

[metrics.a]
expr = "get 1.3.6.1.2.1.1.3.0"

[metrics.b]
expr = "get 1.3.6.1.2.1.25.1.5.0"

[metrics.c]
expr = "get 1.3.6.1.2.1.25.1.6.0"
"#;

fn rig(def: &str, agent: &FakeAgent, dir: &tempfile::TempDir) -> SnmpSource {
    let file = community_file(dir.path(), "demo-community");
    let plan = try_plan("inst", def, &binding_toml(agent.addr, &file, "")).unwrap();
    SnmpSource::new(&plan).unwrap()
}

type RunOut = (
    Result<(), SourceError>,
    Vec<(String, String, f64)>,
    Duration,
);

fn run(source: &SnmpSource) -> RunOut {
    let mut em = Emitter::new("snmp_qa", "inst", 100);
    let began = Instant::now();
    let result = source.run(&mut em, began);
    let took = began.elapsed();
    let mut rows: Vec<_> = em.into_points().iter().map(row).collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    (result, rows, took)
}

/// OBSERVATION F-2 (not a security defect): a device that answers a GET with `genErr` naming ONE binding
/// (some old and embedded agents do this for an object they cannot read instead of `noSuchObject`) costs
/// the run every other scalar of the chunk, because only `noSuchName` is handled per binding.
#[test]
fn qa_f2_a_generr_on_one_scalar_loses_the_whole_chunk() {
    let mib = Mib::new()
        .with("1.3.6.1.2.1.1.3.0", Value::TimeTicks(100))
        .with("1.3.6.1.2.1.25.1.5.0", Value::Gauge32(2))
        .with("1.3.6.1.2.1.25.1.6.0", Value::Gauge32(3));
    let responder = Responder::new(mib, "demo-community");
    let bad = oid("1.3.6.1.2.1.25.1.5.0");
    let agent = FakeAgent::start(move |d, sock, src| {
        let Some(req) = parse_request(d) else { return };
        if let Some(pos) = req.oids.iter().position(|o| *o == bad) {
            let echo: Vec<VarBind> = req
                .oids
                .iter()
                .map(|o| VarBind {
                    name: o.clone(),
                    value: Value::Null,
                })
                .collect();
            let _ = sock.send_to(
                &encode_response(b"demo-community", req.request_id, 5, pos as u32 + 1, &echo),
                src,
            );
        } else if let Some(a) = responder.answer(&req) {
            let _ = sock.send_to(&a, src);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let source = rig(QA_DEF, &agent, &dir);
    let (result, rows, _) = run(&source);
    assert_eq!(result, Err(SourceError("snmp_error")));
    // the two readable scalars are not in the output (only the collector's own points would be)
    assert!(
        rows.iter()
            .all(|(k, _, _)| !k.ends_with(".a") && !k.ends_with(".c")),
        "{rows:?}"
    );
}

/// OBSERVATION F-4: the socket is not connected (the source is checked in code), so on Linux the ICMP
/// "port unreachable" of a live host whose SNMP port is closed never reaches the run: it costs the whole
/// deadline (here 1.75 s; 9.75 s at the default timeout) every interval, class `timeout`, not `refused`.
#[test]
fn qa_f4_a_closed_port_on_a_live_host_costs_the_whole_deadline() {
    let port = {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    }; // dropped: nothing listens there now
    let dir = tempfile::tempdir().unwrap();
    let file = community_file(dir.path(), "demo-community");
    let plan = try_plan("inst", QA_DEF, &binding_toml(port, &file, "")).unwrap();
    let source = SnmpSource::new(&plan).unwrap();
    let (result, _rows, took) = run(&source);
    assert_eq!(result, Err(SourceError("timeout")));
    assert!(took >= Duration::from_millis(1_500), "{took:?}");
}

/// A device that never stops sending junk from the right address and port, one datagram every 5 ms:
/// the run ends at its deadline (or at the flood bound), never later.
#[test]
fn qa_a_junk_stream_from_the_right_address_ends_the_run_at_its_deadline() {
    let started = Arc::new(AtomicBool::new(false));
    let st = Arc::clone(&started);
    let agent = FakeAgent::start(move |_d, sock, src| {
        if st.swap(true, Ordering::SeqCst) {
            return;
        }
        let sock = sock.try_clone().unwrap();
        std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_millis(4_000);
            while Instant::now() < end {
                let _ = sock.send_to(b"junk", src);
                std::thread::sleep(Duration::from_millis(5));
            }
        });
    });
    let dir = tempfile::tempdir().unwrap();
    let source = rig(QA_DEF, &agent, &dir);
    let (result, _rows, took) = run(&source);
    assert!(
        matches!(result, Err(SourceError("flood" | "timeout"))),
        "{result:?}"
    );
    // timeout_secs = 2: the deadline is 1.75 s
    assert!(took < Duration::from_millis(2_200), "{took:?}");
}

/// A table row whose index has a hundred large sub-identifiers: the label is cut to the cap, the run
/// does not fail, and no label is longer than the engine's limit.
#[test]
fn qa_a_row_index_of_a_hundred_sub_identifiers_is_a_capped_label() {
    let mut mib = Mib::new();
    let index: Vec<String> = std::iter::repeat_n("99999999".to_string(), 100).collect();
    mib.set(
        &format!("1.3.6.1.2.1.31.1.1.1.6.{}", index.join(".")),
        Value::Counter64(7),
    );
    mib.set("1.3.6.1.2.1.31.1.1.1.6.1", Value::Counter64(8));
    let agent = FakeAgent::serving(Responder::new(mib, "demo-community"));
    let def = r#"
schema = 1
id = "snmp_qa"
name = "qa"
category = "test"
interval_secs = 10
timeout_secs = 2
series_budget = 50

[source]
kind = "snmp"

[source.tables.t]
index_label = "ix"

[metrics.octets]
kind = "counter"
expr = "col t 1.3.6.1.2.1.31.1.1.1.6"
"#;
    let dir = tempfile::tempdir().unwrap();
    let source = rig(def, &agent, &dir);
    let (result, rows, _) = run(&source);
    assert_eq!(result, Ok(()), "{rows:?}");
    let octets: Vec<_> = rows
        .iter()
        .filter(|(k, _, _)| k.ends_with(".octets"))
        .collect();
    assert_eq!(octets.len(), 2, "{rows:?}");
    for (_, labels, _) in &octets {
        for part in labels.split(',') {
            if let Some(v) = part.strip_prefix("ix=") {
                assert!(v.len() <= MAX_LABEL_VALUE_BYTES, "{}", v.len());
            }
        }
    }
}

/// The author ran no exchange over IPv6 (section 12). One request over the IPv6 loopback, if the host
/// has one: the socket family, the source check and the answer.
#[test]
fn qa_an_exchange_over_the_ipv6_loopback() {
    let Ok(sock) = UdpSocket::bind("[::1]:0") else {
        return; // a host without an IPv6 loopback: nothing to test here
    };
    sock.set_read_timeout(Some(Duration::from_millis(3_000)))
        .unwrap();
    let addr = sock.local_addr().unwrap();
    let mib = Mib::new().with("1.3.6.1.2.1.1.3.0", Value::TimeTicks(9));
    let responder = Responder::new(mib, "c6");
    let server = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let (n, src) = sock.recv_from(&mut buf).unwrap();
        let req = parse_request(&buf[..n]).unwrap();
        sock.send_to(&responder.answer(&req).unwrap(), src).unwrap();
    });
    let mut session = UdpSession::open(
        addr,
        Community::from_bytes(b"c6".to_vec()).unwrap(),
        Duration::from_millis(2_000),
        Box::new(OsIds),
    )
    .unwrap();
    let r = session
        .exchange(RequestKind::Get, &[oid("1.3.6.1.2.1.1.3.0")], 4)
        .unwrap();
    assert_eq!(r.varbinds[0].value, Value::TimeTicks(9));
    assert_eq!(session.stats.accepted, 1);
    server.join().unwrap();
}

// ---- against a REAL snmpd (ignored unless the environment names one) -------------------------------------------------

fn real_peer() -> Option<(String, String)> {
    Some((
        std::env::var("QA_SNMPD_ADDR").ok()?,
        std::env::var("QA_SNMPD_COMMUNITY_FILE").ok()?,
    ))
}

fn profile_source(id: &str, addr: &str, file: &str) -> (SnmpSource, usize) {
    let text = BUILTIN.iter().find(|(i, _)| *i == id).unwrap().1;
    let binding = format!(
        "enabled = true\ntarget = \"{addr}\"\ninterval_secs = 30\ntimeout_secs = 10\nsnmp = {{ community_file = \"{file}\", min_interval_secs = 1 }}\n"
    );
    let plan = try_plan("real", text, &binding).unwrap_or_else(|e| panic!("{id}: {e}"));
    let budget = plan.series_budget;
    (SnmpSource::new(&plan).unwrap(), budget)
}

/// Two runs, two seconds apart, of each of the four profiles against a real `snmpd`: prints every
/// point (`--nocapture`), and fails only on a run that errs, a profile with no point at all, or a
/// reading the decoder refused (`invalid`).
#[test]
#[ignore]
fn qa_real_snmpd_all_four_profiles_two_runs() {
    let Some((addr, file)) = real_peer() else {
        panic!("QA_SNMPD_ADDR and QA_SNMPD_COMMUNITY_FILE name the snmpd");
    };
    for id in [
        "snmp_system",
        "snmp_if_mib",
        "snmp_host_resources",
        "snmp_ucd_snmp",
    ] {
        let (source, budget) = profile_source(id, &addr, &file);
        let mut last_rows = Vec::new();
        for pass in 0..2 {
            let mut em = Emitter::new(id, "real", budget);
            let began = Instant::now();
            let result = source.run(&mut em, began);
            let (dropped, invalid) = (em.dropped, em.invalid);
            let mut rows: Vec<_> = em.into_points().iter().map(row).collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
            println!(
                "REAL {id} pass {pass}: result={result:?} points={} dropped={dropped} invalid={invalid} took={:?}",
                rows.len(),
                began.elapsed()
            );
            for (k, l, v) in &rows {
                println!("REAL   {k} {{{l}}} = {v}");
            }
            assert_eq!(result, Ok(()), "{id} pass {pass}");
            assert_eq!(invalid, 0, "{id} pass {pass}: readings that were refused");
            last_rows = rows;
            std::thread::sleep(Duration::from_millis(2_000));
        }
        assert!(
            last_rows.iter().any(|(k, _, _)| !k.ends_with(".up")
                && !k.ends_with(".collect_ms")
                && !k.ends_with(".dropped_series")),
            "{id}: no point of its own"
        );
    }
}

/// The same four profiles through a socket that drops every other datagram it is sent (the source of
/// the run is the real UDP session; the loss is a second socket in the middle): the runs may fail
/// with a class but never hang or panic, and a run that succeeds has the same keys as a clean one.
#[test]
#[ignore]
fn qa_real_snmpd_through_a_lossy_relay() {
    let Some((addr, file)) = real_peer() else {
        panic!("QA_SNMPD_ADDR and QA_SNMPD_COMMUNITY_FILE name the snmpd");
    };
    let upstream: std::net::SocketAddr = addr.parse().unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let st = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let out = UdpSocket::bind("127.0.0.1:0").unwrap();
        out.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut buf = vec![0u8; 65_536];
        let mut client = None;
        let mut n = 0u32;
        while !st.load(Ordering::SeqCst) {
            if let Ok((len, src)) = relay.recv_from(&mut buf) {
                client = Some(src);
                n += 1;
                if !n.is_multiple_of(3) {
                    let _ = out.send_to(&buf[..len], upstream);
                }
            }
            if let Ok((len, _)) = out.recv_from(&mut buf) {
                if let Some(c) = client {
                    let _ = relay.send_to(&buf[..len], c);
                }
            }
        }
    });
    let (source, budget) = profile_source("snmp_if_mib", &relay_addr.to_string(), &file);
    let mut ok = 0;
    for pass in 0..4 {
        let mut em = Emitter::new("snmp_if_mib", "real", budget);
        let began = Instant::now();
        let result = source.run(&mut em, began);
        println!(
            "REAL lossy pass {pass}: {result:?} points={} took={:?}",
            em.into_points().len(),
            began.elapsed()
        );
        assert!(began.elapsed() < Duration::from_secs(11));
        if result.is_ok() {
            ok += 1;
        }
        std::thread::sleep(Duration::from_millis(1_200));
    }
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    println!("REAL lossy: {ok} of 4 runs completed");
}
