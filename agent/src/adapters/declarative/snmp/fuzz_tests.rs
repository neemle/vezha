//! Fuzzing the SNMP codec (VEZHA-208 S4b): seeded mutations of valid responses, random datagrams, hostile
//! constructions, and an exhaustive single-byte sweep, each judged against an INDEPENDENT reference
//! reader (`oracle`, written for these tests, lenient where the codec is strict) and the invariants the
//! source relies on:
//!
//! * no panic, no hang (every case is a finite decode of at most 65,507 octets);
//! * nothing is accepted from another source, with another community, or with a request id that was not
//!   sent, whatever the bytes;
//! * nothing the codec accepts is something the oracle refuses or reads differently;
//! * every canonical message the oracle accepts the codec accepts too (it is not stricter than the
//!   standard where the standard is clear);
//! * what is decoded is never bigger than what was received (no allocation from a declared length).
//!
//! The generators are seeded: the same cases on every run. `SNMP_FUZZ_CASES` scales the mutation count of
//! each of the four mutation tests (default 130,000 each: 520,000 in all) and the random-datagram count
//! (a third of that each).

use std::net::SocketAddr;

use super::message::{decode_response, Response, Value, VarBind};
use super::oid::Oid;
use super::testkit::*;
use super::transport::{classify, Verdict};

const COMMUNITY: &[u8] = b"public";
const MAX_VB: usize = 64;

// ---- the reference reader ------------------------------------------------------------------------------------

/// `(tag, content, rest)`: lenient about the form of the length (up to four octets).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (usize::from(l0), rest)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let mut len = 0usize;
        for &x in &rest[..n] {
            len = len * 256 + usize::from(x);
        }
        (len, &rest[n..])
    };
    if len > rest.len() {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn be_signed(c: &[u8]) -> Option<i64> {
    if c.is_empty() || c.len() > 8 {
        return None;
    }
    let mut acc: i64 = if c[0] & 0x80 != 0 { -1 } else { 0 };
    for &x in c {
        acc = (acc << 8) | i64::from(x);
    }
    Some(acc)
}

fn be_unsigned(c: &[u8], max: u128) -> Option<u64> {
    if c.is_empty() || c[0] & 0x80 != 0 {
        return None;
    }
    let mut v: u128 = 0;
    for &x in c {
        v = v * 256 + u128::from(x);
        if v > max {
            return None;
        }
    }
    Some(v as u64)
}

fn oracle_oid(c: &[u8]) -> Option<Oid> {
    if c.is_empty() || c.len() > 640 {
        return None;
    }
    let mut numbers: Vec<u64> = Vec::new();
    let mut cur: u64 = 0;
    let mut n = 0;
    for &b in c {
        cur = cur * 128 + u64::from(b & 0x7f);
        n += 1;
        if n > 5 {
            return None;
        }
        if b & 0x80 == 0 {
            numbers.push(cur);
            cur = 0;
            n = 0;
        }
    }
    if n != 0 {
        return None;
    }
    let first = numbers[0];
    let mut subids: Vec<u32> = Vec::new();
    let (a, b) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    subids.push(a);
    subids.push(u32::try_from(b).ok()?);
    for &x in &numbers[1..] {
        subids.push(u32::try_from(x).ok()?);
    }
    Oid::from_subids(subids).ok()
}

fn oracle_value(tag: u8, c: &[u8]) -> Option<Value> {
    Some(match tag {
        0x02 => Value::Integer(i32::try_from(be_signed(c)?).ok()?),
        0x04 => Value::OctetString(c.to_vec()),
        0x05 if c.is_empty() => Value::Null,
        0x06 => Value::ObjectId(oracle_oid(c)?),
        0x40 if c.len() == 4 => Value::IpAddress([c[0], c[1], c[2], c[3]]),
        0x41 => Value::Counter32(be_unsigned(c, u128::from(u32::MAX))? as u32),
        0x42 => Value::Gauge32(be_unsigned(c, u128::from(u32::MAX))? as u32),
        0x43 => Value::TimeTicks(be_unsigned(c, u128::from(u32::MAX))? as u32),
        0x44 => Value::Opaque(c.to_vec()),
        0x46 => Value::Counter64(be_unsigned(c, u128::from(u64::MAX))?),
        0x80 if c.is_empty() => Value::NoSuchObject,
        0x81 if c.is_empty() => Value::NoSuchInstance,
        0x82 if c.is_empty() => Value::EndOfMibView,
        _ => return None,
    })
}

fn oracle(d: &[u8], community: &[u8], max_vb: usize) -> Option<Response> {
    if d.len() > 65_507 {
        return None;
    }
    let (t, body, rest) = tlv(d)?;
    if t != 0x30 || !rest.is_empty() {
        return None;
    }
    let (t, v, body) = tlv(body)?;
    if t != 0x02 || be_signed(v)? != 1 {
        return None;
    }
    let (t, c, body) = tlv(body)?;
    if t != 0x04 || c != community {
        return None;
    }
    let (t, pdu, rest) = tlv(body)?;
    if t != 0xA2 || !rest.is_empty() {
        return None;
    }
    let (t, id, pdu) = tlv(pdu)?;
    if t != 0x02 {
        return None;
    }
    let id = i32::try_from(be_signed(id)?).ok()?;
    let (t, st, pdu) = tlv(pdu)?;
    if t != 0x02 {
        return None;
    }
    let st = be_signed(st)?;
    if !(0..=18).contains(&st) {
        return None;
    }
    let (t, ix, pdu) = tlv(pdu)?;
    if t != 0x02 {
        return None;
    }
    let ix = be_signed(ix)?;
    if !(0..=i64::from(i32::MAX)).contains(&ix) {
        return None;
    }
    let (t, mut list, rest) = tlv(pdu)?;
    if t != 0x30 || !rest.is_empty() {
        return None;
    }
    let mut vbs = Vec::new();
    while !list.is_empty() {
        let (t, vb, after) = tlv(list)?;
        if t != 0x30 {
            return None;
        }
        list = after;
        let (t, name, vb) = tlv(vb)?;
        if t != 0x06 {
            return None;
        }
        let name = oracle_oid(name)?;
        let (t, val, vb) = tlv(vb)?;
        if !vb.is_empty() {
            return None;
        }
        vbs.push(VarBind {
            name,
            value: oracle_value(t, val)?,
        });
        if vbs.len() > max_vb {
            return None;
        }
    }
    if ix as usize > vbs.len() {
        return None;
    }
    Some(Response {
        request_id: id,
        error_status: st as u8,
        error_index: ix as u32,
        varbinds: vbs,
    })
}

// ---- generators -----------------------------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

fn random_oid(r: &mut Rng) -> Oid {
    let first = r.below(3) as u32;
    let second = if first < 2 {
        r.below(40) as u32
    } else {
        r.next() as u32 % 100_000
    };
    let mut v = vec![first, second];
    for _ in 0..r.below(14) {
        v.push(match r.below(4) {
            0 => r.below(128) as u32,
            1 => r.below(16_384) as u32,
            2 => r.next() as u32,
            _ => u32::MAX - r.below(3) as u32,
        });
    }
    Oid::from_subids(v).unwrap()
}

fn random_value(r: &mut Rng) -> Value {
    match r.below(14) {
        0 => Value::Integer(r.next() as i32),
        1 => Value::OctetString((0..r.below(40)).map(|_| r.byte()).collect()),
        2 => Value::Null,
        3 => Value::ObjectId(random_oid(r)),
        4 => Value::IpAddress([r.byte(), r.byte(), r.byte(), r.byte()]),
        5 => Value::Counter32(r.next() as u32),
        6 => Value::Gauge32(r.next() as u32),
        7 => Value::TimeTicks(r.next() as u32),
        8 => Value::Opaque((0..r.below(20)).map(|_| r.byte()).collect()),
        9 => Value::Counter64(r.next()),
        10 => Value::NoSuchObject,
        11 => Value::NoSuchInstance,
        12 => Value::EndOfMibView,
        _ => Value::OctetString(vec![b'a'; r.below(300)]),
    }
}

fn random_response(r: &mut Rng) -> (i32, Vec<u8>) {
    let id = (r.next() % 0x7fff_ffff) as i32 + 1;
    let n = r.below(8);
    let vbs: Vec<VarBind> = (0..n)
        .map(|_| VarBind {
            name: random_oid(r),
            value: random_value(r),
        })
        .collect();
    let status = if r.below(8) == 0 {
        r.below(19) as u8
    } else {
        0
    };
    let index = if status != 0 && n > 0 {
        1 + r.below(n) as u32
    } else {
        0
    };
    (id, encode_response(COMMUNITY, id, status, index, &vbs))
}

fn corpus(r: &mut Rng) -> Vec<(i32, Vec<u8>)> {
    let mut seeds = vec![
        (1, super::codec_tests::hex("30 2b 02 01 01 04 06 70 75 62 6c 69 63 a2 1e 02 01 01 02 01 00 02 01 00 30 13 30 11 06 08 2b 06 01 02 01 01 01 00 04 05 4c 69 6e 75 78")),
    ];
    for _ in 0..60 {
        seeds.push(random_response(r));
    }
    seeds
}

fn mutate(r: &mut Rng, mut m: Vec<u8>) -> Vec<u8> {
    const SPECIAL: [u8; 16] = [
        0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0xff, 0x30, 0xa2, 0x02, 0x04, 0x06, 0x05,
        0x1f,
    ];
    for _ in 0..1 + r.below(4) {
        if m.is_empty() {
            m.push(r.byte());
            continue;
        }
        let at = r.below(m.len());
        match r.below(13) {
            0 => m[at] ^= 1 << r.below(8),
            1 => m[at] = r.byte(),
            2 => m[at] = SPECIAL[r.below(SPECIAL.len())],
            3 => {
                m.remove(at);
            }
            4 => m.insert(at, r.byte()),
            5 => m.truncate(at),
            6 => {
                for _ in 0..r.below(12) {
                    m.push(r.byte());
                }
            }
            7 => {
                let end = (at + 1 + r.below(16)).min(m.len());
                let span = m[at..end].to_vec();
                let times = 1 + r.below(30);
                for _ in 0..times {
                    m.splice(at..at, span.iter().copied());
                    if m.len() > 70_000 {
                        break;
                    }
                }
            }
            8 => {
                let end = (at + 1 + r.below(16)).min(m.len());
                m.drain(at..end);
            }
            9 => {
                // a long-form length in front of the value: 81 xx, 82 xx xx, 83 .. .., 84 .., 80
                let marker = [0x80u8, 0x81, 0x82, 0x83, 0x84][r.below(5)];
                m.insert(at, marker);
            }
            10 => {
                let other = r.below(m.len());
                m.swap(at, other);
            }
            11 => {
                // the whole message reread as the body of a new SEQUENCE, or wrapped twice
                let mut w = vec![0x30];
                w.extend_from_slice(&super::ber::length_octets(m.len()));
                w.extend_from_slice(&m);
                m = w;
            }
            _ => {
                // a length that is one off
                if m.len() > 1 {
                    let p = 1 + r.below(m.len().min(8) - 1);
                    m[p] = m[p].wrapping_add(if r.below(2) == 0 { 1 } else { 255 });
                }
            }
        }
    }
    m
}

fn octets_of(r: &Response) -> usize {
    r.varbinds
        .iter()
        .map(|vb| {
            vb.name.len() * 4
                + match &vb.value {
                    Value::OctetString(b) | Value::Opaque(b) => b.len(),
                    _ => 0,
                }
        })
        .sum()
}

fn peer() -> SocketAddr {
    "192.0.2.10:161".parse().unwrap()
}

fn cases(default: usize) -> usize {
    std::env::var("SNMP_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// One datagram against every invariant.
fn judge(m: &[u8], ids: &[i32], r: &mut Rng) {
    let wrong_src: SocketAddr = "192.0.2.99:161".parse().unwrap();
    // another source is never read, whatever the bytes
    if r.below(16) == 0 {
        assert_eq!(
            classify(m, wrong_src, peer(), COMMUNITY, ids, MAX_VB),
            Verdict::WrongSource
        );
    }
    let community: &[u8] = if r.below(8) == 0 { b"other" } else { COMMUNITY };
    let verdict = classify(m, peer(), peer(), community, ids, MAX_VB);
    let reference = oracle(m, community, MAX_VB);
    match &verdict {
        Verdict::Accepted(resp) => {
            assert!(
                ids.contains(&resp.request_id),
                "accepted an id that was not sent"
            );
            assert_eq!(
                reference.as_ref(),
                Some(resp),
                "the oracle reads it differently"
            );
            assert!(resp.varbinds.len() <= MAX_VB);
            assert!(
                octets_of(resp) <= m.len() * 4 + 64,
                "decoded bigger than received"
            );
        }
        Verdict::WrongId => {
            let resp = reference.expect("a message the codec decodes, the oracle decodes");
            assert!(!ids.contains(&resp.request_id));
        }
        Verdict::Malformed => {
            // the codec is not stricter than the standard where the encoding is the canonical one
            if let Some(resp) = reference {
                let canon = encode_response(
                    community,
                    resp.request_id,
                    resp.error_status,
                    resp.error_index,
                    &resp.varbinds,
                );
                assert_ne!(
                    canon, m,
                    "a canonical message the oracle reads and the codec refuses: {m:02x?}"
                );
            }
        }
        Verdict::WrongSource => panic!("the source was right"),
    }
}

fn mutation_run(seed: u64, count: usize) {
    let mut r = Rng(seed);
    let seeds = corpus(&mut r);
    for i in 0..count {
        let (id, base) = &seeds[i % seeds.len()];
        let m = mutate(&mut r, base.clone());
        judge(&m, &[*id], &mut r);
    }
}

#[test]
fn fuzz_mutations_of_valid_responses_a() {
    mutation_run(0x9e37_79b9_7f4a_7c15, cases(130_000));
}

#[test]
fn fuzz_mutations_of_valid_responses_b() {
    mutation_run(0xd1b5_4a32_d192_ed03, cases(130_000));
}

#[test]
fn fuzz_mutations_of_valid_responses_c() {
    mutation_run(0x2545_f491_4f6c_dd1d, cases(130_000));
}

#[test]
fn fuzz_mutations_of_valid_responses_d() {
    mutation_run(0x8cb9_2ba7_2f3d_8dd7, cases(130_000));
}

fn random_datagrams(seed: u64, count: usize) {
    let mut r = Rng(seed);
    for i in 0..count {
        let len = match r.below(10) {
            0 => 0,
            1..=6 => r.below(120),
            7 | 8 => r.below(2000),
            _ => r.below(9000),
        };
        let mut d: Vec<u8> = (0..len).map(|_| r.byte()).collect();
        // a third have the first octets of a response, so that the parser gets past the front door
        if i % 3 == 0 && d.len() > 20 {
            let head = [
                0x30u8, 0x20, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
                0xa2,
            ];
            d[..head.len()].copy_from_slice(&head);
        }
        judge(&d, &[1, 2, 3], &mut r);
    }
}

#[test]
fn fuzz_random_datagrams_a() {
    random_datagrams(0x1234_5678_9abc_def1, cases(130_000) / 3);
}

#[test]
fn fuzz_random_datagrams_b() {
    random_datagrams(0x0fed_cba9_8765_4321, cases(130_000) / 3);
}

#[test]
fn fuzz_random_datagrams_c() {
    random_datagrams(0xdead_beef_cafe_f00d, cases(130_000) / 3);
}

#[test]
fn every_single_byte_change_of_valid_messages_is_judged() {
    let mut r = Rng(77);
    let mut seeds = corpus(&mut r);
    seeds.truncate(12);
    let mut n = 0usize;
    for (id, base) in &seeds {
        for at in 0..base.len().min(120) {
            for v in 0..=255u8 {
                let mut m = base.clone();
                m[at] = v;
                judge(&m, &[*id], &mut r);
                n += 1;
            }
        }
    }
    assert!(n > 20_000, "{n}");
}

#[test]
fn every_valid_random_message_decodes_to_what_it_was_built_from() {
    let mut r = Rng(31337);
    for _ in 0..cases(130_000) / 2 {
        let id = (r.next() % 0x7fff_ffff) as i32 + 1;
        let n = r.below(10);
        let vbs: Vec<VarBind> = (0..n)
            .map(|_| VarBind {
                name: random_oid(&mut r),
                value: random_value(&mut r),
            })
            .collect();
        let wire = encode_response(COMMUNITY, id, 0, 0, &vbs);
        let got = decode_response(&wire, COMMUNITY, MAX_VB).expect("a valid message");
        assert_eq!(got.varbinds, vbs);
        assert_eq!(got.request_id, id);
        assert_eq!(oracle(&wire, COMMUNITY, MAX_VB).as_ref(), Some(&got));
    }
}

#[test]
fn oid_content_fuzz_never_panics_and_what_decodes_round_trips() {
    let mut r = Rng(4242);
    let mut decoded = 0usize;
    for _ in 0..cases(130_000) * 2 {
        let len = r.below(40);
        let c: Vec<u8> = (0..len)
            .map(|_| {
                if r.below(3) == 0 {
                    r.byte() & 0x7f
                } else {
                    r.byte()
                }
            })
            .collect();
        if let Ok(o) = Oid::decode_content(&c) {
            decoded += 1;
            assert_eq!(Oid::decode_content(&o.encode_content()), Ok(o.clone()));
            assert_eq!(Oid::parse(&o.to_string()), Ok(o.clone()));
            assert_eq!(oracle_oid(&c).as_ref(), Some(&o), "{c:02x?}");
        }
    }
    assert!(
        decoded > 1000,
        "the generator reaches valid OIDs: {decoded}"
    );
}

#[test]
fn hostile_constructions_are_refused_fast_and_decode_to_no_more_than_they_hold() {
    let mut hostile: Vec<(&str, Vec<u8>)> = Vec::new();
    // 30 80 repeated: indefinite lengths all the way down
    hostile.push(("indefinite nesting", [0x30u8, 0x80].repeat(30_000)));
    // a long run of nested definite sequences (each says it holds the rest)
    let mut nest = vec![0x05u8, 0x00];
    for _ in 0..3000 {
        let mut w = vec![0x30];
        w.extend_from_slice(&super::ber::length_octets(nest.len()));
        w.extend_from_slice(&nest);
        if w.len() > 60_000 {
            break;
        }
        nest = w;
    }
    hostile.push(("deep definite nesting", nest));
    // a length of 16 MiB over a few octets, and 4 GiB
    hostile.push((
        "16 MiB claim",
        super::codec_tests::hex("30 83 ff ff ff 02 01 01"),
    ));
    hostile.push((
        "4 GiB claim",
        super::codec_tests::hex("30 84 ff ff ff ff 02 01 01"),
    ));
    // a response whose variable-binding list claims more than the datagram holds
    hostile.push(("list claim", super::codec_tests::hex("30 2b 02 01 01 04 06 70 75 62 6c 69 63 a2 1e 02 01 01 02 01 00 02 01 00 30 83 ff ff ff 30 11")));
    // 20,000 empty variable bindings (7 octets would be the least a real one takes)
    let mut many = Vec::new();
    for _ in 0..9000 {
        many.extend_from_slice(&[0x30, 0x00]);
    }
    let mut pdu = vec![0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30];
    pdu.extend_from_slice(&super::ber::length_octets(many.len()));
    pdu.extend_from_slice(&many);
    let mut body = vec![
        0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa2,
    ];
    body.extend_from_slice(&super::ber::length_octets(pdu.len()));
    body.extend_from_slice(&pdu);
    let mut msg = vec![0x30];
    msg.extend_from_slice(&super::ber::length_octets(body.len()));
    msg.extend_from_slice(&body);
    hostile.push(("9000 empty bindings", msg));
    // a response with 3,000 one-octet bindings (as many as a datagram holds of the smallest real ones)
    let mut vbs = Vec::new();
    for i in 0..3000u32 {
        vbs.push(VarBind {
            name: oid(&format!("1.3.6.1.2.1.1.{}.0", i % 100)),
            value: Value::Null,
        });
    }
    hostile.push(("3000 bindings", encode_response(COMMUNITY, 1, 0, 0, &vbs)));
    // a huge OCTET STRING in a small message
    hostile.push((
        "a string that claims 60,000",
        super::codec_tests::hex("30 2b 02 01 01 04 06 70 75 62 6c 69 63 a2 1e 02 01 01 02 01 00 02 01 00 30 13 30 11 06 08 2b 06 01 02 01 01 01 00 04 82 ea 60 4c"),
    ));
    for (name, d) in hostile {
        let t = std::time::Instant::now();
        let r = decode_response(&d, COMMUNITY, MAX_VB);
        assert!(
            t.elapsed() < std::time::Duration::from_millis(250),
            "{name}: {:?}",
            t.elapsed()
        );
        if let Ok(resp) = r {
            assert!(resp.varbinds.len() <= MAX_VB, "{name}");
            assert!(octets_of(&resp) <= d.len() * 4, "{name}");
        }
        // and with a limit large enough for 3000 bindings, still bounded by the bytes
        if let Ok(resp) = decode_response(&d, COMMUNITY, 5000) {
            assert!(resp.varbinds.len() * 7 <= d.len(), "{name}");
        }
    }
}
