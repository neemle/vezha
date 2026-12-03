//! The BER and SNMPv2c codec (VEZHA-208 S4b): known-answer vectors (hand-computed from ITU-T X.690 and
//! RFC 3416, and the examples of X.690 section 8), a round-trip table over every value type, and a table
//! of what the decoder REFUSES with the class of each refusal.

use super::ber::{
    int_content, int_value, length_octets, tlv, uint_content, uint_value, BerError, Reader,
    MAX_DEPTH, MAX_MESSAGE_BYTES,
};
use super::message::{
    decode_response, encode_request, RequestKind, Value, VarBind, MAX_COMMUNITY_BYTES,
    MAX_REQUEST_BYTES, MAX_REQUEST_VARBINDS,
};
use super::oid::{Oid, MAX_SUBIDS};
use super::testkit::*;

pub fn hex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap_or_else(|_| panic!("hex {b}")))
        .collect()
}

// ---- known answers -------------------------------------------------------------------------------------------

#[test]
fn integers_are_written_as_x690_8_3_says() {
    for (v, text) in [
        (0i64, "00"),
        (127, "7f"),
        (128, "00 80"),
        (255, "00 ff"),
        (256, "01 00"),
        (-1, "ff"),
        (-128, "80"),
        (-129, "ff 7f"),
        (32767, "7f ff"),
        (32768, "00 80 00"),
        (-32768, "80 00"),
        (-32769, "ff 7f ff"),
        (2147483647, "7f ff ff ff"),
        (-2147483648, "80 00 00 00"),
        (i64::MAX, "7f ff ff ff ff ff ff ff"),
        (i64::MIN, "80 00 00 00 00 00 00 00"),
    ] {
        assert_eq!(int_content(v), hex(text), "{v}");
        assert_eq!(int_value(&hex(text)), Ok(v), "{text}");
    }
}

#[test]
fn unsigned_values_get_one_zero_octet_when_the_high_bit_is_set() {
    for (v, text) in [
        (0u64, "00"),
        (1, "01"),
        (127, "7f"),
        (128, "00 80"),
        (255, "00 ff"),
        (65_535, "00 ff ff"),
        (4_294_967_295, "00 ff ff ff ff"),
        (u64::MAX, "00 ff ff ff ff ff ff ff ff"),
        (1 << 63, "00 80 00 00 00 00 00 00 00"),
    ] {
        assert_eq!(uint_content(v), hex(text), "{v}");
        assert_eq!(uint_value(&hex(text), 8), Ok(v), "{text}");
    }
    assert_eq!(uint_value(&hex("00 ff ff ff ff"), 4), Ok(4_294_967_295));
}

#[test]
fn unsigned_values_over_their_width_or_negative_are_refused() {
    for (text, octets) in [
        ("01 00 00 00 00", 4),    // 2^32 in a 32-bit type
        ("80", 4),                // a high bit with no zero octet in front is negative
        ("ff ff ff ff", 4),       // the same
        ("", 4),                  // no content
        ("00 00 00 00 00 01", 4), // six octets
        ("01 00 00 00 00 00 00 00 00", 8),
        ("80 00 00 00 00 00 00 00", 8),
    ] {
        assert_eq!(
            uint_value(&hex(text), octets),
            Err(BerError("integer")),
            "{text}"
        );
    }
    // leading zeros are tolerated inside the width
    assert_eq!(uint_value(&hex("00 00 00 00 00"), 4), Ok(0));
    assert_eq!(uint_value(&hex("00 00 05"), 4), Ok(5));
}

#[test]
fn signed_integers_of_no_or_too_many_octets_are_refused() {
    assert_eq!(int_value(&[]), Err(BerError("integer")));
    assert_eq!(int_value(&[0; 9]), Err(BerError("integer")));
    assert!(int_value(&[0x7f; 8]).is_ok());
}

#[test]
fn lengths_use_the_short_form_below_128_and_the_long_form_above() {
    for (len, text) in [
        (0usize, "00"),
        (1, "01"),
        (127, "7f"),
        (128, "81 80"),
        (255, "81 ff"),
        (256, "82 01 00"),
        (65_535, "82 ff ff"),
        (65_536, "83 01 00 00"),
    ] {
        assert_eq!(length_octets(len), hex(text), "{len}");
    }
    for len in [
        0usize,
        1,
        127,
        128,
        255,
        256,
        1000,
        40_000,
        MAX_MESSAGE_BYTES,
    ] {
        let wire = tlv(0x04, &vec![7u8; len]).unwrap();
        let mut r = Reader::new(&wire);
        let (tag, content) = r.read().unwrap();
        assert_eq!((tag, content.len()), (0x04, len));
        assert!(r.is_empty());
    }
    assert_eq!(
        tlv(0x04, &vec![0u8; MAX_MESSAGE_BYTES + 1]),
        Err(BerError("too_large"))
    );
}

#[test]
fn oids_are_written_as_x690_8_19_says() {
    for (text, bytes) in [
        // X.690 8.19.5: {2 100 3} is 81 34 03
        ("2.100.3", "81 34 03"),
        ("1.3.6.1.2.1.1.1.0", "2b 06 01 02 01 01 01 00"),
        ("0.0", "00"),
        ("0.39", "27"),
        ("1.0", "28"),
        ("1.39", "4f"),
        ("2.0", "50"),
        ("2.47", "7f"),
        ("2.48", "81 00"),
        ("2.999.3", "88 37 03"),
        (
            "1.3.6.1.4.1.311.1.1.3.1.1",
            "2b 06 01 04 01 82 37 01 01 03 01 01",
        ),
        (
            "1.3.6.1.2.1.2.2.1.10.4294967295",
            "2b 06 01 02 01 02 02 01 0a 8f ff ff ff 7f",
        ),
        ("2.4294967295", "90 80 80 80 4f"),
    ] {
        let o = oid(text);
        assert_eq!(o.encode_content(), hex(bytes), "{text}");
        assert_eq!(Oid::decode_content(&hex(bytes)), Ok(o), "{bytes}");
    }
}

#[test]
fn oid_texts_are_numbers_and_dots_and_nothing_else() {
    for text in [
        "1.3.6.1.2.1.1.1.0",
        ".1.3.6.1.2.1",
        "1.3",
        "2.4294967295.0",
        "0.39.5",
    ] {
        assert!(Oid::parse(text).is_ok(), "{text}");
    }
    let long = vec!["1"; MAX_SUBIDS + 1].join(".");
    for text in [
        "",
        ".",
        "1",
        "3.1",
        "1.40",
        "0.40",
        "1.3.6.1.",
        "1..3",
        "1.3.06.1",
        "1.3.-6",
        "1.3.6.x",
        "1.3.6.4294967296",
        "1.3 .6",
        "1.3.6.1.2.1.1.1.0 ",
        "1.3.6.99999999999",
        &long,
    ] {
        assert!(Oid::parse(text).is_err(), "{text:?}");
    }
    let max = ["1", "3"]
        .iter()
        .copied()
        .chain(std::iter::repeat_n("6", MAX_SUBIDS - 2))
        .collect::<Vec<_>>()
        .join(".");
    assert_eq!(Oid::parse(&max).unwrap().len(), MAX_SUBIDS);
    assert!(Oid::parse(&"1".repeat(2000)).is_err());
}

#[test]
fn oid_content_that_is_not_an_oid_is_refused() {
    for (text, why) in [
        ("", "empty"),
        ("2b 80 01", "a padded sub-identifier"),
        ("2b 81 80 80 80 80 00", "six octets"),
        ("2b 90 80 80 80 00", "2^32"),
        ("2b 86", "cut short"),
        ("ff ff ff ff ff ff", "first number too long"),
        ("90 80 80 80 7f", "the first pair over u32"),
    ] {
        assert!(Oid::decode_content(&hex(text)).is_err(), "{why}");
    }
    // 128 sub-identifiers fit, 129 do not
    let mut ok = vec![0x2b];
    ok.extend(std::iter::repeat_n(0x01, MAX_SUBIDS - 2));
    assert_eq!(Oid::decode_content(&ok).unwrap().len(), MAX_SUBIDS);
    ok.push(0x01);
    assert!(Oid::decode_content(&ok).is_err());
}

#[test]
fn oids_order_as_numbers_and_suffixes_are_below_their_base() {
    let a = oid("1.3.6.1.2.1.2.2.1.2.9");
    let b = oid("1.3.6.1.2.1.2.2.1.2.10");
    assert!(a < b, "9 comes before 10 (not as text)");
    assert!(oid("1.3.6.1.2.1.2") < oid("1.3.6.1.2.1.2.0"));
    let base = oid("1.3.6.1.2.1.2.2.1.2");
    assert_eq!(a.subids(), &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 9]);
    assert_eq!(base.child(9).unwrap(), a);
    let full = Oid::from_subids(vec![1; MAX_SUBIDS]).unwrap();
    assert_eq!(
        full.child(1),
        None,
        "an OID cannot grow past 128 sub-identifiers"
    );
    assert_eq!(b.suffix_after(&base), Some(&[10u32][..]));
    assert_eq!(
        base.suffix_after(&base),
        None,
        "the column itself is not a row"
    );
    assert_eq!(oid("1.3.6.1.2.1.2.2.1.3.1").suffix_after(&base), None);
    assert_eq!(
        oid("1.3.6.1.2.1.2.2.1.2.1.4").suffix_after(&base),
        Some(&[1u32, 4][..])
    );
}

const GET_SYSDESCR: &str = "30 26 02 01 01 04 06 70 75 62 6c 69 63 a0 19 02 01 01 02 01 00 02 01 00 30 0e 30 0c 06 08 2b 06 01 02 01 01 01 00 05 00";
const BULK_IFDESCR: &str = "30 2a 02 01 01 04 06 70 75 62 6c 69 63 a5 1d 02 04 01 02 03 04 02 01 00 02 01 0a 30 0f 30 0d 06 09 2b 06 01 02 01 02 02 01 02 05 00";
const RESPONSE_SYSDESCR: &str = "30 2b 02 01 01 04 06 70 75 62 6c 69 63 a2 1e 02 01 01 02 01 00 02 01 00 30 13 30 11 06 08 2b 06 01 02 01 01 01 00 04 05 4c 69 6e 75 78";

#[test]
fn a_get_request_for_sysdescr_is_these_40_octets() {
    let wire = encode_request(b"public", 1, RequestKind::Get, &[oid("1.3.6.1.2.1.1.1.0")]).unwrap();
    assert_eq!(wire, hex(GET_SYSDESCR));
    assert_eq!(wire.len(), 40);
}

#[test]
fn a_getnext_request_differs_from_the_get_in_the_pdu_tag_only() {
    let wire = encode_request(
        b"public",
        1,
        RequestKind::GetNext,
        &[oid("1.3.6.1.2.1.1.1.0")],
    )
    .unwrap();
    let mut expected = hex(GET_SYSDESCR);
    expected[13] = 0xa1;
    assert_eq!(wire, expected);
}

#[test]
fn a_getbulk_request_carries_non_repeaters_and_max_repetitions() {
    let wire = encode_request(
        b"public",
        0x0102_0304,
        RequestKind::GetBulk {
            non_repeaters: 0,
            max_repetitions: 10,
        },
        &[oid("1.3.6.1.2.1.2.2.1.2")],
    )
    .unwrap();
    assert_eq!(wire, hex(BULK_IFDESCR));
}

#[test]
fn a_response_with_sysdescr_decodes_to_its_parts() {
    let r = decode_response(&hex(RESPONSE_SYSDESCR), b"public", 8).unwrap();
    assert_eq!(r.request_id, 1);
    assert_eq!((r.error_status, r.error_index), (0, 0));
    assert_eq!(
        r.varbinds,
        vec![VarBind {
            name: oid("1.3.6.1.2.1.1.1.0"),
            value: s("Linux")
        }]
    );
    // the response builder of the tests writes the same octets
    let again = encode_response(b"public", 1, 0, 0, &r.varbinds);
    assert_eq!(again, hex(RESPONSE_SYSDESCR));
}

// ---- a round trip of every type ----------------------------------------------------------------------------

fn all_values() -> Vec<Value> {
    vec![
        Value::Integer(0),
        Value::Integer(-1),
        Value::Integer(i32::MAX),
        Value::Integer(i32::MIN),
        s(""),
        s("hello"),
        Value::OctetString(vec![0, 1, 2, 255]),
        Value::OctetString(vec![9; 300]),
        Value::Null,
        Value::ObjectId(oid("1.3.6.1.4.1.8072.3.2.10")),
        Value::IpAddress([192, 168, 1, 254]),
        Value::Counter32(0),
        Value::Counter32(u32::MAX),
        Value::Gauge32(1),
        Value::Gauge32(u32::MAX),
        Value::TimeTicks(123_456),
        Value::TimeTicks(u32::MAX),
        Value::Opaque(vec![0x9f, 0x78, 0x04, 0x3f, 0x80, 0, 0]),
        Value::Counter64(0),
        Value::Counter64(1 << 40),
        Value::Counter64(u64::MAX),
        Value::NoSuchObject,
        Value::NoSuchInstance,
        Value::EndOfMibView,
    ]
}

#[test]
fn every_value_type_round_trips_through_a_response() {
    for value in all_values() {
        let vbs = vec![
            VarBind {
                name: oid("1.3.6.1.2.1.1.3.0"),
                value: value.clone(),
            },
            VarBind {
                name: oid("1.3.6.1.2.1.1.5.0"),
                value: s("x"),
            },
        ];
        let wire = encode_response(b"c0mm", 0x7fff_ffff, 0, 0, &vbs);
        let r = decode_response(&wire, b"c0mm", 2).unwrap_or_else(|e| panic!("{value:?}: {e:?}"));
        assert_eq!(r.varbinds, vbs, "{value:?}");
        assert_eq!(r.request_id, i32::MAX);
    }
}

#[test]
fn request_ids_of_any_sign_round_trip() {
    for id in [0, 1, -1, 255, 256, i32::MAX, i32::MIN, 65_537, -65_537] {
        let wire = encode_response(b"p", id, 0, 0, &[]);
        assert_eq!(decode_response(&wire, b"p", 0).unwrap().request_id, id);
    }
}

#[test]
fn an_error_response_keeps_its_status_and_index() {
    let vbs = vec![VarBind {
        name: oid("1.3.6.1.2.1.1.1.0"),
        value: Value::Null,
    }];
    for status in 0..=18u8 {
        let wire = encode_response(b"p", 5, status, 1, &vbs);
        let r = decode_response(&wire, b"p", 1).unwrap();
        assert_eq!((r.error_status, r.error_index), (status, 1));
    }
}

// ---- what is refused -----------------------------------------------------------------------------------------

fn int_tlv(v: i64) -> Vec<u8> {
    tlv(0x02, &int_content(v)).unwrap()
}

fn good_vbl() -> Vec<u8> {
    let vb = [
        tlv(0x06, &oid("1.3.6.1.2.1.1.1.0").encode_content()).unwrap(),
        tlv(0x04, b"Linux").unwrap(),
    ]
    .concat();
    tlv(0x30, &tlv(0x30, &vb).unwrap()).unwrap()
}

/// A message built piece by piece, so that a test can break one piece.
fn raw(version: Vec<u8>, community: Vec<u8>, pdu_tag: u8, pdu_content: Vec<u8>) -> Vec<u8> {
    let body = [version, community, tlv(pdu_tag, &pdu_content).unwrap()].concat();
    tlv(0x30, &body).unwrap()
}

fn pdu(id: Vec<u8>, status: Vec<u8>, index: Vec<u8>, vbl: Vec<u8>) -> Vec<u8> {
    [id, status, index, vbl].concat()
}

fn good_pdu() -> Vec<u8> {
    pdu(int_tlv(7), int_tlv(0), int_tlv(0), good_vbl())
}

fn good_message() -> Vec<u8> {
    raw(int_tlv(1), tlv(0x04, b"public").unwrap(), 0xA2, good_pdu())
}

#[test]
fn the_pieces_of_the_refusal_table_build_a_good_message() {
    let r = decode_response(&good_message(), b"public", 4).unwrap();
    assert_eq!(r.request_id, 7);
    assert_eq!(r.varbinds.len(), 1);
}

#[test]
fn only_a_get_response_is_accepted_any_other_pdu_is_refused_by_its_tag() {
    for (tag, name) in [
        (0xA0u8, "GetRequest"),
        (0xA1, "GetNextRequest"),
        (0xA3, "the write request"),
        (0xA4, "the obsolete v1 trap"),
        (0xA5, "GetBulkRequest"),
        (0xA6, "InformRequest"),
        (0xA7, "SNMPv2-Trap"),
        (0xA8, "Report"),
        (0xA9, "unassigned"),
        (0x30, "a plain sequence"),
        (0x02, "an integer"),
        (0x62, "an application tag"),
        (0x82, "a primitive context tag"),
    ] {
        let wire = raw(int_tlv(1), tlv(0x04, b"public").unwrap(), tag, good_pdu());
        assert_eq!(
            decode_response(&wire, b"public", 4),
            Err(BerError("pdu_type")),
            "{name}"
        );
    }
}

#[test]
fn another_version_is_refused() {
    for v in [0i64, 2, 3, -1, 1 << 20] {
        let wire = raw(int_tlv(v), tlv(0x04, b"public").unwrap(), 0xA2, good_pdu());
        assert_eq!(
            decode_response(&wire, b"public", 4),
            Err(BerError("version")),
            "{v}"
        );
    }
}

#[test]
fn a_response_must_echo_the_community_exactly() {
    for other in [
        &b"Public"[..],
        b"publi",
        b"public ",
        b"",
        b"private",
        b"public\0",
    ] {
        let wire = raw(int_tlv(1), tlv(0x04, other).unwrap(), 0xA2, good_pdu());
        assert_eq!(
            decode_response(&wire, b"public", 4),
            Err(BerError("community")),
            "{other:?}"
        );
    }
}

#[test]
fn numbers_out_of_their_ranges_are_refused() {
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "request-id over 32 bits",
            pdu(int_tlv(1 << 31), int_tlv(0), int_tlv(0), good_vbl()),
            "request_id",
        ),
        (
            "request-id under 32 bits",
            pdu(int_tlv(-(1 << 31) - 1), int_tlv(0), int_tlv(0), good_vbl()),
            "request_id",
        ),
        (
            "error-status 19",
            pdu(int_tlv(1), int_tlv(19), int_tlv(0), good_vbl()),
            "error_status",
        ),
        (
            "error-status -1",
            pdu(int_tlv(1), int_tlv(-1), int_tlv(0), good_vbl()),
            "error_status",
        ),
        (
            "error-index -1",
            pdu(int_tlv(1), int_tlv(0), int_tlv(-1), good_vbl()),
            "error_index",
        ),
        (
            "error-index over the bindings",
            pdu(int_tlv(1), int_tlv(5), int_tlv(2), good_vbl()),
            "error_index",
        ),
        (
            "request-id not an integer",
            pdu(tlv(0x04, b"1").unwrap(), int_tlv(0), int_tlv(0), good_vbl()),
            "unexpected_tag",
        ),
        (
            "an empty integer",
            pdu(tlv(0x02, &[]).unwrap(), int_tlv(0), int_tlv(0), good_vbl()),
            "integer",
        ),
        (
            "a nine octet integer",
            pdu(
                tlv(0x02, &[0, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
                int_tlv(0),
                int_tlv(0),
                good_vbl(),
            ),
            "integer",
        ),
    ];
    for (name, content, class) in cases {
        let wire = raw(int_tlv(1), tlv(0x04, b"public").unwrap(), 0xA2, content);
        assert_eq!(
            decode_response(&wire, b"public", 4),
            Err(BerError(class)),
            "{name}"
        );
    }
}

fn message_with_value(value_tlv: Vec<u8>) -> Vec<u8> {
    let vb = [
        tlv(0x06, &oid("1.3.6.1.2.1.1.1.0").encode_content()).unwrap(),
        value_tlv,
    ]
    .concat();
    let vbl = tlv(0x30, &tlv(0x30, &vb).unwrap()).unwrap();
    raw(
        int_tlv(1),
        tlv(0x04, b"public").unwrap(),
        0xA2,
        pdu(int_tlv(7), int_tlv(0), int_tlv(0), vbl),
    )
}

#[test]
fn values_that_do_not_fit_their_type_are_refused() {
    let t = |tag: u8, content: &[u8]| tlv(tag, content).unwrap();
    for (name, value, class) in [
        (
            "INTEGER over 32 bits",
            t(0x02, &hex("01 00 00 00 00")),
            "integer",
        ),
        ("INTEGER of no octets", t(0x02, &[]), "integer"),
        (
            "Counter32 over 32 bits",
            t(0x41, &hex("01 00 00 00 00")),
            "integer",
        ),
        (
            "Counter32 negative",
            t(0x41, &hex("ff ff ff ff")),
            "integer",
        ),
        ("Gauge32 negative", t(0x42, &hex("80")), "integer"),
        (
            "TimeTicks over 32 bits",
            t(0x43, &hex("01 00 00 00 00")),
            "integer",
        ),
        (
            "Counter64 over 64 bits",
            t(0x46, &hex("01 00 00 00 00 00 00 00 00")),
            "integer",
        ),
        (
            "Counter64 negative",
            t(0x46, &hex("80 00 00 00 00 00 00 00")),
            "integer",
        ),
        ("IpAddress of 3 octets", t(0x40, &[1, 2, 3]), "ip_address"),
        (
            "IpAddress of 5 octets",
            t(0x40, &[1, 2, 3, 4, 5]),
            "ip_address",
        ),
        ("NULL with content", t(0x05, &[0]), "value_type"),
        ("noSuchObject with content", t(0x80, &[0]), "value_type"),
        ("noSuchInstance with content", t(0x81, &[0]), "value_type"),
        ("endOfMibView with content", t(0x82, &[0]), "value_type"),
        ("a sequence as a value", t(0x30, &[]), "value_type"),
        ("an obsolete NsapAddress", t(0x45, &[1]), "value_type"),
        ("an unassigned application tag", t(0x47, &[1]), "value_type"),
        ("a bit string", t(0x03, &[0, 1]), "value_type"),
        ("an OID that is empty", t(0x06, &[]), "oid"),
        ("an OID padded", t(0x06, &hex("2b 80 01")), "oid"),
    ] {
        assert_eq!(
            decode_response(&message_with_value(value), b"public", 4),
            Err(BerError(class)),
            "{name}"
        );
    }
}

#[test]
fn lengths_that_lie_or_use_forms_that_are_refused_are_refused() {
    let good = good_message();
    // the outer length says more than there is
    let mut longer = good.clone();
    longer[1] += 1;
    assert_eq!(
        decode_response(&longer, b"public", 4),
        Err(BerError("truncated"))
    );
    // an indefinite length
    let mut wire = vec![0x30, 0x80];
    wire.extend_from_slice(&good[2..]);
    wire.extend_from_slice(&[0, 0]);
    assert_eq!(
        decode_response(&wire, b"public", 4),
        Err(BerError("indefinite_length"))
    );
    // a length of four octets
    let body = &good[2..];
    let mut wire = vec![0x30, 0x84, 0, 0, 0, body.len() as u8];
    wire.extend_from_slice(body);
    assert_eq!(
        decode_response(&wire, b"public", 4),
        Err(BerError("long_length"))
    );
    // a length of 16 MiB over ten octets: refused before anything is read or allocated
    let wire = hex("30 83 ff ff ff 02 01 01 04 06");
    assert_eq!(
        decode_response(&wire, b"public", 4),
        Err(BerError("truncated"))
    );
    // a high-tag-number form
    let mut wire = good.clone();
    wire[0] = 0x3f;
    assert_eq!(
        decode_response(&wire, b"public", 4),
        Err(BerError("high_tag"))
    );
    // bytes after the message
    let mut wire = good.clone();
    wire.push(0);
    assert_eq!(
        decode_response(&wire, b"public", 4),
        Err(BerError("trailing_bytes"))
    );
    // bytes after the PDU inside the message, and after the variable-bindings inside the PDU
    let message = raw(int_tlv(1), tlv(0x04, b"public").unwrap(), 0xA2, good_pdu());
    let mut inner = message[2..].to_vec();
    inner.extend_from_slice(&[0x05, 0x00]);
    let wire = tlv(0x30, &inner).unwrap();
    assert_eq!(
        decode_response(&wire, b"public", 4),
        Err(BerError("trailing_bytes"))
    );
    let wire = raw(
        int_tlv(1),
        tlv(0x04, b"public").unwrap(),
        0xA2,
        [good_pdu(), vec![0x05, 0x00]].concat(),
    );
    assert_eq!(
        decode_response(&wire, b"public", 4),
        Err(BerError("trailing_bytes"))
    );
}

#[test]
fn every_proper_prefix_of_a_good_message_is_refused() {
    let good = hex(RESPONSE_SYSDESCR);
    for cut in 0..good.len() {
        assert!(
            decode_response(&good[..cut], b"public", 4).is_err(),
            "a prefix of {cut} octets"
        );
    }
    assert!(decode_response(&good, b"public", 4).is_ok());
}

#[test]
fn a_response_with_more_bindings_than_were_asked_for_is_refused() {
    let vbs: Vec<VarBind> = (0..5)
        .map(|i| VarBind {
            name: oid(&format!("1.3.6.1.2.1.1.{i}.0")),
            value: Value::Integer(i),
        })
        .collect();
    let wire = encode_response(b"public", 1, 0, 0, &vbs);
    assert_eq!(
        decode_response(&wire, b"public", 4),
        Err(BerError("too_many_varbinds"))
    );
    assert_eq!(
        decode_response(&wire, b"public", 5).unwrap().varbinds.len(),
        5
    );
    assert!(decode_response(&wire, b"public", 0).is_err());
}

#[test]
fn nesting_deeper_than_the_message_shape_is_refused() {
    let mut inner = vec![0x05, 0x00];
    let mut wire = Vec::new();
    for _ in 0..=MAX_DEPTH {
        wire = tlv(0x30, &inner).unwrap();
        inner = wire.clone();
    }
    let mut top = Reader::new(&wire);
    let mut level = top.enter(0x30).unwrap();
    let mut depth = 1;
    loop {
        match level.enter(0x30) {
            Ok(next) => {
                level = next;
                depth += 1;
            }
            Err(e) => {
                assert_eq!(e, BerError("depth"));
                break;
            }
        }
    }
    assert_eq!(depth, MAX_DEPTH);
}

#[test]
fn a_datagram_over_the_largest_udp_payload_is_refused_and_one_at_it_is_read() {
    // a response whose one OCTET STRING fills the datagram to exactly 65,507 octets
    let overhead = encode_response(b"public", 1, 0, 0, &[varbind_with(0)]).len();
    // the length fields grow with the string: from a size that surely fits, add octets until the next one
    // would not
    let mut n = MAX_MESSAGE_BYTES - overhead - 16;
    let mut wire = encode_response(b"public", 1, 0, 0, &[varbind_with(n)]);
    while let Some(w) = try_encode_response(b"public", 1, 0, 0, &[varbind_with(n + 1)]) {
        if w.len() > MAX_MESSAGE_BYTES {
            break;
        }
        n += 1;
        wire = w;
    }
    assert_eq!(
        wire.len(),
        MAX_MESSAGE_BYTES,
        "a message of exactly the largest datagram"
    );
    let r = decode_response(&wire, b"public", 1).unwrap();
    assert!(matches!(&r.varbinds[0].value, Value::OctetString(b) if b.len() == n));
    // one octet over
    let mut over = wire.clone();
    over.push(0);
    assert_eq!(
        decode_response(&over, b"public", 1),
        Err(BerError("message_too_large"))
    );
    assert_eq!(
        decode_response(&vec![0u8; 100_000], b"public", 1),
        Err(BerError("message_too_large"))
    );
}

fn varbind_with(n: usize) -> VarBind {
    VarBind {
        name: oid("1.3.6.1.2.1.1.1.0"),
        value: Value::OctetString(vec![b'x'; n]),
    }
}

// ---- requests ------------------------------------------------------------------------------------------------

#[test]
fn a_request_with_a_bad_community_or_count_or_size_is_not_built() {
    let one = [oid("1.3.6.1.2.1.1.1.0")];
    assert_eq!(
        encode_request(b"", 1, RequestKind::Get, &one),
        Err(BerError("community"))
    );
    assert_eq!(
        encode_request(
            &vec![b'a'; MAX_COMMUNITY_BYTES + 1],
            1,
            RequestKind::Get,
            &one
        ),
        Err(BerError("community"))
    );
    assert!(encode_request(&vec![b'a'; MAX_COMMUNITY_BYTES], 1, RequestKind::Get, &one).is_ok());
    assert_eq!(
        encode_request(b"p", 1, RequestKind::Get, &[]),
        Err(BerError("varbinds"))
    );
    let many: Vec<Oid> = (0..=MAX_REQUEST_VARBINDS)
        .map(|i| oid(&format!("1.3.6.1.2.1.1.{i}.0")))
        .collect();
    assert_eq!(
        encode_request(b"p", 1, RequestKind::Get, &many),
        Err(BerError("varbinds"))
    );
    assert!(encode_request(b"p", 1, RequestKind::Get, &many[..MAX_REQUEST_VARBINDS]).is_ok());
    // 32 OIDs of 128 sub-identifiers do not fit in one datagram of 1400 octets
    let big = Oid::from_subids(
        std::iter::once(1)
            .chain(std::iter::once(3))
            .chain((0..126).map(|i| 1_000_000 + i))
            .collect(),
    )
    .unwrap();
    assert_eq!(
        encode_request(b"p", 1, RequestKind::Get, &vec![big; 32]),
        Err(BerError("request_too_large"))
    );
    assert_eq!(MAX_REQUEST_BYTES, 1400);
}

#[test]
fn getbulk_parameters_are_bounded() {
    let one = [oid("1.3.6.1.2.1.2.2.1.2")];
    for (n, m, ok) in [
        (0, 10, true),
        (1, 0, true),
        (0, 0x7fff, true),
        (2, 10, false),
        (0, 0x8000, false),
    ] {
        let r = encode_request(
            b"p",
            1,
            RequestKind::GetBulk {
                non_repeaters: n,
                max_repetitions: m,
            },
            &one,
        );
        assert_eq!(r.is_ok(), ok, "{n} {m}");
    }
}

#[test]
fn whatever_is_asked_the_pdu_tag_is_get_getnext_or_getbulk() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..5_000 {
        let n = 1 + (next() % 8) as usize;
        let oids: Vec<Oid> = (0..n)
            .map(|_| {
                let len = 2 + (next() % 20) as usize;
                let mut v = vec![1u32, 3];
                v.extend((0..len).map(|_| (next() % 100_000) as u32));
                Oid::from_subids(v).unwrap()
            })
            .collect();
        let kind = match next() % 3 {
            0 => RequestKind::Get,
            1 => RequestKind::GetNext,
            _ => RequestKind::GetBulk {
                non_repeaters: (next() % (n as u64 + 1)) as u32,
                max_repetitions: (next() % 50) as u32,
            },
        };
        let wire = encode_request(b"public", (next() % 0x7fff_ffff) as i32, kind, &oids).unwrap();
        let parsed = parse_request(&wire).expect("parses");
        assert!(
            matches!(parsed.tag, 0xA0 | 0xA1 | 0xA5),
            "{:#x}",
            parsed.tag
        );
        assert_eq!(parsed.oids, oids);
        // every binding of a request carries NULL, never a value
        assert!(wire.windows(2).filter(|w| *w == [0x05, 0x00]).count() >= n);
    }
}

#[test]
fn the_codec_has_no_way_to_write_to_a_device() {
    // the production text of every file that can build or send a message holds no word of a write
    // operation: no tag 0xA3, no request kind for one, no encoder for a value in a request
    let files: [(&str, &str); 7] = [
        ("message.rs", include_str!("message.rs")),
        ("ber.rs", include_str!("ber.rs")),
        ("transport.rs", include_str!("transport.rs")),
        ("walk.rs", include_str!("walk.rs")),
        ("source.rs", include_str!("source.rs")),
        ("config.rs", include_str!("config.rs")),
        ("oid.rs", include_str!("oid.rs")),
    ];
    for (name, text) in files {
        let lower = text.to_ascii_lowercase();
        for banned in [
            "setrequest",
            "set_request",
            "0xa3",
            "0xa6",
            "0xa7",
            "inform",
            "snmpv3",
            "usm",
        ] {
            // the doc comments say what is refused: only code lines count
            let code: String = lower
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(!code.contains(banned), "{name} names `{banned}` in code");
        }
    }
    // and the closed enum has exactly three kinds
    let kinds = [
        RequestKind::Get,
        RequestKind::GetNext,
        RequestKind::GetBulk {
            non_repeaters: 0,
            max_repetitions: 1,
        },
    ];
    for kind in kinds {
        match kind {
            RequestKind::Get | RequestKind::GetNext | RequestKind::GetBulk { .. } => {}
        }
    }
}

#[test]
fn the_decoder_does_not_size_anything_by_a_declared_length() {
    // an allocation sized by a length field would show as `with_capacity(` over a value read from the
    // message: the decoder files have none (oid.rs sizes by the content it already holds)
    for (name, text) in [
        ("ber.rs", include_str!("ber.rs")),
        ("message.rs", include_str!("message.rs")),
    ] {
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code.contains("with_capacity(") || name == "ber.rs",
            "{name}"
        );
    }
    // the one use of it in ber.rs (the writer) is sized by the content it is given
    let ber = include_str!("ber.rs");
    assert_eq!(ber.matches("with_capacity(").count(), 1);
}
