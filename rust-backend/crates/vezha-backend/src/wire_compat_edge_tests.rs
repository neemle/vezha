//! VEZHA-192 QA: the proto3 edge cases an OLD encoder (or another implementation) puts on the wire,
//! and which `wire_compat_tests.rs` (prost-encoded messages only) cannot show.
//!
//! prost never emits an unknown field, an unpacked repeated enum, a padded varint, a map entry
//! with the value first or a duplicated oneof, but the protobuf rules say a decoder must accept all
//! of them, and an agent built by a different generator or version may send them. The messages
//! below are assembled by hand from the wire format (a tiny encoder of this file, no prost), then
//! read by the prost of the build under test, and the ones that matter are sent to the real
//! servers as the first message (the same harness as `requests_encoded_by_the_old_build_are_read_by_the_server`).

use crate::fake_agent::{Enrollment, OpenStream};
use crate::proto::v1 as grpc;
use crate::wire_compat_tests::{SERVER, ingress_without_a_database};
use prost::Message;

// ---- a hand encoder (independent of prost) ------------------------------------------------

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn key(field: u64, wire_type: u64) -> Vec<u8> {
    varint((field << 3) | wire_type)
}

/// a varint field
fn vi(field: u64, value: u64) -> Vec<u8> {
    [key(field, 0), varint(value)].concat()
}

/// a length-delimited field (string, bytes, message, packed repeated)
fn ld(field: u64, bytes: &[u8]) -> Vec<u8> {
    [key(field, 2), varint(bytes.len() as u64), bytes.to_vec()].concat()
}

fn text(field: u64, value: &str) -> Vec<u8> {
    ld(field, value.as_bytes())
}

fn double(field: u64, value: f64) -> Vec<u8> {
    [key(field, 1), value.to_le_bytes().to_vec()].concat()
}

fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

// ---- decoding: what prost of the build under test accepts ---------------------------------

fn hello_of(message: &[u8]) -> grpc::Hello {
    match grpc::AgentToServer::decode(message)
        .expect("a readable message")
        .payload
    {
        Some(grpc::agent_to_server::Payload::Hello(h)) => h,
        other => panic!("not a hello: {other:?}"),
    }
}

/// A hello as an encoder with unknown fields of every wire type, a group, fields out of order and
/// a repeated field in two places would write it.
fn unusual_hello() -> Vec<u8> {
    cat(&[
        vi(15, 1_700_000_000),
        text(1, SERVER),
        vi(99, 1),                                     // unknown varint
        ld(100, b"xyz"),                               // unknown length-delimited
        [key(101, 5), vec![1, 2, 3, 4]].concat(),      // unknown fixed32
        [key(102, 1), vec![0; 8]].concat(),            // unknown fixed64
        [key(103, 3), vi(1, 5), key(103, 4)].concat(), // unknown group
        text(10, "10.0.0.4"),
        text(2, "0.8.1"),
        text(10, "fe80::1"),
        vi(12, 1),
    ])
}

fn unusual_agent_message() -> Vec<u8> {
    cat(&[vi(77, 5), ld(1, &unusual_hello()), ld(78, b"")])
}

#[test]
fn a_hello_with_unknown_fields_out_of_order_and_repeats_is_read() {
    let h = hello_of(&unusual_agent_message());
    assert_eq!(h.server_id, SERVER);
    assert_eq!(h.agent_version, "0.8.1");
    assert_eq!(h.local_ips, vec!["10.0.0.4", "fe80::1"]);
    assert_eq!(h.identity_timestamp, 1_700_000_000);
    assert!(h.has_gui);
}

#[test]
fn defaults_left_out_and_empty_messages_are_read() {
    let empty = grpc::AgentToServer::decode(&[][..]).expect("the empty message");
    assert!(empty.payload.is_none());
    let h = hello_of(&ld(1, b""));
    assert_eq!(h, grpc::Hello::default());
    assert_eq!(
        grpc::Welcome::decode(&[][..]).unwrap(),
        grpc::Welcome::default()
    );
    assert_eq!(
        grpc::JoinWithOtpRequest::decode(&[][..]).unwrap(),
        grpc::JoinWithOtpRequest::default()
    );
    // and a message of defaults is written as no bytes at all (what an old agent sends)
    assert!(grpc::Hello::default().encode_to_vec().is_empty());
    assert!(grpc::Welcome::default().encode_to_vec().is_empty());
}

#[test]
fn repeated_enums_are_read_packed_unpacked_and_mixed_and_an_unknown_value_is_kept() {
    // proto3 writes `repeated enum` packed; a decoder must read the unpacked form too
    for (name, bytes, expected) in [
        ("packed", ld(5, &[1, 2]), vec![1, 2]),
        ("unpacked", cat(&[vi(5, 1), vi(5, 2)]), vec![1, 2]),
        ("mixed", cat(&[vi(5, 1), ld(5, &[2, 1])]), vec![1, 2, 1]),
        ("a value no enum names", ld(5, &[1, 99]), vec![1, 99]),
    ] {
        let welcome = grpc::Welcome::decode(bytes.as_slice()).expect(name);
        assert_eq!(welcome.ignore_reasons, expected, "{name}");
    }
    for (name, bytes, expected) in [
        ("packed", ld(7, &[1, 10, 16]), vec![1, 10, 16]),
        (
            "unpacked",
            cat(&[vi(7, 1), vi(7, 10), vi(7, 16)]),
            vec![1, 10, 16],
        ),
    ] {
        let config = grpc::MetricConfig::decode(bytes.as_slice()).expect(name);
        assert_eq!(config.active_collectors, expected, "{name}");
    }
    // an enum value this build does not know is kept, and written back as it came
    let welcome = grpc::Welcome::decode(vi(4, 99).as_slice()).unwrap();
    assert_eq!(welcome.ingest_mode, 99);
    assert_eq!(welcome.encode_to_vec(), vi(4, 99));
    // what this build writes is packed (what the agent's decoder has always read)
    let ours = grpc::Welcome {
        ignore_reasons: vec![1, 2],
        ..Default::default()
    };
    assert_eq!(ours.encode_to_vec(), ld(5, &[1, 2]));
}

#[test]
fn map_entries_are_read_with_the_value_first_a_duplicate_key_a_missing_value_and_unknown_fields() {
    let point = cat(&[
        text(1, "k"),
        ld(2, &cat(&[text(1, "core"), text(2, "0")])),
        ld(2, &cat(&[text(2, "7"), text(1, "core")])), // value first, same key: the last wins
        ld(2, &text(1, "only-a-key")),                 // the value is the default
        ld(2, &cat(&[vi(9, 1), text(1, "unk"), text(2, "v")])), // unknown field in an entry
        ld(2, b""),                                    // an empty entry is "" -> ""
        double(3, 0.1),
    ]);
    let m = grpc::MetricPoint::decode(point.as_slice()).expect("the point");
    assert_eq!(m.metric_key, "k");
    assert_eq!(m.value, 0.1);
    let mut labels: Vec<(&str, &str)> = m
        .labels
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    labels.sort();
    assert_eq!(
        labels,
        vec![("", ""), ("core", "7"), ("only-a-key", ""), ("unk", "v")]
    );
    let config = cat(&[
        ld(2, &cat(&[text(1, "a"), vi(2, 60)])),
        ld(2, &text(1, "b")),
        ld(2, &cat(&[text(1, "n"), vi(2, 0xffff_ffff_ffff_ffff)])), // -1 as a 10-byte varint
    ]);
    let config = grpc::MetricConfig::decode(config.as_slice()).unwrap();
    assert_eq!(config.metric_windows.get("a"), Some(&60));
    assert_eq!(config.metric_windows.get("b"), Some(&0));
    assert_eq!(config.metric_windows.get("n"), Some(&-1));
}

#[test]
fn large_negative_padded_and_overlong_varints() {
    // a negative int64 is ten bytes, the largest u64 too
    let h = hello_of(&ld(1, &vi(15, i64::MIN as u64)));
    assert_eq!(h.identity_timestamp, i64::MIN);
    let h = hello_of(&ld(1, &vi(15, i64::MAX as u64)));
    assert_eq!(h.identity_timestamp, i64::MAX);
    let hb = |bytes: Vec<u8>| grpc::HeartbeatEvent::decode(bytes.as_slice());
    assert_eq!(hb(vi(3, u64::MAX)).unwrap().seq, u64::MAX);
    // a padded (non-canonical) varint: 1 written in three bytes
    assert_eq!(
        hb(cat(&[key(3, 0), vec![0x81, 0x80, 0x00]])).unwrap().seq,
        1
    );
    // an int32 written as 5 bytes (some encoders) and as 10 bytes (sign extension): both are -1
    let result = |bytes: Vec<u8>| {
        grpc::CommandResult::decode(bytes.as_slice())
            .unwrap()
            .exit_code
    };
    assert_eq!(
        result(cat(&[key(5, 0), vec![0xff, 0xff, 0xff, 0xff, 0x0f]])),
        -1
    );
    assert_eq!(result(vi(5, -1i64 as u64)), -1);
    assert_eq!(result(vi(5, i32::MIN as i64 as u64)), i32::MIN);
    // eleven bytes is not a varint
    assert!(hb(cat(&[key(3, 0), vec![0xff; 10], vec![0x01]])).is_err());
}

#[test]
fn the_oneof_takes_the_last_payload_and_merges_the_same_message_written_twice() {
    let heartbeat = ld(3, &text(1, "from-the-heartbeat"));
    let hello_a = ld(1, &text(1, SERVER));
    let hello_b = ld(1, &text(3, "host-b"));
    let two_kinds =
        grpc::AgentToServer::decode(cat(&[heartbeat.clone(), hello_a.clone()]).as_slice()).unwrap();
    assert!(matches!(
        two_kinds.payload,
        Some(grpc::agent_to_server::Payload::Hello(_))
    ));
    let other_way =
        grpc::AgentToServer::decode(cat(&[hello_a.clone(), heartbeat]).as_slice()).unwrap();
    assert!(matches!(
        other_way.payload,
        Some(grpc::agent_to_server::Payload::Heartbeat(_))
    ));
    // the same member twice is MERGED (protobuf rule), not replaced
    let h = hello_of(&cat(&[hello_a, hello_b]));
    assert_eq!(h.server_id, SERVER);
    assert_eq!(h.hostname, "host-b");
}

// ---- the real servers read them -----------------------------------------------------------

const UNREADABLE: &str = "[0x000C0007] failed to read first message";
const NOT_A_HELLO: &str = "[0x000C0006] first message must be hello payload";
const DB_FAILED: &str = "[0x000C000D] database operation failed";

#[tokio::test]
async fn the_ingress_reads_what_a_foreign_encoder_writes_and_refuses_what_is_not_protobuf() {
    let (_fake, _app, ingress, _state) = ingress_without_a_database().await;
    let bad_utf8 = ld(1, &ld(1, &[0xff, 0xfe]));
    let truncated = ld(1, &[0x0a, 0x05, b'a']);
    let wrong_wire_type = ld(1, &vi(1, 5));
    let reserved_wire_type = vec![0x0f];
    let payload_as_varint = vi(1, 3);
    for (name, message, expected, unreadable) in [
        (
            "unknown fields, out of order",
            unusual_agent_message(),
            DB_FAILED,
            false,
        ),
        (
            "a hello with a padded varint",
            ld(
                1,
                &cat(&[text(1, SERVER), key(15, 0), vec![0x81, 0x80, 0x00]]),
            ),
            DB_FAILED,
            false,
        ),
        (
            "the empty message",
            Vec::new(),
            "[0x000C0005] missing payload",
            false,
        ),
        (
            "a heartbeat then a hello (last wins)",
            cat(&[ld(3, &text(1, "x")), ld(1, &text(1, SERVER))]),
            DB_FAILED,
            false,
        ),
        (
            "a hello then a heartbeat (last wins)",
            cat(&[ld(1, &text(1, SERVER)), ld(3, &text(1, "x"))]),
            NOT_A_HELLO,
            false,
        ),
        ("not UTF-8 in a string", bad_utf8, UNREADABLE, true),
        ("a truncated string", truncated, UNREADABLE, true),
        (
            "a string sent as a varint",
            wrong_wire_type,
            UNREADABLE,
            true,
        ),
        ("a reserved wire type", reserved_wire_type, UNREADABLE, true),
        (
            "the payload sent as a varint",
            payload_as_varint,
            UNREADABLE,
            true,
        ),
    ] {
        let status = OpenStream::start_closed(ingress.channel().await, Some(message), &[])
            .await
            .err()
            .unwrap_or_else(|| panic!("{name}: the stream was opened"));
        let text = status.message().to_string();
        if unreadable {
            assert_eq!(text, UNREADABLE, "{name}");
        } else {
            assert!(text.ends_with(expected), "{name}: {text}");
            assert!(!text.contains(UNREADABLE), "{name}: {text}");
        }
    }
}

#[tokio::test]
async fn enrollment_reads_unknown_fields_and_scrubs_every_kind_of_unreadable_request() {
    let (_fake, _app, _ingress, state) = ingress_without_a_database().await;
    let enrollment = Enrollment::start(&state).await;
    let client = enrollment.client().await;
    let paths = [
        "/vezha.v1.Enrollment/JoinWithOtp",
        "/vezha.v1.Enrollment/ReconnectWithOtp",
        "/vezha.v1.Enrollment/MintCert",
    ];
    // read: a request with an unknown field of each wire type reaches the handler
    let known = cat(&[
        text(1, "123456"),
        vi(99, 1),
        ld(100, b"x"),
        [key(101, 5), vec![0; 4]].concat(),
    ]);
    for path in paths {
        let status = client
            .raw(path, known.clone())
            .await
            .expect_err("no database");
        assert!(
            !status.message().contains("could not be read"),
            "{path}: {}",
            status.message()
        );
    }
    // not read: every kind of damage, on every method, gets the one fixed text and keeps its code
    let damaged = [
        ("not UTF-8", ld(1, &[0xff, 0xfe])),
        ("truncated", vec![0x0a, 0x7f, b'a']),
        ("wrong wire type", vi(1, 5)),
        ("reserved wire type", vec![0x0f]),
    ];
    for path in paths {
        for (name, bytes) in &damaged {
            let status = client.raw(path, bytes.clone()).await.expect_err(name);
            assert_eq!(
                status.message(),
                "[0x000C0017] request could not be read",
                "{path} {name}"
            );
            assert_eq!(status.code(), tonic::Code::Internal, "{path} {name}");
        }
        // over the 1 MiB limit of the service: the status is OutOfRange, with the same text
        let status = client
            .raw(path, vec![b'a'; 1024 * 1024 + 16])
            .await
            .expect_err("over the limit");
        assert_eq!(
            status.message(),
            "[0x000C0017] request could not be read",
            "{path}"
        );
        assert_eq!(status.code(), tonic::Code::OutOfRange, "{path}");
    }
}

// ---- the fixture directory ----------------------------------------------------------------

#[test]
fn every_fixture_file_is_used_by_a_test() {
    let dir = crate::wire_compat_tests::conformance_dir();
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .expect("the fixture directory")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    files.sort();
    let known = crate::wire_compat_tests::fixture_names();
    // a frame name is lower-case ASCII without anything git quotes (the base-diff guard compares names verbatim)
    for n in &known {
        assert!(
            crate::wire_compat_tests::frame_name_is_clean(n),
            "the frame name {n:?} has characters outside [a-z0-9_.-]"
        );
    }
    let mut expected: Vec<String> = known.iter().map(|n| format!("{n}.frame.hex")).collect();
    // the two files of the directory that are not frames: the description and the pins the recorder writes
    expected.push("README.md".to_string());
    expected.push(crate::wire_compat_tests::PINS_FILE.to_string());
    // the review log of changed frames (see CHANGES.md in that directory), once a frame has changed
    expected.push("CHANGES.md".to_string());
    expected.sort();
    assert_eq!(
        files, expected,
        "the fixture files and the messages that use them differ"
    );
}
