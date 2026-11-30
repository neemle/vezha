//! VEZHA-36 O1a, commit 1: the NATS wire of TODAY, written down before anything moves (characterization, M1). Green against the
//! code as it is; the adapter slices (`vezha-adapter-nats`, O1b) and the subject registry
//! (`vezha_application::subjects`) must reproduce these bytes and these strings exactly.
//!
//! 1. The `VZN1` envelope (`nats_auth`): the bytes `sign_at_reply` makes for fixed inputs (key `00 01 .. 1f`, timestamp
//!    1 800 000 000 000, nonce `a0 a1 .. af`). The golden hex was NOT taken from this code: it was computed by an independent
//!    implementation of the rule in the module doc (Python `hmac` / `hashlib` / `struct`, scratch script of the slice), then
//!    pinned here; the code and the script agree byte for byte, so a change of the MAC input, of the layout or of the domain
//!    tags is a red test and not a silent wire change.
//! 2. The unkeyed behaviour of `seal_with` / `open_with` (no envelope, and a message that starts with the magic is dropped).
//! 3. The subject formats the backend publishes and subscribes to: every inline `format!("vezha....")` of the production
//!    source, counted (a moved or changed format is a red test: O1b changes the counts on purpose, when it replaces them by
//!    the registry), and the named constants.

use crate::nats_auth::{
    ENVELOPE_MAGIC, ENVELOPE_OVERHEAD, NatsAuth, open_reply_with, open_with, seal_reply_with,
    seal_with,
};

const TS: u64 = 1_800_000_000_000;
const NONCE: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

pub(crate) fn key() -> Vec<u8> {
    (0u8..32).collect()
}

pub(crate) const SERVER: &str = "11111111-2222-3333-4444-555555555555";
pub(crate) const SESSION: &str = "5e5510a0-0000-4000-8000-00000000abcd";

/// (name, subject, reply subject, payload hex, the whole message on the wire as hex)
pub(crate) const GOLDEN: [(&str, &str, Option<&str>, &str, &str); 6] = [
    (
        "a command with its reply subject (the second domain tag, the reply is in the MAC)",
        "vezha.cmd.11111111-2222-3333-4444-555555555555",
        Some("_INBOX.golden0001"),
        "7b22636f6d6d616e645f74797065223a312c22706172616d73223a7b7d7d",
        "565a4e31000001a3185c5000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf7d403ae509e7394b452d1ab1c858e9ade5a564c2bed4f1e9549cfc599e1505547b22636f6d6d616e645f74797065223a312c22706172616d73223a7b7d7d",
    ),
    (
        "the reply to a command (sealed for the inbox subject it travels on, no reply of its own)",
        "_INBOX.golden0001",
        None,
        "7b2273756363657373223a747275652c226f7574707574223a226f6b222c226572726f72223a22227d",
        "565a4e31000001a3185c5000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf50fee16d2a1de2af38425e80b25498f4100da46796a9f93b4bdb979c4f1562907b2273756363657373223a747275652c226f7574707574223a226f6b222c226572726f72223a22227d",
    ),
    (
        "the stop of a tunnel session (empty payload: the 60 byte overhead only)",
        "vezha.tunnel.11111111-2222-3333-4444-555555555555.to-agent.5e5510a0-0000-4000-8000-00000000abcd.stop-terminal",
        None,
        "",
        "565a4e31000001a3185c5000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf2a32a7208b60ac63b3e7895ad73bae5f2314f07b63cf9062e396259a8f58819e",
    ),
    (
        "a collector configuration push",
        "vezha.config.11111111-2222-3333-4444-555555555555",
        None,
        "7b226163746976655f636f6c6c6563746f7273223a5b31302c31315d7d",
        "565a4e31000001a3185c5000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf8c1b9d6bd069e6f1d0a6a0dcf7e77e3b78a68fbf69bc66d3e00479b9e1f91e0e7b226163746976655f636f6c6c6563746f7273223a5b31302c31315d7d",
    ),
    (
        "terminal output from the agent (binary payload with NUL, 0xff, CR, LF, ESC)",
        "vezha.tunnel-out.5e5510a0-0000-4000-8000-00000000abcd.terminal-data.11111111-2222-3333-4444-555555555555",
        None,
        "00ff0a0d1b",
        "565a4e31000001a3185c5000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf036b3f5eb4b1c204d5792cb859c81389f82b588c12af2f3a2ed91da8a31e92ce00ff0a0d1b",
    ),
    (
        "the input mode byte of a session",
        "vezha.tunnel-mode.5e5510a0-0000-4000-8000-00000000abcd.11111111-2222-3333-4444-555555555555",
        None,
        "02",
        "565a4e31000001a3185c5000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf65083b7684b7b432f6325d851279ed292d30e15fec8e09cc29343fa75efb4c9e02",
    ),
];

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("the golden hex is valid")
}

#[test]
fn the_golden_ids_are_the_ones_of_the_subjects() {
    // the table spells the ids out; this keeps the two spellings from drifting apart
    assert!(GOLDEN[0].1.ends_with(SERVER));
    assert!(GOLDEN[2].1.contains(SESSION) && GOLDEN[2].1.contains(SERVER));
    assert!(GOLDEN[5].1.contains(SESSION) && GOLDEN[5].1.ends_with(SERVER));
}

#[test]
fn the_envelope_bytes_of_every_golden_message_are_what_the_independent_implementation_computed() {
    let auth = NatsAuth::new(key());
    for (name, subject, reply, payload, wire) in GOLDEN {
        let made = auth.sign_at_reply(subject, reply, &unhex(payload), TS, NONCE);
        assert_eq!(hex::encode(&made), wire, "{name}");
        assert_eq!(
            made.len(),
            ENVELOPE_OVERHEAD + payload.len() / 2,
            "{name}: the overhead is 60 bytes"
        );
        assert_eq!(&made[..4], ENVELOPE_MAGIC, "{name}: the magic");
    }
}

#[test]
fn every_golden_message_opens_to_its_payload_for_its_own_subject_and_reply_only() {
    for (name, subject, reply, payload, wire) in GOLDEN {
        let wire = unhex(wire);
        let auth = NatsAuth::new(key());
        assert_eq!(
            auth.verify_at_reply(subject, reply, &wire, TS),
            Ok(unhex(payload).as_slice()),
            "{name}: it opens for the subject and the reply it was sealed for"
        );
        // the same bytes on another subject, with another reply, with a reply added or removed: refused (a fresh memory each
        // time, so only the MAC can be the reason)
        for (what, other_subject, other_reply) in [
            ("another subject", "vezha.cmd.other", reply),
            (
                "a reply added or changed",
                subject,
                Some("_INBOX.elsewhere"),
            ),
            ("the reply removed", subject, None),
        ] {
            if other_subject == subject && other_reply == reply {
                continue;
            }
            let fresh = NatsAuth::new(key());
            assert!(
                fresh
                    .verify_at_reply(other_subject, other_reply, &wire, TS)
                    .is_err(),
                "{name}: {what} must not open"
            );
        }
    }
}

#[test]
fn a_golden_message_is_refused_under_another_key_and_outside_the_freshness_window() {
    let (name, subject, reply, _, wire) = GOLDEN[0];
    let wire = unhex(wire);
    let other = NatsAuth::new((1u8..33).collect());
    assert!(
        other.verify_at_reply(subject, reply, &wire, TS).is_err(),
        "{name}: another key"
    );
    let auth = NatsAuth::new(key());
    assert!(
        auth.verify_at_reply(subject, reply, &wire, TS + 60_001)
            .is_err(),
        "{name}: 60 s and a millisecond late"
    );
    let auth = NatsAuth::new(key());
    assert!(
        auth.verify_at_reply(subject, reply, &wire, TS + 60_000)
            .is_ok(),
        "{name}: exactly 60 s is still inside"
    );
}

#[test]
fn a_keyed_seal_makes_a_fresh_envelope_that_verifies_for_its_subject_and_reply() {
    let auth = NatsAuth::new(key());
    let sealed = seal_reply_with(Some(&auth), "vezha.cmd.x", Some("_INBOX.r"), b"{}".to_vec());
    assert_eq!(sealed.len(), ENVELOPE_OVERHEAD + 2);
    let opened = open_reply_with(Some(&auth), "vezha.cmd.x", Some("_INBOX.r"), &sealed);
    assert_eq!(opened, Some(&b"{}"[..]));
    // a second message is a different envelope (a fresh nonce), also for equal inputs
    let again = seal_with(Some(&auth), "vezha.config.x", b"{}".to_vec());
    let again2 = seal_with(Some(&auth), "vezha.config.x", b"{}".to_vec());
    assert_ne!(again, again2, "the nonce differs");
    assert_eq!(&again[..4], ENVELOPE_MAGIC);
}

#[test]
fn an_unkeyed_node_seals_nothing_and_drops_what_starts_with_the_magic() {
    let sealed = seal_with(None, "vezha.cmd.x", b"{\"a\":1}".to_vec());
    assert_eq!(
        sealed.as_ref(),
        b"{\"a\":1}",
        "no key: the payload goes out as it is"
    );
    let reply = seal_reply_with(None, "vezha.cmd.x", Some("_INBOX.r"), Vec::new());
    assert!(reply.is_empty());
    assert_eq!(open_with(None, "s", b"plain"), Some(&b"plain"[..]));
    assert_eq!(open_with(None, "s", b""), Some(&b""[..]));
    // a signed message of a keyed peer is dropped, not handed on as a payload
    let wire = unhex(GOLDEN[0].4);
    assert_eq!(open_with(None, "s", &wire), None);
    assert_eq!(open_with(None, "s", b"VZN1"), None, "even the bare magic");
    assert_eq!(
        open_with(None, "s", b"VZN"),
        Some(&b"VZN"[..]),
        "three bytes are not the magic"
    );
}

#[test]
fn a_keyed_node_drops_an_unsigned_message() {
    let auth = NatsAuth::new(key());
    assert_eq!(
        open_with(Some(&auth), "vezha.cmd.x", b"{\"command_type\":1}"),
        None
    );
    assert_eq!(open_with(Some(&auth), "vezha.cmd.x", b""), None);
}

// ---- the subject formats
//
// VEZHA-36 O1b: the three tests that COUNTED the inline `format!("vezha....")` literals of the production source (`the_inline_subject_
// formats_of_the_production_source_are_these_and_this_many`, `the_named_subject_constants_and_builders_are_these`,
// `the_incident_and_notification_subjects_are_written_where_they_are_published`) went with the last literal (A2 of the O1a QA: "the count
// test is removed WITH the last literal"): the production source spells no subject now. What they pinned lives in
// `nats_registry_sealer_tests` (the registry builders against the strings the old code spelled, the golden messages' own subjects) and
// in `nats_wire_qa_tests::qa_every_family_of_a_vezha_literal_in_the_production_source_is_in_the_registry_or_is_not_a_subject` (no
// literal of a registry family in any production file, every kind reached through `nats_calls.rs`).

/// The subjects the production code spelled before O1b, as the golden strings of the wire: each builder of the registry makes the
/// string the removed formats made (the table is the census of `## VEZHA-36 O1a QA and TL review`: 3 / 2 / 1 / 2 / 2 / 9 formats).
#[test]
fn the_registry_builds_the_strings_the_removed_inline_formats_spelled() {
    use vezha_application::Subjects;
    let server: uuid::Uuid = SERVER.parse().expect("a uuid");
    assert_eq!(
        Subjects::cmd(server).as_str(),
        format!("vezha.cmd.{server}")
    );
    assert_eq!(
        Subjects::config(server).as_str(),
        format!("vezha.config.{server}")
    );
    assert_eq!(
        Subjects::tunnel_to_agent_all(server).as_str(),
        format!("vezha.tunnel.{server}.>")
    );
    assert_eq!(
        Subjects::tunnel_out(SESSION, "terminal", server)
            .unwrap()
            .as_str(),
        format!("vezha.tunnel-out.{SESSION}.terminal.{server}")
    );
    assert_eq!(
        Subjects::tunnel_out_session(SESSION).unwrap().as_str(),
        format!("vezha.tunnel-out.{SESSION}.>")
    );
    for kind in [
        "start-terminal",
        "stop-terminal",
        "terminal-data",
        "terminal-resize",
        "vnc",
        "start-vnc",
        "stop-vnc",
        "start-docker-exec",
        "stop-docker-exec",
    ] {
        assert_eq!(
            Subjects::tunnel_to_agent(server, SESSION, kind)
                .unwrap()
                .as_str(),
            format!("vezha.tunnel.{server}.to-agent.{SESSION}.{kind}")
        );
    }
    assert_eq!(
        Subjects::telemetry_accepted().as_str(),
        "vezha.telemetry.accepted"
    );
    assert_eq!(
        Subjects::alert_rules_changed().as_str(),
        "vezha.alert_rules.changed"
    );
    assert_eq!(
        Subjects::presence().as_str(),
        "vezha.alert-evaluator.presence"
    );
    assert_eq!(
        Subjects::incident_started().as_str(),
        "vezha.incident.started"
    );
    assert_eq!(
        Subjects::incident_resolved().as_str(),
        "vezha.incident.resolved"
    );
    assert_eq!(
        Subjects::notification_request().as_str(),
        "vezha.notification.request"
    );
    assert_eq!(
        Subjects::tunnel_mode(SESSION, server).unwrap().as_str(),
        format!("vezha.tunnel-mode.{SESSION}.{SERVER}")
    );
    assert_eq!(
        Subjects::tunnel_mode_session(SESSION).unwrap().as_str(),
        format!("vezha.tunnel-mode.{SESSION}.>")
    );
}
