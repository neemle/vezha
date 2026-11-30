//! VEZHA-36 O1a QA (independent reviewer): the NATS wire, re-derived without the developer's golden table.
//!
//! * The six messages below were computed by a Python script of the QA written from the module doc of `nats_auth` ALONE (the
//!   envelope layout and the two MAC inputs), with a key of 70 bytes (longer than the 64-byte HMAC block, so the key is hashed
//!   first), a timestamp, a nonce, servers and sessions that appear nowhere in the developer's table, a payload with multi-byte
//!   UTF-8, one of 300 bytes, the fire-and-forget command (no reply subject) and the old-style `tunnel-out` subject (no owner).
//!   Only the 60-byte header of each (`VZN1`, timestamp, nonce, MAC) is stored: the payload of each message is rebuilt here, so
//!   the stored MAC still covers it.
//! * `AuthSealer` cannot be given a clock and a random source, so its bytes are checked the other way round: the envelope it
//!   makes is parsed (timestamp, nonce, tag) and the tag is recomputed here with an independent HMAC of the doc's MAC input; and
//!   the timestamps are non-decreasing and the nonces distinct over a thousand seals.
//! * The families of the `"vezha.` literals of the production source are listed and compared with the registry: a new family in
//!   the backend that the registry does not know is a red test.

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use vezha_application::{Sealer, Subject, SubjectKind, Subjects};

use crate::nats_auth::adapter_sealer::AuthSealer;
use crate::nats_auth::{ENVELOPE_OVERHEAD, NatsAuth, open_reply_with, seal_reply_with};

const QTS: u64 = 1_732_000_123_456;
const S2: &str = "0f0e0d0c-0b0a-4908-8706-050403020100";
const SES2: &str = "c0ffee00-1111-4222-8333-444455556666";
const INBOX: &str = "_INBOX.QAQAQAQAQAQAQAQAQAQAQA";

fn qkey() -> Vec<u8> {
    (0..70u32).map(|i| ((i * 7 + 3) & 0xff) as u8).collect()
}

fn qnonce() -> [u8; 16] {
    core::array::from_fn(|i| ((0xf0i32 - 3 * i as i32) & 0xff) as u8)
}

fn big() -> Vec<u8> {
    (0..300u32).map(|i| ((i * 31 + 7) & 0xff) as u8).collect()
}

/// (name, subject, reply, payload, the 60-byte header hex computed by the QA script)
type GoldenCase = (
    &'static str,
    String,
    Option<&'static str>,
    Vec<u8>,
    &'static str,
);

fn golden() -> Vec<GoldenCase> {
    vec![
        (
            "fire-and-forget command (upgrade): no reply subject, first domain tag",
            format!("vezha.cmd.{S2}"),
            None,
            br#"{"command_type":19,"params":{"version":"1.2.3"}}"#.to_vec(),
            "565a4e310000019343408a40f0edeae7e4e1dedbd8d5d2cfccc9c6c3aa5516ba1e4cdbd4f7b7108b2cbd004131eafa30256a443f6bb7b7f473eaadc2",
        ),
        (
            "command with its inbox: second domain tag, UTF-8 payload",
            format!("vezha.cmd.{S2}"),
            Some(INBOX),
            "{\"command_type\":7,\"params\":{\"k\":\"v\u{e9}\u{4e2d}\"}}"
                .as_bytes()
                .to_vec(),
            "565a4e310000019343408a40f0edeae7e4e1dedbd8d5d2cfccc9c6c39ccf4944817f4e64cfd82f1e957d0db6a11cb2be62184f6f643171397ee83573",
        ),
        (
            "the reply to it: sealed for the inbox subject, 300-byte payload",
            INBOX.to_string(),
            None,
            big(),
            "565a4e310000019343408a40f0edeae7e4e1dedbd8d5d2cfccc9c6c30f4a819202e52a5f9ead9930c038d0da787498cc89e49a5e5c82f87c4da64d77",
        ),
        (
            "tunnel start (empty payload)",
            format!("vezha.tunnel.{S2}.to-agent.{SES2}.start-vnc"),
            None,
            Vec::new(),
            "565a4e310000019343408a40f0edeae7e4e1dedbd8d5d2cfccc9c6c39008b2a2a39d6a10d53e506218ddb04ba3a08ca336c5f7115c1a7f6eb840654e",
        ),
        (
            "old-style tunnel-out closed marker (no owner token)",
            format!("vezha.tunnel-out.{SES2}.closed"),
            None,
            Vec::new(),
            "565a4e310000019343408a40f0edeae7e4e1dedbd8d5d2cfccc9c6c32701e1edea0367ef17b2468ab336678780b9db03e1124c93f4c5eced2d93d5cf",
        ),
        (
            "input mode byte",
            format!("vezha.tunnel-mode.{SES2}.{S2}"),
            None,
            vec![1],
            "565a4e310000019343408a40f0edeae7e4e1dedbd8d5d2cfccc9c6c32e7815785a314ab34fd32b8b0c1df4444490b58544ac25e4aaa9800b92974db3",
        ),
    ]
}

#[test]
fn qa_six_messages_computed_by_the_qa_script_are_what_the_envelope_code_makes() {
    let auth = NatsAuth::new(qkey());
    for (name, subject, reply, payload, header) in golden() {
        let made = auth.sign_at_reply(&subject, reply, &payload, QTS, qnonce());
        assert_eq!(
            hex::encode(&made[..60]),
            header,
            "{name}: the 60-byte header"
        );
        assert_eq!(
            &made[60..],
            payload.as_slice(),
            "{name}: the payload follows"
        );
        assert_eq!(made.len(), ENVELOPE_OVERHEAD + payload.len(), "{name}");
        // and the receiving side opens the QA's bytes (fresh memory each time, the clock at the timestamp)
        let wire = made;
        let fresh = NatsAuth::new(qkey());
        assert_eq!(
            fresh.verify_at_reply(&subject, reply, &wire, QTS),
            Ok(payload.as_slice()),
            "{name}"
        );
    }
}

/// The MAC input of the module doc, written once more here, independently of `NatsAuth::mac`.
fn independent_tag(
    key: &[u8],
    subject: &str,
    reply: Option<&str>,
    ts: u64,
    nonce: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(if reply.is_some() {
        b"vezha-nats-v1r\0".as_slice()
    } else {
        b"vezha-nats-v1\0".as_slice()
    });
    mac.update(&(subject.len() as u32).to_be_bytes());
    mac.update(subject.as_bytes());
    if let Some(reply) = reply {
        mac.update(&(reply.len() as u32).to_be_bytes());
        mac.update(reply.as_bytes());
    }
    mac.update(&ts.to_be_bytes());
    mac.update(nonce);
    mac.update(payload);
    mac.finalize().into_bytes().to_vec()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[test]
fn qa_the_auth_sealer_makes_the_envelope_of_the_doc_for_every_sealed_shape() {
    let sealer = AuthSealer::with_auth(Some(Arc::new(NatsAuth::new(qkey()))));
    let mut last_ts = 0u64;
    let mut nonces = BTreeSet::new();
    for (name, subject, reply, payload, _) in golden() {
        // 1000 seals of each shape: the timestamps never go down, never run ahead of the clock, the nonces never repeat
        for round in 0..1000 {
            let before = now_ms();
            let wire = sealer.seal(
                &Subject::new(subject.as_str()).unwrap(),
                reply.map(|r| Subject::new(r).unwrap()).as_ref(),
                Bytes::from(payload.clone()),
            );
            let after = now_ms();
            assert_eq!(&wire[..4], b"VZN1", "{name}");
            assert_eq!(wire.len(), ENVELOPE_OVERHEAD + payload.len(), "{name}");
            let ts = u64::from_be_bytes(wire[4..12].try_into().unwrap());
            let nonce = &wire[12..28];
            let tag = &wire[28..60];
            assert!(
                ts >= last_ts,
                "{name} round {round}: the timestamp went down ({ts} < {last_ts})"
            );
            last_ts = ts;
            assert!(
                ts >= before.saturating_sub(1) && ts <= after + 1,
                "{name}: the timestamp is the wall clock ({ts} vs {before}..{after})"
            );
            assert!(
                nonces.insert(nonce.to_vec()),
                "{name} round {round}: a nonce repeated"
            );
            if round % 250 == 0 {
                assert_eq!(
                    tag,
                    independent_tag(&qkey(), &subject, reply, ts, nonce, &payload).as_slice(),
                    "{name}: the MAC of the sealer's own bytes is the MAC of the module doc"
                );
            }
        }
    }
    assert_eq!(nonces.len(), 6000);
}

#[test]
fn qa_what_the_call_sites_seal_the_sealer_opens_and_the_other_way_round_once_only() {
    let auth = Arc::new(NatsAuth::new(qkey()));
    let sealer = AuthSealer::with_auth(Some(auth.clone()));
    let cmd = Subject::new(format!("vezha.cmd.{S2}")).unwrap();
    let inbox = Subject::new(INBOX).unwrap();
    // sealed by the code of the call sites (`publish_with_reply` / `seal_with`), opened by the sealer
    let wire = Bytes::from(
        seal_reply_with(Some(&auth), cmd.as_str(), Some(INBOX), b"{}".to_vec()).to_vec(),
    );
    assert_eq!(
        sealer.open(&cmd, Some(&inbox), wire.clone()).as_deref(),
        Some(&b"{}"[..])
    );
    // a second delivery of the same bytes is a replay, as it is for the old code
    assert_eq!(sealer.open(&cmd, Some(&inbox), wire), None, "a replay");
    // sealed by the sealer, opened by the code of the call sites (`open_reply_with`), on ANOTHER receiver (a fresh memory)
    let receiver = NatsAuth::new(qkey());
    let wire = sealer.seal(&cmd, Some(&inbox), Bytes::from_static(b"{\"a\":1}"));
    assert_eq!(
        open_reply_with(Some(&receiver), cmd.as_str(), Some(INBOX), &wire),
        Some(&b"{\"a\":1}"[..])
    );
    // the reply a responder seals for the inbox (`seal_with(auth, reply_to, ..)`, no reply of its own) opens through the sealer
    let answer = Bytes::from(
        crate::nats_auth::seal_with(Some(&auth), INBOX, b"{\"success\":true}".to_vec()).to_vec(),
    );
    assert_eq!(
        sealer.open(&inbox, None, answer).as_deref(),
        Some(&b"{\"success\":true}"[..])
    );
}

/// The `[[ignore]]` of the arch gate makes `subjects/registry.rs` a blanket (no `infra-literal-nats` finding is ever raised inside it):
/// the families it spells in CODE lines are exactly the families of the kinds, so a new family there needs a `SubjectKind`, a seal
/// decision and a test. (The application crate cannot read its own source: `check-application-deps.sh` refuses `include_str!`.)
#[test]
fn qa_the_registry_file_spells_exactly_the_families_of_its_kinds() {
    let source = include_str!("../../vezha-application/src/subjects/registry.rs");
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let spelled = families_in(&code);
    let id = uuid::Uuid::nil();
    let of_kinds: BTreeSet<String> = [
        Subjects::cmd(id),
        Subjects::config(id),
        Subjects::tunnel_to_agent(id, "s", "k").unwrap(),
        Subjects::tunnel_out("s", "k", id).unwrap(),
        Subjects::tunnel_mode("s", id).unwrap(),
        Subjects::telemetry_accepted(),
        Subjects::alert_rules_changed(),
        Subjects::presence(),
        Subjects::incident_started(),
        Subjects::incident_resolved(),
        Subjects::notification_request(),
    ]
    .iter()
    .map(|s| s.as_str().split('.').nth(1).unwrap().to_string())
    .collect();
    assert_eq!(
        spelled, of_kinds,
        "registry.rs spells a family that no SubjectKind has (or a kind has no literal): the arch gate does not look inside this \
         file (the [[ignore]] is a blanket), so a new family needs a SubjectKind, a seal decision and a golden test HERE"
    );
}

/// Every text that follows a `"vezha.` in the production source, up to the end of its first token.
fn families_in(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = text;
    while let Some(at) = rest.find("\"vezha.") {
        let after = &rest[at + "\"vezha.".len()..];
        let family: String = after
            .chars()
            .take_while(|c| !matches!(c, '.' | '"' | '{' | ' ' | '\\'))
            .collect();
        found.insert(family);
        rest = after;
    }
    found
}

#[test]
fn qa_every_family_of_a_vezha_literal_in_the_production_source_is_in_the_registry_or_is_not_a_subject()
 {
    let mut text = String::new();
    text.push_str(crate::source_corpus::MAIN);
    text.push_str(crate::source_corpus::GRPC_MODES_PRODUCTION);
    for file in [
        // (`alert_pipeline.rs` is the TEST harness of the evaluator's pipeline: it names the telemetry subject for its stub)
        include_str!("alert_eval.rs"),
        include_str!("alert_window/presence_watch.rs"),
        include_str!("notify.rs"),
        include_str!("terminal_audit_mode.rs"),
        include_str!("nats_calls.rs"),
        include_str!("bootstrap/bus.rs"),
    ] {
        text.push_str(file);
    }
    let found = families_in(&text);
    // the families the registry knows: the first token after `vezha.` of each kind's own subject
    let id = uuid::Uuid::nil();
    let known: BTreeSet<String> = [
        Subjects::cmd(id),
        Subjects::config(id),
        Subjects::tunnel_to_agent(id, "s", "k").unwrap(),
        Subjects::tunnel_out("s", "k", id).unwrap(),
        Subjects::tunnel_mode("s", id).unwrap(),
        Subjects::telemetry_accepted(),
        Subjects::alert_rules_changed(),
        Subjects::presence(),
        Subjects::incident_started(),
        Subjects::incident_resolved(),
        Subjects::notification_request(),
    ]
    .iter()
    .map(|s| s.as_str().split('.').nth(1).unwrap().to_string())
    .collect();
    assert_eq!(
        known.len(),
        10,
        "ten families, eleven kinds (incident has two)"
    );
    // not NATS subjects: the service-mode names of `ServiceMode::parse_mode_name` and the protobuf package of `include_proto!`. (F10 of
    // the O1b QA: a `"metrics"` entry stood here for the names of the database advisory locks of the metrics maintenance,
    // `vezha.metrics.partitions` / `.rollup` / `.retention.<parent>`; those files are NOT in the corpus above, so the entry was dead, and a
    // dead entry would have hidden a future `vezha.metrics.*` NATS subject spelled in a file that IS in the corpus.)
    let not_subjects: BTreeSet<String> = [
        "businessapi",
        "enrollment",
        "ingress",
        "liveview",
        "alertevaluator",
        "notifications",
        "auditexport",
        "dbmigrator",
        "v1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let unknown: Vec<&String> = found
        .iter()
        .filter(|f| !known.contains(*f) && !not_subjects.contains(*f))
        .collect();
    assert!(
        unknown.is_empty(),
        "a `\"vezha.<family>` literal the registry does not know (add a builder, a seal decision and a golden test): {unknown:?}; found {found:?}"
    );
    // VEZHA-36 O1b (A2): NO file of the production source spells a family of the registry any more: the registry is the one place
    // (`subjects/registry.rs`, the arch rule `infra-literal-nats` says the same for the layers; this is the census over the whole
    // backend, the arch gate reads only the files it maps)
    let spelled: Vec<&String> = found.iter().filter(|f| known.contains(*f)).collect();
    assert!(
        spelled.is_empty(),
        "a production file spells a subject family of the registry (build it with `vezha_application::Subjects` in `nats_calls.rs`): {spelled:?}"
    );
    // and the callers: every kind of the registry is reached through a builder of `nats_calls.rs` (a kind nobody publishes or
    // subscribes to any more is noticed: its seal decision is dead)
    let callers = include_str!("nats_calls.rs");
    for builder in [
        "Subjects::cmd(",
        "Subjects::config(",
        "Subjects::tunnel_to_agent(",
        "Subjects::tunnel_to_agent_all(",
        "Subjects::tunnel_out(",
        "Subjects::tunnel_out_session(",
        "Subjects::tunnel_mode(",
        "Subjects::tunnel_mode_session(",
        "Subjects::telemetry_accepted(",
        "Subjects::alert_rules_changed(",
        "Subjects::presence(",
        "Subjects::incident_started(",
        "Subjects::incident_resolved(",
        "Subjects::notification_request(",
    ] {
        assert!(
            callers.contains(builder),
            "nats_calls.rs never calls {builder}"
        );
    }
    // the kinds list and the families agree in number
    assert_eq!(SubjectKind::ALL.len(), 11);
}
