//! What an UNAUTHENTICATED agent stream is told when its first message is not a clean Hello, and
//! when its Hello does not prove an identity (VEZHA-176).
//!
//! Two leaks are closed here:
//!
//! * an undecodable first message used to be answered with the nested `Debug` text of the tonic
//!   status (the decoder's own words, the size it found, the limit, `details`, `metadata`): now
//!   one fixed text with a stable code (`0x000C0007`), the cause in the server log without any
//!   value the peer chose;
//! * the identity check of the Hello answered `SERVER_NOT_FOUND` with a different text for an
//!   unknown id and for a wrong proof, so a peer could ask "does this server exist?": now one
//!   Welcome (reason and text) for every way of not proving an identity, taking about the same
//!   time (the proof is computed against a fixed dummy key when the id is unknown).
//!
//! This module is a child of `grpc_modes` so that it can reach the identity check itself. The
//! wire tests of the first message need no database (the message is read before the first
//! query); the wire tests of the identity refusals need one and are in `grpc_ingress_tests`.

use super::*;
use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;
use crate::fake_agent::{Ingress, OpenStream, default_hello};
use crate::http_harness::TestApp;

/// The real ingress server over a pool whose database answers every query with an error: the
/// first message is read before the first query, so a first message that cannot be read never
/// reaches the database either way. The endpoint is kept alive by the returned value.
async fn ingress_without_a_database() -> (FaultyPostgres, TestApp, Ingress) {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha176").await.unwrap();
    let app = TestApp::in_memory().await;
    let mut state = (*app.state).clone();
    state.business_db = Some(pool);
    let ingress = Ingress::start(&state).await;
    (fake, app, ingress)
}

/// The only text an agent may be told about a first message that could not be read.
const FIXED_DECODE: &str = "[0x000C0007] failed to read first message";

/// Fragments of the decoder's and of tonic's own words, and of the `Debug` of a status; none may
/// reach an unauthenticated caller.
const DECODER_WORDS: &[&str] = &[
    "status:",
    "code:",
    "Internal error",
    "message:",
    "details",
    "metadata",
    "MetadataMap",
    "headers",
    "Protobuf",
    "protobuf",
    "decode",
    "wire type",
    "underflow",
    "limit",
    "too large",
    "found",
    "AgentToServer",
    "OutOfRange",
    "{",
    "}",
];

fn encode(payload: Option<grpc::agent_to_server::Payload>) -> Vec<u8> {
    prost::Message::encode_to_vec(&grpc::AgentToServer { payload })
}

/// First messages that cannot be read as an `AgentToServer`, of several shapes.
fn undecodable_shapes() -> Vec<(&'static str, Vec<u8>)> {
    let hello = encode(Some(grpc::agent_to_server::Payload::Hello(default_hello(
        Uuid::new_v4(),
    ))));
    let mut truncated = hello;
    truncated.truncate(truncated.len() / 2);
    let mut oversized_hello = default_hello(Uuid::new_v4());
    oversized_hello.agent_version = "x".repeat(5 * 1024 * 1024);
    vec![
        (
            "garbage (an invalid wire type)",
            vec![0xff, 0xff, 0xff, 0xff, 0x0f],
        ),
        ("a truncated hello", truncated),
        (
            "a length prefix larger than the message",
            vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x01],
        ),
        (
            "the Welcome of a server sent as the first message (the wrong type)",
            prost::Message::encode_to_vec(&grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Welcome(grpc::Welcome {
                    admission: 1,
                    rejection_message: "peer-chosen text".to_string(),
                    ..Default::default()
                })),
            }),
        ),
        (
            "a hello over the 4 MiB decode limit",
            encode(Some(grpc::agent_to_server::Payload::Hello(oversized_hello))),
        ),
        (
            "ascii text",
            b"GET / HTTP/1.1\r\nHost: backend\r\n\r\n".to_vec(),
        ),
    ]
}

async fn first_message_status(ingress: &Ingress, first: Vec<u8>) -> Result<Status, String> {
    match OpenStream::start_closed(ingress.channel().await, Some(first), &[]).await {
        Err(status) => Ok(status),
        Ok(_) => Err("the stream was opened".to_string()),
    }
}

/// Every first message that cannot be decoded gets the SAME status: code, text, no details. The
/// shapes are the ones an unauthenticated peer can send; the text names none of them.
#[tokio::test]
async fn an_undecodable_first_message_gets_one_fixed_text_and_nothing_of_the_decoder() {
    let (_fake, _app, ingress) = ingress_without_a_database().await;
    let mut statuses: Vec<(&str, Status)> = Vec::new();
    for (label, bytes) in undecodable_shapes() {
        let status = first_message_status(&ingress, bytes)
            .await
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        statuses.push((label, status));
    }
    for (label, status) in &statuses {
        assert_eq!(status.code(), Code::Internal, "{label}: the gRPC code");
        assert_eq!(status.message(), FIXED_DECODE, "{label}: the text, exactly");
        assert!(
            status.details().is_empty(),
            "{label}: no details: {:?}",
            status.details()
        );
        for word in DECODER_WORDS {
            assert!(
                !status.message().contains(word),
                "{label}: `{word}` reached the peer in {:?}",
                status.message()
            );
        }
        // a value of the build or of the peer is the other thing it must never be told
        for number in ["5242975", "4194304", "peer-chosen"] {
            assert!(
                !status.message().contains(number),
                "{label}: `{number}` reached the peer in {status:?}"
            );
        }
    }
}

/// The cause is what the operator has instead. It names the stage and the gRPC code of the
/// failure, and carries nothing the peer sent: a marker inside an undecodable message must not
/// appear in the log, whatever the decoder says about it.
#[tokio::test]
async fn the_cause_of_an_undecodable_message_is_logged_without_the_bytes_of_the_peer() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let (_fake, _app, ingress) = ingress_without_a_database().await;
    // a field header, a length of 80 bytes and 25 bytes of a marker: cut off inside the field
    let mut bytes = vec![0x0a, 80];
    bytes.extend_from_slice(b"PEERBYTES-8f2c61d4-marker");
    let status = first_message_status(&ingress, bytes)
        .await
        .expect("the stream is refused");
    assert_eq!(status.message(), FIXED_DECODE);

    let text = log.text();
    let ours: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("the first message could not be read"))
        .collect();
    assert!(
        !ours.is_empty(),
        "the cause of the refusal is in the log (an operator has nothing else): {text}"
    );
    for line in &ours {
        assert!(line.contains("WARN"), "an operator-visible level: {line}");
        assert!(
            line.contains("grpc_code="),
            "the gRPC code of the cause: {line}"
        );
    }
    assert!(
        !text.contains("PEERBYTES"),
        "a value the peer sent is in the log"
    );
    for word in ["underflow", "wire type", "Protobuf", "MetadataMap"] {
        assert!(
            !ours.iter().any(|line| line.contains(word)),
            "the decoder's own words `{word}` in the log: {ours:?}"
        );
    }
}

/// The unary Enrollment methods are decoded by tonic BEFORE any handler: the status of a request
/// that cannot be read used to carry tonic's words (`failed to decode Protobuf message:
/// JoinWithOtpRequest.otp: invalid string value ...`, `decoded message length too large: found N
/// bytes, the limit is: 4194304 bytes`). Now one fixed text, the gRPC code kept (VEZHA-176 QA).
#[tokio::test]
async fn an_unreadable_enrolment_request_gets_one_fixed_text_and_nothing_of_the_decoder() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha176").await.unwrap();
    let app = TestApp::in_memory().await;
    let enrollment = crate::fake_agent::Enrollment::start_with_pool(&app.state, pool).await;
    let client = enrollment.client().await;
    for path in [
        "/vezha.v1.Enrollment/JoinWithOtp",
        "/vezha.v1.Enrollment/ReconnectWithOtp",
        "/vezha.v1.Enrollment/MintCert",
    ] {
        for (label, bytes, code) in [
            (
                "an invalid wire type",
                vec![0xff, 0xff, 0xff, 0xff, 0x0f],
                Code::Internal,
            ),
            (
                "a string field that is not UTF-8",
                vec![0x0a, 0x04, 0xc3, 0x28, 0xa0, 0xa1],
                Code::Internal,
            ),
            ("a field cut off", vec![0x0a, 80, b'Q'], Code::Internal),
            (
                "over the 4 MiB limit",
                vec![0x0a; 5 * 1024 * 1024],
                Code::OutOfRange,
            ),
        ] {
            let status = client.raw(path, bytes).await.expect_err("not a request");
            assert_eq!(status.code(), code, "{path} {label}: {status:?}");
            assert_eq!(
                status.message(),
                "[0x000C0017] request could not be read",
                "{path} {label}"
            );
            for word in DECODER_WORDS {
                assert!(
                    !status.message().contains(word),
                    "{path} {label}: `{word}` in {status:?}"
                );
            }
        }
    }
}

// ---- the identity check of the hello -----------------------------------------------------------

const GRPC_MODES_SOURCE: &str = include_str!("../grpc_modes.rs");

const KEY: &[u8] = b"a-secret-the-server-has-recorded";

/// A hello of `server` signed with `key` at `ts` (the same HMAC the agent computes).
fn signed(server: Uuid, key: &[u8], ts: i64) -> grpc::Hello {
    use hmac::{Hmac, Mac};
    let mut hello = default_hello(server);
    hello.identity_nonce_hex = "00112233445566778899aabbccddeeff".to_string();
    hello.identity_timestamp = ts;
    let payload = format!(
        "identity_v1|{server}|{}|{}|{ts}",
        hello.session_id, hello.identity_nonce_hex
    );
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
    mac.update(payload.as_bytes());
    hello.identity_hmac_hex = hex::encode(mac.finalize().into_bytes());
    hello
}

const NOW: i64 = 1_800_000_000;

/// VEZHA-159 TL: the cap on the fields the proof's MAC runs over. What a real agent sends (a UUID
/// session id, 32 hex characters of nonce, 64 of HMAC) is far below it; a field over it makes the
/// hello unprovable (refused with the one uniform answer) before any MAC is computed, for a known
/// and for an unknown id alike (the check sits before `check_identity_proof` and does not look at
/// `known`).
#[test]
fn the_cap_on_the_identity_fields_leaves_every_real_agent_far_below_it() {
    let agent = signed(Uuid::new_v4(), KEY, NOW);
    assert_eq!(agent.identity_nonce_hex.len(), 32);
    assert_eq!(agent.identity_hmac_hex.len(), 64);
    assert!(agent.session_id.len() <= 36, "{}", agent.session_id);
    assert!(!identity_fields_too_long(&agent));
    const _: () = assert!(IDENTITY_FIELD_MAX_BYTES >= 4 * 64, "a wide margin");

    type Field = fn(&mut grpc::Hello) -> &mut String;
    let fields: [(&str, Field); 3] = [
        ("session_id", |h| &mut h.session_id),
        ("identity_nonce_hex", |h| &mut h.identity_nonce_hex),
        ("identity_hmac_hex", |h| &mut h.identity_hmac_hex),
    ];
    for (name, field) in fields {
        let mut hello = agent.clone();
        *field(&mut hello) = "x".repeat(IDENTITY_FIELD_MAX_BYTES);
        assert!(!identity_fields_too_long(&hello), "{name} at the cap");
        *field(&mut hello) = "x".repeat(IDENTITY_FIELD_MAX_BYTES + 1);
        assert!(identity_fields_too_long(&hello), "{name} over the cap");
    }

    // the order in the source: after the lookup of the key, before the MAC, not under `known`
    let body = GRPC_MODES_SOURCE
        .split("async fn verify_hello_identity(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("verify_hello_identity");
    let cap = body
        .find("identity_fields_too_long(hello)")
        .expect("the cap");
    let check = body.find("check_identity_proof(").expect("the check");
    assert!(cap < check, "the cap comes before the MAC: {body}");
    assert!(
        body.contains("\n    if identity_fields_too_long(hello) {"),
        "the cap is at the top level of the function, not inside a branch on whether the server \
         exists"
    );
}

/// Each way of not proving an identity has its own cause (for the log), in the order of the
/// checks; a good proof passes. Nothing here is on the wire.
#[test]
fn the_check_reports_the_first_cause_and_accepts_a_good_proof() {
    let server = Uuid::new_v4();
    let good = signed(server, KEY, NOW);
    assert_eq!(check_identity_proof(KEY, true, server, &good, NOW), Ok(()));
    assert_eq!(
        check_identity_proof(KEY, true, server, &signed(server, KEY, NOW - 115), NOW),
        Ok(()),
        "inside the window"
    );

    let mut no_fields = good.clone();
    no_fields.identity_hmac_hex.clear();
    no_fields.identity_nonce_hex.clear();
    no_fields.identity_timestamp = 0;
    let mut zero_ts = signed(server, KEY, 0);
    zero_ts.identity_timestamp = 0;
    let mut not_hex = good.clone();
    not_hex.identity_hmac_hex = "zz".repeat(32);
    let mut changed = good.clone();
    changed.session_id = "another-session".to_string();
    let mut short = good.clone();
    short.identity_hmac_hex.truncate(32);

    for (label, hello, known, expected) in [
        (
            "unknown id, a proof that would be valid for the dummy key",
            signed(server, &UNKNOWN_SERVER_PROOF_KEY, NOW),
            false,
            IdentityCause::UnknownServer,
        ),
        (
            "unknown id, no proof",
            no_fields.clone(),
            false,
            IdentityCause::UnknownServer,
        ),
        (
            "no proof fields",
            no_fields,
            true,
            IdentityCause::ProofMissing,
        ),
        ("timestamp 0", zero_ts, true, IdentityCause::ProofMissing),
        (
            "stale",
            signed(server, KEY, NOW - 121),
            true,
            IdentityCause::TimestampOutsideWindow,
        ),
        (
            "future",
            signed(server, KEY, NOW + 121),
            true,
            IdentityCause::TimestampOutsideWindow,
        ),
        (
            "the low end of the integer range (no overflow)",
            signed(server, KEY, i64::MIN),
            true,
            IdentityCause::TimestampOutsideWindow,
        ),
        (
            "the high end of the integer range",
            signed(server, KEY, i64::MAX),
            true,
            IdentityCause::TimestampOutsideWindow,
        ),
        ("not hex", not_hex, true, IdentityCause::ProofNotHex),
        (
            "session id changed",
            changed,
            true,
            IdentityCause::ProofMismatch,
        ),
        ("truncated", short, true, IdentityCause::ProofMismatch),
        (
            "another secret",
            signed(server, b"another-secret-another-secret!!!", NOW),
            true,
            IdentityCause::ProofMismatch,
        ),
    ] {
        assert_eq!(
            check_identity_proof(
                if known {
                    KEY
                } else {
                    &UNKNOWN_SERVER_PROOF_KEY
                },
                known,
                server,
                &hello,
                NOW
            ),
            Err(expected),
            "{label}"
        );
    }
    // the proof of a hello for a server that does not exist is never accepted, whoever signed it
    assert!(
        check_identity_proof(
            &UNKNOWN_SERVER_PROOF_KEY,
            false,
            server,
            &signed(server, &UNKNOWN_SERVER_PROOF_KEY, NOW),
            NOW
        )
        .is_err()
    );
}

/// The ONE wire answer: reason, text, and nothing else of a Welcome.
#[test]
fn the_uniform_refusal_is_one_reason_and_one_text() {
    let welcome = identity_refusal();
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Rejected as i32);
    assert_eq!(
        welcome.rejection_reason,
        grpc::RejectionReason::InvalidCert as i32,
        "not SERVER_NOT_FOUND: that reason says 'no such server'"
    );
    assert_eq!(welcome.rejection_message, IDENTITY_REFUSAL_TEXT);
    assert!(IDENTITY_REFUSAL_TEXT.starts_with("[0x000C0016] "));
    assert!(IDENTITY_REFUSAL_TEXT.contains("re-enrol"), "the way out");
    assert_eq!(
        welcome,
        grpc::Welcome {
            admission: grpc::AdmissionStatus::Rejected as i32,
            rejection_reason: grpc::RejectionReason::InvalidCert as i32,
            rejection_message: IDENTITY_REFUSAL_TEXT.to_string(),
            ..Default::default()
        },
        "nothing but the reason and the text"
    );
}

/// Structure, not time: the branches that fail must spend the same work. `check_identity_proof`
/// has no early exit before the HMAC and the comparison (a `return` or `?` would let a branch skip
/// them), compares with `constant_time_eq`, and the id lookup is ONE query shared by the existing
/// and the unknown case (a second query only for the existing ones would be the larger difference).
#[test]
fn the_identity_check_spends_the_same_work_on_every_branch() {
    let function_body = |signature: &str| {
        let start = GRPC_MODES_SOURCE
            .find(signature)
            .unwrap_or_else(|| panic!("{signature} exists"));
        let end = GRPC_MODES_SOURCE[start..]
            .find("\n}\n")
            .expect("the function ends")
            + start;
        &GRPC_MODES_SOURCE[start..end]
    };
    let body = function_body("fn check_identity_proof(");
    assert!(
        !body.contains("return") && !body.contains("?;") && !body.contains(".await"),
        "no early exit in the check: {body}"
    );
    let hmac = body
        .find("identity_mac(key,")
        .expect("the HMAC is computed, under the key the caller chose");
    let compare = body
        .find("identity_compare(")
        .expect("the comparison is made");
    let verdict = body.find("if !known").expect("the verdict");
    assert!(
        hmac < compare && compare < verdict,
        "the HMAC and the comparison are computed BEFORE the verdict that names the cause: {body}"
    );
    assert!(
        !body.contains("verify_slice"),
        "the comparison is the one `constant_time_eq` of the crate: {body}"
    );
    assert!(
        function_body("fn identity_compare(").contains("crate::constant_time_eq("),
        "the comparison is constant_time_eq"
    );
    assert!(
        !function_body("fn identity_mac(").contains("verify_slice"),
        "the MAC is computed, not verified with a variable-time compare"
    );

    // the lookup: one query, the same for an id that exists and one that does not, and the dummy
    // key for the one that does not
    let body = function_body("async fn verify_hello_identity(");
    assert_eq!(body.matches("query_opt(").count(), 1, "{body}");
    assert!(
        body.contains("UNKNOWN_SERVER_PROOF_KEY"),
        "an unknown id is checked against the dummy key: {body}"
    );
    let body = function_body("async fn resolve_admission(");
    assert!(
        !body.contains("server_exists("),
        "an extra existence query for every hello is what made an unknown id faster: {body}"
    );
    assert!(
        !body.contains("rejected_welcome(\"Server not found\")")
            && !body.contains("Identity proof required"),
        "the two texts that told the cases apart are gone: {body}"
    );
}

/// The exact guard (VEZHA-176 QA), by counting instead of reading the source: whichever way a
/// hello fails (or passes), `check_identity_proof` computes the proof's MAC exactly once, UNDER
/// THE KEY THE CALLER CHOSE (a real key: the secret, or the fixed dummy key for an unknown id,
/// never an empty one), and makes exactly one comparison. A branch that skips either (the planted
/// "HMAC skipped for an unknown server" the source scan did not see, because the call was still
/// in the function) shows as a zero.
#[test]
fn every_branch_of_the_identity_check_computes_one_mac_and_makes_one_comparison() {
    let server = Uuid::new_v4();
    let mut no_fields = signed(server, KEY, NOW);
    no_fields.identity_hmac_hex.clear();
    no_fields.identity_nonce_hex.clear();
    no_fields.identity_timestamp = 0;
    let mut not_hex = signed(server, KEY, NOW);
    not_hex.identity_hmac_hex = "zz".repeat(32);
    let mut empty_hex_only = signed(server, KEY, NOW);
    empty_hex_only.identity_hmac_hex.clear();
    let mut wrong = signed(server, KEY, NOW);
    wrong.identity_hmac_hex = hex::encode([7u8; 32]);
    let mut huge = signed(server, KEY, NOW);
    huge.identity_hmac_hex = "ab".repeat(1 << 16);
    huge.session_id = "s".repeat(1 << 16);
    let mut truncated = signed(server, KEY, NOW);
    truncated.identity_hmac_hex.truncate(10);
    for (label, key, known, hello) in [
        ("a good proof", KEY, true, signed(server, KEY, NOW)),
        ("a wrong proof", KEY, true, wrong.clone()),
        ("stale", KEY, true, signed(server, KEY, NOW - 3600)),
        ("future", KEY, true, signed(server, KEY, NOW + 3600)),
        ("i64::MIN", KEY, true, signed(server, KEY, i64::MIN)),
        ("i64::MAX", KEY, true, signed(server, KEY, i64::MAX)),
        ("no proof fields", KEY, true, no_fields.clone()),
        ("a proof that is not hex", KEY, true, not_hex.clone()),
        ("an empty proof only", KEY, true, empty_hex_only),
        ("a truncated proof", KEY, true, truncated),
        ("huge fields", KEY, true, huge.clone()),
        (
            "an unknown id, a wrong proof",
            &UNKNOWN_SERVER_PROOF_KEY[..],
            false,
            wrong,
        ),
        (
            "an unknown id, no proof fields",
            &UNKNOWN_SERVER_PROOF_KEY[..],
            false,
            no_fields,
        ),
        (
            "an unknown id, a proof that is not hex",
            &UNKNOWN_SERVER_PROOF_KEY[..],
            false,
            not_hex,
        ),
        (
            "an unknown id, huge fields",
            &UNKNOWN_SERVER_PROOF_KEY[..],
            false,
            huge,
        ),
        (
            "an unknown id, a proof signed with the dummy key",
            &UNKNOWN_SERVER_PROOF_KEY[..],
            false,
            signed(server, &UNKNOWN_SERVER_PROOF_KEY, NOW),
        ),
    ] {
        proof_work::take();
        let _ = check_identity_proof(key, known, server, &hello, NOW);
        let work = proof_work::take();
        assert_eq!(work.macs, 1, "{label}: the MAC is computed once: {work:?}");
        assert_eq!(work.compares, 1, "{label}: one comparison: {work:?}");
        assert_eq!(
            work.last_key, key,
            "{label}: the MAC is under the caller's key"
        );
        assert!(!work.last_key.is_empty(), "{label}: a real key");
    }
}

/// A smoke test of the timing of the CPU part of the branches (the database lookup is the same
/// query for all of them): the fastest of the interleaved rounds of each case, compared with the
/// wrong proof of an existing server. An unknown id, a stale proof and a wrong one must be
/// within 0.75x to 1.35x of each other (measured on a debug build, repeated and under load: 0.9 to
/// 1.1); a branch that skips the HMAC takes about half the time (0.50) and fails it. The
/// structural test next to it is the exact guard; this one is the smoke test of the claim.
#[test]
fn the_branches_of_the_identity_check_take_about_the_same_time() {
    use std::time::Instant;
    let server = Uuid::new_v4();
    let mut wrong = signed(server, KEY, NOW);
    wrong.identity_hmac_hex = hex::encode([7u8; 32]);
    let mut no_fields = wrong.clone();
    no_fields.identity_hmac_hex.clear();
    no_fields.identity_nonce_hex.clear();
    no_fields.identity_timestamp = 0;
    let mut not_hex = wrong.clone();
    not_hex.identity_hmac_hex = "zz".repeat(32);
    let cases: Vec<(&str, &[u8], bool, grpc::Hello)> = vec![
        ("wrong HMAC", KEY, true, wrong.clone()),
        (
            "unknown server",
            &UNKNOWN_SERVER_PROOF_KEY,
            false,
            wrong.clone(),
        ),
        ("stale", KEY, true, signed(server, KEY, NOW - 3600)),
        ("no proof fields", KEY, true, no_fields),
        ("HMAC not hex", KEY, true, not_hex),
    ];
    // the cases take turns inside every round, so a load that comes and goes is seen by all of
    // them; each keeps its fastest round. A machine under load (other test binaries, busy
    // loops) only makes rounds SLOWER and unevenly so: the fastest round of a case is the one
    // nobody preempted, so the test keeps taking rounds until the fastest ones of all the cases
    // sit inside their bands (at least 15 rounds, at most 400) and fails only when 400 rounds
    // never did. A branch that really does less work (the HMAC skipped: 0.50x) never gets
    // inside its band however many rounds are taken, so the cap costs nothing on a real defect.
    const MIN_ROUNDS: usize = 15;
    const MAX_ROUNDS: usize = 400;
    let band = |label: &str| {
        // the cases that carry a whole proof do the same work and are held to a narrow band; a
        // hello with no proof fields or a proof that is not hex has less to hash or to decode
        // (about two thirds of the time, microseconds in absolute terms), so its band is wider
        if matches!(label, "no proof fields" | "HMAC not hex") {
            (0.4, 2.0)
        } else {
            (0.75, 1.35)
        }
    };
    let mut best = vec![f64::MAX; cases.len()];
    let mut rounds = 0;
    let ratios = loop {
        rounds += 1;
        for (at, (_, key, known, hello)) in cases.iter().enumerate() {
            let begun = Instant::now();
            for _ in 0..500 {
                let _ = std::hint::black_box(check_identity_proof(
                    std::hint::black_box(key),
                    *known,
                    server,
                    std::hint::black_box(hello),
                    NOW,
                ));
            }
            best[at] = best[at].min(begun.elapsed().as_secs_f64());
        }
        let ratios: Vec<f64> = best.iter().map(|b| b / best[0]).collect();
        let inside = cases.iter().zip(&ratios).all(|((label, ..), ratio)| {
            let (low, high) = band(label);
            (low..=high).contains(ratio)
        });
        if (rounds >= MIN_ROUNDS && inside) || rounds >= MAX_ROUNDS {
            break ratios;
        }
    };
    for ((label, ..), ratio) in cases.iter().zip(&ratios) {
        eprintln!("identity check, `{label}`: {ratio:.2}x a wrong proof ({rounds} rounds)");
        let (low, high) = band(label);
        assert!(
            (low..=high).contains(ratio),
            "`{label}` takes {ratio:.2}x the time of a wrong proof (allowed {low} to {high}) after \
             {rounds} rounds: {best:?}"
        );
    }
}

/// The line of a hello for an id that is not a server is bounded (one per window, counting what
/// it held back), because a stranger can repeat it without knowing anything; the refusals of a
/// real server keep one line each (an operator reads from them which agent has the wrong secret or
/// clock). VEZHA-176 TL review, with the `LogGate` of VEZHA-213.
#[test]
fn the_log_line_of_an_unknown_id_is_throttled_and_the_lines_of_real_servers_are_not() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let window = std::time::Duration::from_secs(60);
    let throttle = crate::log_gate::LogGate::new();
    let begun = std::time::Instant::now();
    let strangers = [
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    ];
    let lines_about = |id: Uuid| -> Vec<String> {
        log.text()
            .lines()
            .filter(|line| line.contains(&id.to_string()))
            .map(str::to_string)
            .collect()
    };

    // three unknown ids inside one window: the first is logged, the others are held back
    for id in &strangers[..3] {
        log_identity_refusal(&throttle, begun, window, *id, IdentityCause::UnknownServer);
    }
    assert_eq!(lines_about(strangers[0]).len(), 1);
    assert!(lines_about(strangers[1]).is_empty());
    assert!(lines_about(strangers[2]).is_empty());
    let first = &lines_about(strangers[0])[0];
    assert!(first.contains("WARN"), "{first}");
    assert!(first.contains("cause=\"unknown server\""), "{first}");
    assert!(first.contains("similar_refusals_held_back=0"), "{first}");
    assert!(
        first.contains("rejecting Hello: identity not proven"),
        "{first}"
    );

    // the next window: one more line, which says how many were swallowed
    log_identity_refusal(
        &throttle,
        begun + window + std::time::Duration::from_secs(1),
        window,
        strangers[3],
        IdentityCause::UnknownServer,
    );
    let later = lines_about(strangers[3]);
    assert_eq!(later.len(), 1, "{later:?}");
    assert!(
        later[0].contains("similar_refusals_held_back=2"),
        "{later:?}"
    );

    // the refusals of a real server are never held back, and do not use up the window
    let real = Uuid::new_v4();
    for cause in [
        IdentityCause::ProofMissing,
        IdentityCause::TimestampOutsideWindow,
        IdentityCause::ProofNotHex,
        IdentityCause::ProofMismatch,
        IdentityCause::ProofMismatch,
    ] {
        log_identity_refusal(&throttle, begun, window, real, cause);
    }
    assert_eq!(lines_about(real).len(), 5);
}

/// VEZHA-158: the refusal of a server that has no secret and was never seen has its own cause
/// word (no value of the peer in it) and is bounded like the unknown-id line, because a peer that
/// knows nothing but an id can repeat it.
#[test]
fn the_never_seen_no_secret_refusal_has_its_own_logged_cause_and_is_throttled() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let window = std::time::Duration::from_secs(60);
    let throttle = crate::log_gate::LogGate::new();
    let begun = std::time::Instant::now();
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    for id in [first, second] {
        log_identity_refusal(
            &throttle,
            begun,
            window,
            id,
            IdentityCause::NoSecretNeverSeen,
        );
    }
    let lines_about = |id: Uuid| -> Vec<String> {
        log.text()
            .lines()
            .filter(|line| line.contains(&id.to_string()))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(lines_about(first).len(), 1);
    assert!(lines_about(second).is_empty(), "held back");
    let line = &lines_about(first)[0];
    assert!(
        line.contains("cause=\"no identity secret and never seen (enrolment not completed)\""),
        "{line}"
    );
    assert_ne!(
        IdentityCause::NoSecretNeverSeen.as_log(),
        IdentityCause::UnknownServer.as_log(),
        "a distinct cause for the operator"
    );
}

/// The resolver logs through the throttled helper with the process-wide throttle, not with a bare
/// `warn!` (a source pin: the DB tier reads the line, the throttle is tested above).
#[test]
fn the_resolver_logs_a_refused_hello_through_the_throttled_helper() {
    let source = include_str!("../grpc_modes.rs");
    let resolver = source
        .split("async fn resolve_admission(")
        .nth(1)
        .and_then(|rest| rest.split("\nasync fn ").next())
        .expect("resolve_admission");
    assert!(resolver.contains("log_identity_refusal("), "{resolver}");
    assert!(
        resolver.contains("&UNKNOWN_SERVER_HELLO_WARN,"),
        "{resolver}"
    );
    assert!(
        !resolver.contains("rejecting Hello"),
        "a bare warn! in the resolver is not throttled"
    );
}
