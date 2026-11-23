//! Tests of the NATS message authentication and settings (VEZHA-210, berserk run: the matrix of
//! the envelope and the settings; the handler tests with the NATS stub are in
//! `grpc_modes/nats_auth_handler_tests.rs`).

use crate::nats_auth::*;
use std::collections::HashMap;

const KEY: [u8; 32] = [7u8; 32];
const NOW: u64 = 1_800_000_000_000;

fn auth() -> NatsAuth {
    NatsAuth::new(KEY.to_vec())
}

fn nonce(n: u8) -> [u8; 16] {
    [n; 16]
}

fn signed(auth: &NatsAuth, subject: &str, payload: &[u8], ts: u64, n: u8) -> Vec<u8> {
    auth.sign_at(subject, payload, ts, nonce(n))
}

#[test]
fn a_signed_message_verifies_and_yields_its_payload() {
    let a = auth();
    let wire = signed(&a, "vezha.cmd.x", b"{\"command_type\":1}", NOW, 1);
    assert_eq!(wire.len(), ENVELOPE_OVERHEAD + 18);
    assert_eq!(
        a.verify_at("vezha.cmd.x", &wire, NOW),
        Ok(&b"{\"command_type\":1}"[..])
    );
}

#[test]
fn an_empty_payload_is_signed_too() {
    let a = auth();
    let wire = signed(&a, "vezha.tunnel.s.to-agent.t.stop-terminal", b"", NOW, 1);
    assert_eq!(wire.len(), ENVELOPE_OVERHEAD);
    assert_eq!(
        a.verify_at("vezha.tunnel.s.to-agent.t.stop-terminal", &wire, NOW),
        Ok(&b""[..])
    );
}

#[test]
fn unsigned_and_truncated_messages_are_refused() {
    let a = auth();
    for bytes in [
        &b""[..],
        b"{\"command_type\":1}",
        b"VZN1",
        &signed(&a, "s", b"x", NOW, 1)[..ENVELOPE_OVERHEAD - 1],
    ] {
        assert_eq!(a.verify_at("s", bytes, NOW), Err(AuthError::Unsigned));
    }
    // the magic alone is not a signature
    let mut forged = vec![0u8; ENVELOPE_OVERHEAD + 3];
    forged[..4].copy_from_slice(ENVELOPE_MAGIC);
    assert_eq!(a.verify_at("s", &forged, NOW), Err(AuthError::BadSignature));
}

#[test]
fn a_wrong_key_is_refused() {
    let a = auth();
    let other = NatsAuth::new(vec![8u8; 32]);
    let wire = signed(&other, "s", b"x", NOW, 1);
    assert_eq!(a.verify_at("s", &wire, NOW), Err(AuthError::BadSignature));
}

#[test]
fn an_altered_payload_subject_timestamp_nonce_or_tag_is_refused() {
    let a = auth();
    let wire = signed(&a, "vezha.cmd.a", b"payload", NOW, 1);
    // subject
    assert_eq!(
        a.verify_at("vezha.cmd.b", &wire, NOW),
        Err(AuthError::BadSignature)
    );
    // every byte of the envelope and the payload
    for i in 0..wire.len() {
        let mut bad = wire.clone();
        bad[i] ^= 0x01;
        let err = a.verify_at("vezha.cmd.a", &bad, NOW).unwrap_err();
        assert!(
            matches!(err, AuthError::BadSignature | AuthError::Unsigned),
            "byte {i}: {err:?}"
        );
    }
    // the unaltered one still verifies (nothing above reached the replay memory)
    assert!(a.verify_at("vezha.cmd.a", &wire, NOW).is_ok());
}

#[test]
fn a_stale_or_future_timestamp_is_refused_and_the_window_edges_are_inclusive() {
    let a = auth();
    let old = signed(&a, "s", b"x", NOW - FRESHNESS_WINDOW_MS - 1, 1);
    assert_eq!(a.verify_at("s", &old, NOW), Err(AuthError::Stale));
    let future = signed(&a, "s", b"x", NOW + FRESHNESS_WINDOW_MS + 1, 2);
    assert_eq!(a.verify_at("s", &future, NOW), Err(AuthError::Stale));
    let edge_old = signed(&a, "s", b"x", NOW - FRESHNESS_WINDOW_MS, 3);
    assert!(a.verify_at("s", &edge_old, NOW).is_ok());
    let edge_new = signed(&a, "s", b"x", NOW + FRESHNESS_WINDOW_MS, 4);
    assert!(a.verify_at("s", &edge_new, NOW).is_ok());
}

#[test]
fn a_replayed_message_is_refused_inside_the_window() {
    let a = auth();
    let wire = signed(&a, "s", b"x", NOW, 1);
    assert!(a.verify_at("s", &wire, NOW).is_ok());
    assert_eq!(a.verify_at("s", &wire, NOW), Err(AuthError::Replayed));
    assert_eq!(
        a.verify_at("s", &wire, NOW + 59_000),
        Err(AuthError::Replayed)
    );
    // after the window it is stale, still never accepted
    assert_eq!(
        a.verify_at("s", &wire, NOW + FRESHNESS_WINDOW_MS + 1),
        Err(AuthError::Stale)
    );
}

#[test]
fn the_replay_memory_is_bounded_and_a_full_memory_never_accepts_a_replay() {
    let a = NatsAuth::with_capacity(KEY.to_vec(), 3);
    let wires: Vec<Vec<u8>> = (1..=5u8)
        .map(|n| signed(&a, "s", b"x", NOW + u64::from(n), n))
        .collect();
    for wire in &wires {
        assert!(a.verify_at("s", wire, NOW + 10).is_ok());
    }
    // only the newest three are remembered
    assert_eq!(a.replay_len(), 3);
    // the evicted ones are refused (stale: the low-water mark), the remembered ones as replays
    for wire in &wires[..2] {
        assert_eq!(a.verify_at("s", wire, NOW + 10), Err(AuthError::Stale));
    }
    for wire in &wires[2..] {
        assert_eq!(a.verify_at("s", wire, NOW + 10), Err(AuthError::Replayed));
    }
    // a new message dated after the mark is accepted
    let fresh = signed(&a, "s", b"x", NOW + 50, 9);
    assert!(a.verify_at("s", &fresh, NOW + 50).is_ok());
}

#[test]
fn forged_messages_do_not_touch_the_replay_memory() {
    let a = NatsAuth::with_capacity(KEY.to_vec(), 2);
    let good = signed(&a, "s", b"x", NOW, 1);
    assert!(a.verify_at("s", &good, NOW).is_ok());
    let other = NatsAuth::new(vec![9u8; 32]);
    for n in 0..50u8 {
        let forged = signed(&other, "s", b"x", NOW + u64::from(n), n);
        assert_eq!(a.verify_at("s", &forged, NOW), Err(AuthError::BadSignature));
    }
    assert_eq!(a.verify_at("s", &good, NOW), Err(AuthError::Replayed));
}

#[test]
fn timestamps_of_one_process_strictly_increase() {
    let a = auth();
    let w1 = a.sign("s", b"x");
    let w2 = a.sign("s", b"x");
    let ts = |w: &[u8]| u64::from_be_bytes(w[4..12].try_into().unwrap());
    assert!(ts(&w2) > ts(&w1));
    // nonces differ
    assert_ne!(w1[12..28], w2[12..28]);
}

#[test]
fn seal_and_open_with_no_key_leave_the_bytes_alone() {
    let sealed = seal_with(None, "s", b"plain".to_vec());
    assert_eq!(&sealed[..], b"plain");
    assert_eq!(open_with(None, "s", b"plain"), Some(&b"plain"[..]));
}

#[test]
fn open_with_a_key_drops_an_unsigned_message_and_counts_it() {
    let a = auth();
    assert_eq!(open_with(Some(&a), "s", b"plain"), None);
    assert_eq!(open_with(Some(&a), "s", b"plain"), None);
    assert_eq!(a.rejected(), 2);
    let sealed = seal_with(Some(&a), "s", b"plain".to_vec());
    assert_eq!(open_with(Some(&a), "s", &sealed), Some(&b"plain"[..]));
}

// ---- settings ----

pub(crate) fn settings(pairs: &[(&str, &str)]) -> Result<NatsSettings, String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    NatsSettings::from_lookup(&|name| map.get(name).cloned())
}

#[test]
fn no_nats_settings_means_unauthenticated_plain_defaults() {
    let s = settings(&[]).unwrap();
    assert!(s.message_key.is_none() && !s.require_signed && !s.tls_required());
    assert_eq!(s.credentials, NatsCredentials::None);
}

#[test]
fn the_key_is_read_as_hex_or_base64_and_must_be_32_bytes() {
    let hex64 = "ab".repeat(32);
    assert_eq!(
        settings(&[("NATS_MESSAGE_KEY", &hex64)])
            .unwrap()
            .message_key,
        Some(vec![0xab; 32])
    );
    use base64::Engine as _;
    for b64 in [
        base64::engine::general_purpose::STANDARD.encode([1u8; 32]),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([251u8; 40]),
    ] {
        assert!(
            settings(&[("NATS_MESSAGE_KEY", &b64)])
                .unwrap()
                .message_key
                .is_some_and(|k| k.len() >= 32),
            "{b64}"
        );
    }
    for bad in ["short", &"ab".repeat(31), "not base64 !!!"] {
        let err = settings(&[("NATS_MESSAGE_KEY", bad)]).unwrap_err();
        assert!(!err.contains(bad), "the error repeats the key: {err}");
    }
    // blank is unset
    assert!(
        settings(&[("NATS_MESSAGE_KEY", "  ")])
            .unwrap()
            .message_key
            .is_none()
    );
}

#[test]
fn require_signed_without_a_key_fails_with_a_clear_message() {
    let err = settings(&[("NATS_REQUIRE_SIGNED", "true")]).unwrap_err();
    assert!(err.contains("NATS_REQUIRE_SIGNED") && err.contains("NATS_MESSAGE_KEY"));
    let s = NatsSettings {
        require_signed: true,
        ..NatsSettings::default()
    };
    assert!(install(&s).unwrap_err().contains("NATS_MESSAGE_KEY"));
    let hex64 = "cd".repeat(32);
    assert!(
        settings(&[("NATS_REQUIRE_SIGNED", "1"), ("NATS_MESSAGE_KEY", &hex64)])
            .unwrap()
            .require_signed
    );
    // a typo does not turn the switch off
    assert!(settings(&[("NATS_REQUIRE_SIGNED", "ture")]).is_err());
    assert!(
        !settings(&[("NATS_REQUIRE_SIGNED", "false")])
            .unwrap()
            .require_signed
    );
}

#[test]
fn credentials_come_in_one_form_only() {
    assert_eq!(
        settings(&[("NATS_USER", "u"), ("NATS_PASSWORD", "p")])
            .unwrap()
            .credentials,
        NatsCredentials::UserPassword {
            user: "u".into(),
            password: "p".into()
        }
    );
    assert_eq!(
        settings(&[("NATS_TOKEN", "t")]).unwrap().credentials,
        NatsCredentials::Token("t".into())
    );
    assert!(matches!(
        settings(&[("NATS_CREDS_FILE", "/run/secrets/nats.creds")])
            .unwrap()
            .credentials,
        NatsCredentials::CredsFile(_)
    ));
    assert!(settings(&[("NATS_USER", "u")]).is_err());
    assert!(settings(&[("NATS_PASSWORD", "p")]).is_err());
    assert!(
        settings(&[
            ("NATS_TOKEN", "t"),
            ("NATS_USER", "u"),
            ("NATS_PASSWORD", "p")
        ])
        .is_err()
    );
    assert!(settings(&[("NATS_TOKEN", "t"), ("NATS_CREDS_FILE", "f")]).is_err());
}

#[test]
fn tls_is_required_by_the_scheme_or_the_flag() {
    assert!(
        !settings(&[("NATS_URL", "nats://h:4222")])
            .unwrap()
            .tls_required()
    );
    assert!(
        settings(&[("NATS_URL", "tls://h:4222")])
            .unwrap()
            .tls_required()
    );
    assert!(
        settings(&[("NATS_URL", "nats://a:1, TLS://b:2")])
            .unwrap()
            .tls_required()
    );
    assert!(
        settings(&[("NATS_URL", "nats://h:4222"), ("NATS_TLS_REQUIRED", "true")])
            .unwrap()
            .tls_required()
    );
    assert!(settings(&[("NATS_TLS_REQUIRED", "maybe")]).is_err());
}

#[test]
fn the_logged_url_has_no_user_info() {
    for (raw, shown) in [
        ("nats://user:pass@host:4222", "nats://host:4222"),
        ("tls://tok@host:4222/x?y=1", "tls://host:4222/x?y=1"),
        ("nats://host:4222", "nats://host:4222"),
        ("user:pw@host:4222", "host:4222"),
        (
            "nats://a:b@h1:4222, nats://c@h2:4222",
            "nats://h1:4222,nats://h2:4222",
        ),
        // an @ after the authority is not user info
        ("nats://host:4222/p@q", "nats://host:4222/p@q"),
    ] {
        assert_eq!(strip_userinfo(raw), shown, "{raw}");
    }
}

#[test]
fn the_debug_output_of_the_settings_shows_no_secret() {
    let s = settings(&[
        ("NATS_URL", "nats://user:urlsecret@host:4222"),
        ("NATS_MESSAGE_KEY", &"ef".repeat(32)),
        ("NATS_USER", "alice"),
        ("NATS_PASSWORD", "hunter2hunter2"),
    ])
    .unwrap();
    let shown = format!("{s:?} {:?}", NatsAuth::new(vec![1; 32]));
    for secret in ["urlsecret", "efefef", "hunter2", "alice"] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

/// BERSERK stage 2, round 2: the replay memory forgets what the window has passed (an entry older
/// than the window cannot be accepted any more, so keeping it only costs memory), and a new
/// message that is at or before the low-water mark raised by its own eviction is refused as stale.
#[test]
fn the_replay_memory_forgets_old_entries_and_refuses_a_message_older_than_its_own_eviction() {
    let a = auth();
    let old = signed(&a, "vezha.cmd.x", b"old", NOW, 1);
    assert!(a.verify_at("vezha.cmd.x", &old, NOW).is_ok());
    assert_eq!(a.replay_len(), 1);
    // past the window the old entry is dropped when the next message is admitted
    let later = NOW + FRESHNESS_WINDOW_MS + 10;
    let fresh = signed(&a, "vezha.cmd.x", b"fresh", later, 2);
    assert!(a.verify_at("vezha.cmd.x", &fresh, later).is_ok());
    assert_eq!(a.replay_len(), 1, "the old entry was forgotten, not kept");
    // (and replaying it is stale by the freshness rule, not by memory)
    assert_eq!(
        a.verify_at("vezha.cmd.x", &old, later),
        Err(AuthError::Stale)
    );

    // a memory of ONE: admitting a message evicts the previous one and raises the mark to its
    // timestamp; a message dated before that is refused as stale, nothing is remembered for it
    let tiny = NatsAuth::with_capacity(KEY.to_vec(), 1);
    let first = signed(&tiny, "s", b"1", NOW, 1);
    assert!(tiny.verify_at("s", &first, NOW).is_ok());
    let earlier = signed(&tiny, "s", b"2", NOW - 5, 2);
    assert_eq!(tiny.verify_at("s", &earlier, NOW), Err(AuthError::Stale));
    assert_eq!(
        tiny.replay_len(),
        0,
        "the evicted entry is gone and the stale one is not kept"
    );
}

/// BERSERK stage 2, round 2: the `Debug` of the settings names the FORM of the credentials of every
/// kind (and the key as set or not), and never a value.
#[test]
fn the_debug_of_each_credential_form_is_the_form_only() {
    assert_eq!(
        format!("{:?}", NatsCredentials::None),
        "NatsCredentials::None"
    );
    let creds = settings(&[("NATS_CREDS_FILE", "/run/secrets/nats.creds")]).unwrap();
    let shown = format!("{creds:?} {:?}", creds.credentials);
    assert!(shown.contains("creds file"), "{shown}");
    assert!(shown.contains("CredsFile(<path>)"), "{shown}");
    assert!(
        !shown.contains("/run/secrets"),
        "the path of a creds file is not shown: {shown}"
    );
    let none = format!("{:?}", settings(&[]).unwrap());
    assert!(none.contains("\"none\""), "{none}");
}

/// BERSERK stage 2, round 2: the lost `compare_exchange` of the warn. Two droppers read the time
/// of the last warn (`last`) at the same moment and both find the minute over; the first claims
/// the slot and warns, the second (holding the STALE value) loses the claim: it only counts, it
/// does not warn and it does not move the time of the last warn. The interleaving is made
/// deterministic by handing the second one the value it read before the first one wrote.
#[test]
fn a_dropper_that_loses_the_claim_of_the_warn_only_counts() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let a = auth();
    let stale_last = 0; // both read "no warn yet"
    let first_at = 1_000_000;
    a.warn_if_due_for_test(stale_last, first_at, "vezha.cmd.first", AuthError::Unsigned);
    assert_eq!(
        a.warn_last_ms(),
        first_at,
        "the first dropper claimed the slot"
    );
    let after_first = log.text();
    assert_eq!(
        after_first.matches("failed authentication").count(),
        1,
        "{after_first}"
    );
    assert_eq!(a.warn_suppressed(), 0);

    // the second dropper read `last` = 0 BEFORE the first wrote; its claim finds another value
    a.warn_if_due_for_test(
        stale_last,
        first_at + 5,
        "vezha.cmd.second",
        AuthError::Stale,
    );
    assert_eq!(a.warn_suppressed(), 1, "the loser is counted as suppressed");
    assert_eq!(
        a.warn_last_ms(),
        first_at,
        "the loser did not move the clock"
    );
    let after_second = log.text();
    assert_eq!(
        after_second.matches("failed authentication").count(),
        1,
        "the loser did not warn: {after_second}"
    );
    assert!(!after_second.contains("vezha.cmd.second"), "{after_second}");

    // a dropper that read the fresh value inside the minute is suppressed the ordinary way
    a.warn_if_due_for_test(
        first_at,
        first_at + 10,
        "vezha.cmd.third",
        AuthError::Replayed,
    );
    assert_eq!(a.warn_suppressed(), 2);
    // and after the minute the next warn carries (and resets) the count
    a.warn_if_due_for_test(
        first_at,
        first_at + 60_000,
        "vezha.cmd.fourth",
        AuthError::Replayed,
    );
    let end = log.text();
    assert_eq!(end.matches("failed authentication").count(), 2, "{end}");
    assert!(end.contains("suppressed_since_last=2"), "{end}");
    assert_eq!(a.warn_suppressed(), 0);
}

/// BERSERK stage 2, round 2: timestamps are strictly increasing PER PROCESS even when many threads
/// sign at once (the retry of the `compare_exchange` loop): no two envelopes share a timestamp, so
/// the (timestamp, nonce) replay memory and its low-water mark never see a tie.
#[test]
fn concurrent_signers_never_share_a_timestamp() {
    let a = std::sync::Arc::new(auth());
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let a = a.clone();
            std::thread::spawn(move || {
                (0..4000)
                    .map(|_| {
                        let wire = a.sign("vezha.cmd.x", b"p");
                        u64::from_be_bytes(wire[4..12].try_into().unwrap())
                    })
                    .collect::<Vec<u64>>()
            })
        })
        .collect();
    let mut all = Vec::new();
    for t in threads {
        let own = t.join().expect("a signer thread");
        assert!(
            own.windows(2).all(|w| w[0] < w[1]),
            "one thread saw its own timestamps go backwards or repeat"
        );
        all.extend(own);
    }
    let count = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), count, "two envelopes shared a timestamp");
}

#[tokio::test]
async fn an_unreadable_credentials_file_is_a_clear_error_without_secrets() {
    let s = settings(&[("NATS_CREDS_FILE", "/nonexistent/vezha/nats.creds")]).unwrap();
    let Err(err) = s.connect_options().await else {
        panic!("an unreadable creds file must fail");
    };
    assert!(err.contains("NATS_CREDS_FILE"), "{err}");
}
