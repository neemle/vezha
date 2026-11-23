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

fn settings(pairs: &[(&str, &str)]) -> Result<NatsSettings, String> {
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

#[tokio::test]
async fn an_unreadable_credentials_file_is_a_clear_error_without_secrets() {
    let s = settings(&[("NATS_CREDS_FILE", "/nonexistent/vezha/nats.creds")]).unwrap();
    let Err(err) = s.connect_options().await else {
        panic!("an unreadable creds file must fail");
    };
    assert!(err.contains("NATS_CREDS_FILE"), "{err}");
}
