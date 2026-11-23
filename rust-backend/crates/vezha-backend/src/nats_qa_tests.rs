//! BERSERK QA (VEZHA-210): what the dev tests of the envelope did not pin.
//!
//! Each of the first five tests answers a planted mutation that STAYED GREEN against the dev
//! suite (the MAC without the subject length prefix; an empty reply read as none; the replay
//! memory purging an entry on the last millisecond it is still acceptable; the log cutting the
//! subject at 81 characters; `strip_userinfo` cutting at the first `@` of the user info). The
//! rest is the tampering fuzz, the per-process replay memory, big payloads and clock extremes.

use crate::nats_auth::*;

const KEY: [u8; 32] = [9u8; 32];
const NOW: u64 = 1_800_000_000_000;

fn auth() -> NatsAuth {
    NatsAuth::new(KEY.to_vec())
}

/// The MAC input is `domain | len(subject) | subject | ts | nonce | payload`. Without the length
/// a byte can be moved from the front of the header into the subject (and from the payload into
/// the nonce, the nonce into the timestamp): the same MAC input for another subject. The
/// freshness check hides it in production (the moved timestamp is garbage), so the check here
/// reads the receiver's clock AS the moved timestamp: only the MAC is left to refuse it.
#[test]
fn the_subject_length_prefix_stops_a_byte_moved_from_the_header_into_the_subject() {
    let a = auth();
    let wire = a.sign_at("vezha.cmd.x", b"abc", NOW, [7u8; 16]);
    assert_eq!(wire[4], 0, "the high byte of a timestamp in ms is zero");
    // magic | ts | nonce | mac | payload  ->  moved by one byte
    let mut moved = Vec::new();
    moved.extend_from_slice(ENVELOPE_MAGIC);
    moved.extend_from_slice(&wire[5..12]); // ts[1..8]
    moved.push(wire[12]); // nonce[0] becomes the last byte of the new timestamp
    moved.extend_from_slice(&wire[13..28]); // nonce[1..16]
    moved.push(wire[ENVELOPE_OVERHEAD]); // payload[0] becomes the last byte of the new nonce
    moved.extend_from_slice(&wire[28..ENVELOPE_OVERHEAD]); // the mac
    moved.extend_from_slice(&wire[ENVELOPE_OVERHEAD + 1..]); // payload[1..]
    // one byte went into the subject, so the envelope is one byte shorter
    assert_eq!(moved.len(), wire.len() - 1);
    let moved_ts = u64::from_be_bytes(moved[4..12].try_into().unwrap());
    // the receiver's clock is the moved timestamp, so only the MAC can refuse it
    assert_eq!(
        auth().verify_at("vezha.cmd.x\0", &moved, moved_ts),
        Err(AuthError::BadSignature),
        "a message re-framed for the subject + its first header byte must not verify"
    );
    // the original is fine
    assert!(auth().verify_at("vezha.cmd.x", &wire, NOW).is_ok());
}

/// `Some("")` and `None` are two different MAC inputs (two domain tags): a message signed with no
/// reply does not verify with an empty one and the other way round.
#[test]
fn an_empty_reply_subject_is_not_the_same_as_no_reply() {
    let a = auth();
    let none = a.sign_at_reply("s", None, b"x", NOW, [1u8; 16]);
    let empty = a.sign_at_reply("s", Some(""), b"x", NOW, [2u8; 16]);
    assert_eq!(
        auth().verify_at_reply("s", Some(""), &none, NOW),
        Err(AuthError::BadSignature)
    );
    assert_eq!(
        auth().verify_at_reply("s", None, &empty, NOW),
        Err(AuthError::BadSignature)
    );
    assert!(auth().verify_at_reply("s", None, &none, NOW).is_ok());
    assert!(auth().verify_at_reply("s", Some(""), &empty, NOW).is_ok());
}

/// A message dated exactly one window ago (or ahead) is still accepted, so its replay at the
/// same instant must still be refused: the replay memory may forget an entry only when the entry
/// can no longer be accepted (strictly older than the window).
#[test]
fn a_replay_on_the_last_acceptable_millisecond_is_refused() {
    for (label, ts) in [
        ("a window old", NOW - FRESHNESS_WINDOW_MS),
        ("a window ahead", NOW + FRESHNESS_WINDOW_MS),
    ] {
        let a = auth();
        let wire = a.sign_at("s", b"x", ts, [3u8; 16]);
        assert!(
            a.verify_at("s", &wire, NOW).is_ok(),
            "{label}: accepted once"
        );
        assert_eq!(
            a.verify_at("s", &wire, NOW),
            Err(AuthError::Replayed),
            "{label}: the same instant"
        );
        // another message pushes the purge past the old entry's last millisecond
        let other = a.sign_at("s", b"y", NOW, [4u8; 16]);
        assert!(a.verify_at("s", &other, NOW).is_ok(), "{label}: other");
        assert_eq!(
            a.verify_at("s", &wire, NOW),
            Err(AuthError::Replayed),
            "{label}: still refused after another message was admitted"
        );
        assert!(
            matches!(
                a.verify_at("s", &wire, NOW + 1),
                Err(AuthError::Stale) | Err(AuthError::Replayed)
            ),
            "{label}: and the next millisecond"
        );
    }
}

/// The rejection warn names at most 80 characters of the subject: the 80th is there, the 81st is
/// not.
#[test]
fn the_logged_subject_is_cut_at_exactly_80_characters() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let a = auth();
    let subject = format!("vezha.cmd.{}", "x".repeat(200));
    assert_eq!(open_with(Some(&a), &subject, b"QA-PAYLOAD-BYTES"), None);
    let logged = log.text();
    let eighty: String = subject.chars().take(80).collect();
    let eighty_one: String = subject.chars().take(81).collect();
    assert!(logged.contains(&eighty), "{logged}");
    assert!(
        !logged.contains(&eighty_one),
        "81 characters of the subject: {logged}"
    );
    // no secret: neither the payload nor the key
    assert!(!logged.contains("QA-PAYLOAD"), "{logged}");
    assert!(!logged.contains("0909"), "{logged}");
}

/// A password that itself holds an `@` (the user info ends at the LAST `@` of the authority).
#[test]
fn a_password_with_an_at_sign_is_fully_stripped() {
    for (raw, shown) in [
        ("nats://svc:p@ss@host:4222", "nats://host:4222"),
        ("nats://svc:@@@@@host:4222", "nats://host:4222"),
        (
            "tls://svc:a@b@c@h1:4222,nats://u:p@h2:4222",
            "tls://h1:4222,nats://h2:4222",
        ),
        // a base64 password (BERSERK QA: '/', '+' and '=' used to leave it in the log)
        ("nats://svc:a+b/c=d@host:4222", "nats://host:4222"),
        (
            "nats://svc:a/b@host:4222,nats://u:p?q@h2:4222",
            "nats://host:4222,nats://h2:4222",
        ),
    ] {
        let stripped = strip_userinfo(raw);
        assert_eq!(stripped, shown, "{raw}");
        assert!(!stripped.contains("ss@"), "{stripped}");
    }
}

fn flip(wire: &[u8], index: usize, bit: u8) -> Vec<u8> {
    let mut out = wire.to_vec();
    out[index] ^= 1 << bit;
    out
}

/// Every truncation of a signed message and every single bit flip of it is refused (a fresh
/// receiver for each, so a refused message cannot be mistaken for a replay), an appended byte and
/// a subject of another case too. Nothing is ever delivered.
#[test]
fn tampering_fuzz_nothing_altered_verifies() {
    let a = auth();
    let payload = b"{\"command_type\":7}"; // 18 bytes -> a wire of 78
    let wire = a.sign_at("vezha.cmd.Server", payload, NOW, [5u8; 16]);
    assert_eq!(wire.len(), ENVELOPE_OVERHEAD + payload.len());
    // truncation at every length 0..=len-1 (and a few beyond 80 up to the full length)
    for len in 0..wire.len() {
        let result = auth().verify_at("vezha.cmd.Server", &wire[..len], NOW);
        let want = if len < ENVELOPE_OVERHEAD {
            AuthError::Unsigned
        } else {
            AuthError::BadSignature
        };
        assert_eq!(result, Err(want), "truncated to {len}");
    }
    // a flip of any bit of any byte
    for index in 0..wire.len() {
        for bit in 0..8 {
            let altered = flip(&wire, index, bit);
            let result = auth().verify_at("vezha.cmd.Server", &altered, NOW);
            assert!(result.is_err(), "bit {bit} of byte {index} verified");
            // the region tells the reason: the magic is Unsigned, the rest BadSignature
            if index < 4 {
                assert_eq!(result, Err(AuthError::Unsigned), "magic byte {index}");
            } else {
                assert_eq!(
                    result,
                    Err(AuthError::BadSignature),
                    "byte {index} bit {bit}"
                );
            }
        }
    }
    // an appended byte, a prepended byte
    let mut longer = wire.clone();
    longer.push(0);
    assert_eq!(
        auth().verify_at("vezha.cmd.Server", &longer, NOW),
        Err(AuthError::BadSignature)
    );
    let mut prefixed = vec![0u8];
    prefixed.extend_from_slice(&wire);
    assert_eq!(
        auth().verify_at("vezha.cmd.Server", &prefixed, NOW),
        Err(AuthError::Unsigned)
    );
    // the subject in another case, with a trailing dot, a space, a token added
    for subject in [
        "vezha.cmd.server",
        "VEZHA.cmd.Server",
        "vezha.cmd.Server.",
        "vezha.cmd.Server ",
        "vezha.cmd",
        "vezha.cmd.Server.x",
        "",
    ] {
        assert_eq!(
            auth().verify_at(subject, &wire, NOW),
            Err(AuthError::BadSignature),
            "subject {subject:?}"
        );
    }
    // and after all of that the genuine message still verifies, once
    let receiver = auth();
    assert_eq!(
        receiver.verify_at("vezha.cmd.Server", &wire, NOW),
        Ok(&payload[..])
    );
    assert_eq!(
        receiver.verify_at("vezha.cmd.Server", &wire, NOW),
        Err(AuthError::Replayed)
    );
}

/// The replay memory is per process: the same signed message handed to two receivers (two
/// ingress nodes, or one node after a restart) verifies at both, inside the window. This pins the
/// known limit (VEZHA-210 owner notes: the NATS server's per-subject permissions and the
/// subject being bound to one agent are the other half); a SHARED memory would change this test.
#[test]
fn the_replay_memory_is_per_receiver() {
    let sender = auth();
    let wire = sender.sign_at("vezha.tunnel.s.to-agent.t.data", b"ls\n", NOW, [6u8; 16]);
    let (one, two) = (auth(), auth());
    assert!(
        one.verify_at("vezha.tunnel.s.to-agent.t.data", &wire, NOW)
            .is_ok()
    );
    assert!(
        two.verify_at("vezha.tunnel.s.to-agent.t.data", &wire, NOW)
            .is_ok()
    );
    // each refuses its own replay, and a receiver with another key refuses the message
    assert_eq!(
        one.verify_at("vezha.tunnel.s.to-agent.t.data", &wire, NOW),
        Err(AuthError::Replayed)
    );
    let other_key = NatsAuth::new(vec![1u8; 32]);
    assert_eq!(
        other_key.verify_at("vezha.tunnel.s.to-agent.t.data", &wire, NOW),
        Err(AuthError::BadSignature)
    );
}

/// Big payloads: 16 KB and 1 MB round-trip, a flipped byte in the middle or the last byte is
/// refused, and the overhead stays 60 bytes.
#[test]
fn big_payloads_round_trip_and_stay_bound_to_every_byte() {
    for size in [16 * 1024, 1024 * 1024] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let a = auth();
        let wire = a.sign_at("s", &payload, NOW, [8u8; 16]);
        assert_eq!(wire.len(), size + ENVELOPE_OVERHEAD);
        assert_eq!(
            auth().verify_at("s", &wire, NOW),
            Ok(&payload[..]),
            "{size}"
        );
        for index in [ENVELOPE_OVERHEAD, wire.len() / 2, wire.len() - 1] {
            let altered = flip(&wire, index, 0);
            assert_eq!(
                auth().verify_at("s", &altered, NOW),
                Err(AuthError::BadSignature),
                "{size}: byte {index}"
            );
        }
    }
}

/// Clock extremes never panic: a timestamp of 0 and of `u64::MAX` against a clock of 0 and of
/// `u64::MAX` (the freshness arithmetic is saturating), and a message dated far in the future is
/// stale, never remembered.
#[test]
fn timestamp_extremes_do_not_panic_and_are_stale() {
    let a = auth();
    for ts in [0u64, 1, u64::MAX - 1, u64::MAX] {
        let wire = a.sign_at("s", b"x", ts, [ts as u8; 16]);
        for now in [0u64, 1, NOW, u64::MAX] {
            let result = auth().verify_at("s", &wire, now);
            if ts == 0 {
                // the replay memory's low-water mark starts at 0, so a message dated 0 is
                // always refused; only "no panic" is pinned for it
                assert!(result.is_err(), "ts 0 now {now}");
            } else if ts.abs_diff(now) > FRESHNESS_WINDOW_MS {
                assert_eq!(result, Err(AuthError::Stale), "ts {ts} now {now}");
            } else {
                assert!(result.is_ok(), "ts {ts} now {now}");
            }
        }
    }
    // a far-future message is refused before the replay memory sees it
    let receiver = auth();
    let far = a.sign_at("s", b"x", u64::MAX, [1u8; 16]);
    assert_eq!(receiver.verify_at("s", &far, NOW), Err(AuthError::Stale));
    assert_eq!(receiver.replay_len(), 0);
}

/// The same signed message verified by 8 threads at once: exactly one of them gets it.
#[test]
fn a_message_verified_concurrently_is_delivered_exactly_once() {
    let a = std::sync::Arc::new(auth());
    let wire = std::sync::Arc::new(a.sign_at("s", b"x", NOW, [42u8; 16]));
    let ok: usize = (0..8)
        .map(|_| {
            let (a, wire) = (a.clone(), wire.clone());
            std::thread::spawn(move || usize::from(a.verify_at("s", &wire, NOW).is_ok()))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .sum();
    assert_eq!(ok, 1);
}

/// The real capacity: 20 000 messages through one receiver all verify, the memory stays at its
/// bound, and replaying any of them (the first, the middle, the last) is refused.
#[test]
fn the_real_capacity_is_bounded_and_no_replay_gets_through() {
    let a = auth();
    let mut wires = Vec::new();
    for i in 0..20_000u32 {
        let mut n = [0u8; 16];
        n[..4].copy_from_slice(&i.to_be_bytes());
        let ts = NOW + u64::from(i);
        let wire = a.sign_at("s", b"x", ts, n);
        assert!(a.verify_at("s", &wire, ts).is_ok(), "message {i}");
        wires.push((ts, wire));
    }
    assert_eq!(a.replay_len(), REPLAY_CACHE_CAPACITY);
    let end = NOW + 19_999;
    for index in [0usize, 10_000, 19_999] {
        let (_, wire) = &wires[index];
        assert!(a.verify_at("s", wire, end).is_err(), "replay of {index}");
    }
}

/// One message from a keyed sender whose clock runs 30 s fast (accepted: inside the window) must
/// not make the receiver refuse honest traffic. The memory used to be purged and evicted in ARRIVAL
/// order: the fast message sat at the front, and when the memory filled it was evicted and its
/// FUTURE timestamp became the low-water mark, so every honest message after it was `Stale` (101 of
/// 200 here, with a capacity of 100). Expiry and eviction now take the smallest timestamp.
#[test]
fn a_message_dated_ahead_of_the_clock_does_not_make_honest_traffic_stale() {
    let a = NatsAuth::with_capacity(KEY.to_vec(), 100);
    let fast = a.sign_at("s", b"x", NOW + 30_000, [255u8; 16]);
    assert!(a.verify_at("s", &fast, NOW).is_ok());
    let mut honest = Vec::new();
    for i in 0..200u32 {
        let mut n = [0u8; 16];
        n[..4].copy_from_slice(&i.to_be_bytes());
        let ts = NOW + 1 + u64::from(i);
        let wire = a.sign_at("s", b"y", ts, n);
        assert!(
            a.verify_at("s", &wire, ts).is_ok(),
            "honest message {i} refused after a fast-clock message"
        );
        honest.push((ts, wire));
    }
    // the bound still holds and no replay is accepted: the fast message and the recent honest ones are
    // replays, the old evicted ones are stale
    let (last_ts, last) = honest.last().unwrap();
    assert_eq!(a.verify_at("s", last, *last_ts), Err(AuthError::Replayed));
    assert_eq!(
        a.verify_at("s", &fast, *last_ts),
        Err(AuthError::Replayed),
        "the fast message is still remembered"
    );
    let (_, first) = &honest[0];
    assert_eq!(a.verify_at("s", first, *last_ts), Err(AuthError::Stale));
    assert!(a.replay_len() <= 100, "bounded: {}", a.replay_len());
}
