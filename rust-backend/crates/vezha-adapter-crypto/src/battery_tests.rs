//! The battery of rulebook 810.1.3 / 701.4 for the secret cipher: a round trip, the SHAPE of the envelope, the additional data (checked
//! against an independent derivation made with `ring` directly in the test, from the profile's text), tamper (every character, every
//! bit), another context, another key, a rewritten key id, rotation, a removed key, nonce uniqueness over a million seals and under
//! threads, a failing random source, truncated / garbage / empty / huge envelopes, a secret that is not UTF-8, and that no error, no
//! `Debug` and no panic message holds the secret, the context, the envelope or the key. The contract suite of the port runs at the end.

use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use vezha_application::secret_cipher::{MAX_SEALED_BYTES, MAX_SECRET_BYTES};
use vezha_application::testing::port_contract_secret_cipher;
use vezha_application::{SecretCipher, SecretError};

use crate::cipher::{MAX_CONTEXT_BYTES, NonceSource};
use crate::keys_tests::random_key;
use crate::{AesGcmCipher, KeyRing, envelope_key_id};

const CONTEXT: &str = "cluster/00000000-0000-0000-0000-0000000000c1/channel/00000000-0000-0000-0000-000000000e01/token";
const SECRET: &str = "s3cr3t-Canary-ü-💥-5c1e7a09b2:with spaces and 'quotes' \"too\"";

fn ring_of(entries: &[(&str, [u8; 32])]) -> KeyRing {
    let text = entries
        .iter()
        .map(|(id, key)| format!("{id}:{}", STANDARD.encode(key)))
        .collect::<Vec<_>>()
        .join(",");
    KeyRing::parse(&text).expect("a key ring")
}

fn cipher_of(entries: &[(&str, [u8; 32])]) -> AesGcmCipher {
    AesGcmCipher::new(ring_of(entries))
}

/// A nonce source that hands out the nonces it was given, in order, then fails.
struct Scripted(Mutex<Vec<[u8; 12]>>);

impl NonceSource for Scripted {
    fn fill(&self, nonce: &mut [u8; 12]) -> bool {
        let mut nonces = self.0.lock().unwrap();
        if nonces.is_empty() {
            return false;
        }
        *nonce = nonces.remove(0);
        true
    }
}

fn scripted(keys: KeyRing, nonces: Vec<[u8; 12]>) -> AesGcmCipher {
    AesGcmCipher::with_nonces(keys, Box::new(Scripted(Mutex::new(nonces))))
}

// ---------------------------------------------------------------------------------------------------------------------
// the profile, spelled out independently of the crate
// ---------------------------------------------------------------------------------------------------------------------

/// The data key of `master` for `key_id`, derived with `ring::hkdf` from the profile's TEXT (not from the crate's constants): HKDF-SHA-256,
/// salt `vezha/secret-cipher/v1/salt`, info `vezha/secret-cipher/v1/aes-256-gcm/<key id>`, 32 bytes.
fn independent_data_key(master: &[u8; 32], key_id: &str) -> LessSafeKey {
    struct Len32;
    impl hkdf::KeyType for Len32 {
        fn len(&self) -> usize {
            32
        }
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"vezha/secret-cipher/v1/salt").extract(master);
    let info = format!("vezha/secret-cipher/v1/aes-256-gcm/{key_id}").into_bytes();
    let info = [info.as_slice()];
    let mut derived = [0u8; 32];
    prk.expand(&info, Len32)
        .unwrap()
        .fill(&mut derived)
        .unwrap();
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &derived).unwrap())
}

fn independent_open(master: &[u8; 32], key_id: &str, aad: &str, envelope: &str) -> Option<Vec<u8>> {
    let mut parts = envelope.splitn(3, '.');
    assert_eq!(parts.next(), Some("vz1"));
    assert_eq!(parts.next(), Some(key_id));
    let raw = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
    let (nonce, body) = raw.split_at(12);
    let mut buffer = body.to_vec();
    let plain = independent_data_key(master, key_id)
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).unwrap(),
            Aad::from(aad.as_bytes()),
            &mut buffer,
        )
        .ok()?
        .to_vec();
    Some(plain)
}

#[test]
fn the_envelope_is_the_profile_and_nothing_else() {
    let master = random_key();
    let nonce = [7u8; 12];
    let cipher = scripted(ring_of(&[("k1", master)]), vec![nonce]);
    let sealed = cipher.seal(CONTEXT, SECRET).unwrap();
    // vz1.<key id>.<base64url(nonce || ciphertext || tag)>
    let parts: Vec<&str> = sealed.split('.').collect();
    assert_eq!(
        (parts.len(), parts[0], parts[1]),
        (3, "vz1", "k1"),
        "{sealed}"
    );
    let raw = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    assert_eq!(&raw[..12], &nonce, "the nonce leads the body");
    assert_eq!(
        raw.len(),
        12 + SECRET.len() + 16,
        "nonce, ciphertext, a 128-bit tag"
    );
    assert!(!sealed.contains(SECRET) && !sealed.contains("Canary"));
    // an independent open, with the AAD of the profile: vz1|<key id>|<context>
    assert_eq!(
        independent_open(&master, "k1", &format!("vz1|k1|{CONTEXT}"), &sealed).as_deref(),
        Some(SECRET.as_bytes()),
        "the profile's own AAD, key derivation and layout open it"
    );
    // and each ingredient is needed: another version word, key id or context in the AAD does not
    for wrong in [
        format!("vz2|k1|{CONTEXT}"),
        format!("vz1|k2|{CONTEXT}"),
        format!("vz1|k1|{CONTEXT}x"),
        format!("vz1|k1|{}", CONTEXT.replace("cluster", "clusteR")),
        "vz1|k1|".to_string(),
        format!("vz1|{CONTEXT}"),
        CONTEXT.to_string(),
    ] {
        assert_eq!(
            independent_open(&master, "k1", &wrong, &sealed),
            None,
            "{wrong}"
        );
    }
    // the key derivation is part of the profile: the master itself used as the key does not open it
    let mut buffer = raw[12..].to_vec();
    let direct = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &master).unwrap());
    assert!(
        direct
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(format!("vz1|k1|{CONTEXT}").as_bytes()),
                &mut buffer
            )
            .is_err(),
        "the data key is derived from the master, the master is not the data key"
    );
}

#[test]
fn a_secret_round_trips_in_every_size_and_shape() {
    let cipher = cipher_of(&[("k1", random_key())]);
    for secret in [
        "".to_string(),
        "a".to_string(),
        SECRET.to_string(),
        "ü".repeat(100),
        "💥".to_string(),
        "line one\nline two\r\n\ttabbed".to_string(),
        "\u{0}nul inside\u{0}".to_string(),
        "x".repeat(MAX_SECRET_BYTES),
    ] {
        let sealed = cipher.seal(CONTEXT, &secret).unwrap();
        assert!(sealed.len() <= MAX_SEALED_BYTES);
        assert!(
            sealed.bytes().all(|b| b.is_ascii_graphic()),
            "printable, no white space"
        );
        assert_eq!(
            cipher.open(CONTEXT, &sealed).as_deref(),
            Ok(secret.as_str())
        );
    }
    assert_eq!(
        cipher.seal(CONTEXT, &"x".repeat(MAX_SECRET_BYTES + 1)),
        Err(SecretError::TooLong)
    );
    assert_eq!(
        cipher.seal(CONTEXT, &"é".repeat(MAX_SECRET_BYTES / 2 + 1)),
        Err(SecretError::TooLong),
        "the cap is in bytes"
    );
}

#[test]
fn the_largest_secret_is_an_envelope_inside_the_cap_and_an_envelope_over_it_is_not_decoded() {
    let cipher = cipher_of(&[("k1", random_key())]);
    let sealed = cipher.seal(CONTEXT, &"x".repeat(MAX_SECRET_BYTES)).unwrap();
    assert!(sealed.len() < MAX_SEALED_BYTES / 2, "{}", sealed.len());
    // one byte over the cap of an envelope, a megabyte, ten megabytes: refused before any decoding, in no time
    for size in [MAX_SEALED_BYTES + 1, 1 << 20, 10 << 20] {
        let huge = format!("vz1.k1.{}", "A".repeat(size));
        assert_eq!(cipher.open(CONTEXT, &huge), Err(SecretError::Unreadable));
    }
    // exactly at the cap it is read (and fails on the tag, not on the size)
    let at_cap = format!("vz1.k1.{}", "A".repeat(MAX_SEALED_BYTES - "vz1.k1.".len()));
    assert_eq!(cipher.open(CONTEXT, &at_cap), Err(SecretError::Unreadable));
    assert_eq!(cipher.stats().open_failed, 4);
    assert_eq!(cipher.stats().unknown_key, 0, "a size refusal names no key");
}

#[test]
fn a_context_longer_than_the_cap_is_a_failed_seal() {
    let cipher = cipher_of(&[("k1", random_key())]);
    assert!(cipher.seal(&"c".repeat(MAX_CONTEXT_BYTES), "v").is_ok());
    assert_eq!(
        cipher.seal(&"c".repeat(MAX_CONTEXT_BYTES + 1), "v"),
        Err(SecretError::Failed)
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// tamper
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn every_character_of_an_envelope_changed_is_refused() {
    let cipher = cipher_of(&[("k1", random_key())]);
    let sealed = cipher.seal(CONTEXT, SECRET).unwrap();
    let chars: Vec<char> = sealed.chars().collect();
    let mut tried = 0;
    for at in 0..chars.len() {
        for replacement in ['A', 'B', 'z', '0', '-', '_', '!', '.', ' ', 'é', '\u{0}'] {
            if replacement == chars[at] {
                continue;
            }
            let mut changed = chars.clone();
            changed[at] = replacement;
            let changed: String = changed.into_iter().collect();
            assert_eq!(
                cipher.open(CONTEXT, &changed),
                Err(SecretError::Unreadable),
                "character {at} -> {replacement:?}"
            );
            tried += 1;
        }
    }
    assert!(tried > 1000, "{tried}");
    // the unchanged envelope still opens
    assert_eq!(cipher.open(CONTEXT, &sealed).as_deref(), Ok(SECRET));
}

#[test]
fn every_bit_of_the_nonce_the_ciphertext_and_the_tag_flipped_is_refused() {
    let cipher = cipher_of(&[("k1", random_key())]);
    let sealed = cipher.seal(CONTEXT, SECRET).unwrap();
    let body = sealed.strip_prefix("vz1.k1.").unwrap();
    let raw = URL_SAFE_NO_PAD.decode(body).unwrap();
    let mut flipped = 0;
    for at in 0..raw.len() {
        for bit in 0..8 {
            let mut changed = raw.clone();
            changed[at] ^= 1 << bit;
            let envelope = format!("vz1.k1.{}", URL_SAFE_NO_PAD.encode(&changed));
            assert_eq!(
                cipher.open(CONTEXT, &envelope),
                Err(SecretError::Unreadable),
                "byte {at} bit {bit} (nonce 0..12, tag the last 16)"
            );
            flipped += 1;
        }
    }
    assert_eq!(flipped, raw.len() * 8);
    // a byte appended or removed anywhere
    for at in 0..=raw.len() {
        let mut longer = raw.clone();
        longer.insert(at, 0x5a);
        assert_eq!(
            cipher.open(
                CONTEXT,
                &format!("vz1.k1.{}", URL_SAFE_NO_PAD.encode(&longer))
            ),
            Err(SecretError::Unreadable),
            "a byte inserted at {at}"
        );
    }
    for at in 0..raw.len() {
        let mut shorter = raw.clone();
        shorter.remove(at);
        assert_eq!(
            cipher.open(
                CONTEXT,
                &format!("vz1.k1.{}", URL_SAFE_NO_PAD.encode(&shorter))
            ),
            Err(SecretError::Unreadable),
            "a byte removed at {at}"
        );
    }
}

#[test]
fn the_decoding_is_strict_so_an_envelope_has_one_spelling() {
    let cipher = cipher_of(&[("k1", random_key())]);
    // a secret whose body length leaves unused bits in the last base64 character
    for secret in ["", "a", "ab", "abc", "abcd"] {
        let sealed = cipher.seal(CONTEXT, secret).unwrap();
        let body = sealed.strip_prefix("vz1.k1.").unwrap();
        let alphabet: Vec<char> = ('A'..='Z')
            .chain('a'..='z')
            .chain('0'..='9')
            .chain(['-', '_'])
            .collect();
        let last = body.chars().last().unwrap();
        let mut accepted_spellings = 0;
        for replacement in &alphabet {
            let spelled = format!("vz1.k1.{}{replacement}", &body[..body.len() - 1]);
            if cipher.open(CONTEXT, &spelled).is_ok() {
                accepted_spellings += 1;
                assert_eq!(
                    *replacement, last,
                    "another last character opens the same envelope"
                );
            }
        }
        assert_eq!(
            accepted_spellings, 1,
            "exactly one spelling of {secret:?} opens"
        );
        // padding, the standard alphabet and white space are not part of the format
        assert!(cipher.open(CONTEXT, &format!("{sealed}=")).is_err());
        assert!(cipher.open(CONTEXT, &format!(" {sealed}")).is_err());
        assert!(cipher.open(CONTEXT, &format!("{sealed}\n")).is_err());
        let swapped = format!("vz1.k1.{}", body.replace('-', "+").replace('_', "/"));
        if body.contains(['-', '_']) {
            assert!(
                cipher.open(CONTEXT, &swapped).is_err(),
                "the standard alphabet is not the format's"
            );
        }
    }
}

#[test]
fn truncated_garbage_empty_and_foreign_texts_are_unreadable() {
    let cipher = cipher_of(&[("k1", random_key())]);
    let sealed = cipher.seal(CONTEXT, SECRET).unwrap();
    for cut in 0..sealed.len() {
        assert_eq!(
            cipher.open(CONTEXT, &sealed[..cut]),
            Err(SecretError::Unreadable),
            "cut at {cut}"
        );
    }
    let body = sealed.strip_prefix("vz1.k1.").unwrap();
    for text in [
        String::new(),
        " ".to_string(),
        ".".to_string(),
        "..".to_string(),
        "vz1".to_string(),
        "vz1.".to_string(),
        "vz1..".to_string(),
        "vz1.k1".to_string(),
        "vz1.k1.".to_string(),
        "vz1.k1.AAAA".to_string(),
        format!("vz2.k1.{body}"),
        format!("VZ1.k1.{body}"),
        format!("vz1.K1.{body}"),
        format!("vz1.k1.{body}.{body}"),
        format!("vz1.k1.{body}."),
        format!("vz1.k1..{body}"),
        format!("vz1.{body}"),
        format!("vz1.k1,{body}"),
        body.to_string(),
        SECRET.to_string(),
        "\u{0}".to_string(),
        "🔒".repeat(40),
        "null".to_string(),
        "{\"a\":1}".to_string(),
        "tc1.0000000000000001.00.0000000000000000".to_string(),
        format!("vz1.k1.{}", "A".repeat(27)),
        format!("vz1.k1.{}", "A".repeat(28)),
        format!("vz1.k1.{}", "A".repeat(37)),
        format!("vz1.k1.{}", "A".repeat(38)),
        format!("vz1.k1.{}", "A".repeat(100)),
    ] {
        assert_eq!(
            cipher.open(CONTEXT, &text),
            Err(SecretError::Unreadable),
            "{text:?}"
        );
    }
    assert_eq!(cipher.open(CONTEXT, &sealed).as_deref(), Ok(SECRET));
}

#[test]
fn a_secret_that_decrypts_to_bytes_that_are_not_text_is_unreadable() {
    let master = random_key();
    let cipher = cipher_of(&[("k1", master)]);
    // an envelope made with the primitives under the right AAD whose plaintext is not UTF-8: it authenticates, and is still refused
    let nonce = [9u8; 12];
    let aad = format!("vz1|k1|{CONTEXT}");
    let key = independent_data_key(&master, "k1");
    let mut buffer = vec![0xff, 0xfe, 0xfd];
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad.as_bytes()),
        &mut buffer,
    )
    .unwrap();
    let mut raw = nonce.to_vec();
    raw.extend(buffer);
    let envelope = format!("vz1.k1.{}", URL_SAFE_NO_PAD.encode(raw));
    assert_eq!(
        cipher.open(CONTEXT, &envelope),
        Err(SecretError::Unreadable)
    );
    assert_eq!(cipher.stats().open_failed, 1);
}

// ---------------------------------------------------------------------------------------------------------------------
// the context
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_sealed_value_moved_to_another_cluster_channel_or_field_does_not_open() {
    let cipher = cipher_of(&[("k1", random_key())]);
    let sealed = cipher.seal(CONTEXT, SECRET).unwrap();
    for moved in [
        // another cluster, another channel, another field
        CONTEXT.replace("0c1", "0c2"),
        CONTEXT.replace("e01", "e02"),
        CONTEXT.replace("token", "secret"),
        // the parts in another order, a part dropped, the context of the old design, nothing, a prefix, a suffix, other case
        "channel/00000000-0000-0000-0000-000000000e01/token".to_string(),
        "cluster/00000000-0000-0000-0000-0000000000c1/token".to_string(),
        String::new(),
        CONTEXT[..CONTEXT.len() - 1].to_string(),
        format!("{CONTEXT}/"),
        format!(" {CONTEXT}"),
        CONTEXT.to_uppercase(),
        CONTEXT.replace('/', "|"),
    ] {
        assert_eq!(
            cipher.open(&moved, &sealed),
            Err(SecretError::Unreadable),
            "{moved}"
        );
    }
    assert_eq!(cipher.open(CONTEXT, &sealed).as_deref(), Ok(SECRET));
}

#[test]
fn two_seals_of_one_value_in_one_context_differ_and_both_open() {
    let cipher = cipher_of(&[("k1", random_key())]);
    let a = cipher.seal(CONTEXT, SECRET).unwrap();
    let b = cipher.seal(CONTEXT, SECRET).unwrap();
    assert_ne!(a, b);
    assert_eq!(cipher.open(CONTEXT, &a).as_deref(), Ok(SECRET));
    assert_eq!(cipher.open(CONTEXT, &b).as_deref(), Ok(SECRET));
    // not even the nonce is shared
    assert_ne!(a["vz1.k1.".len()..][..16], b["vz1.k1.".len()..][..16]);
}

// ---------------------------------------------------------------------------------------------------------------------
// keys: another key, a rewritten key id, rotation, a removed key
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn another_key_opens_nothing_and_a_rewritten_key_id_opens_nothing() {
    let (k1, k2) = (random_key(), random_key());
    let a = cipher_of(&[("k1", k1), ("k2", k2)]);
    let sealed_under_k1 = a.seal(CONTEXT, SECRET).unwrap();
    assert_eq!(envelope_key_id(&sealed_under_k1), Some("k1"));
    // a cipher whose only key is another one under the same id
    let other = cipher_of(&[("k1", random_key())]);
    assert_eq!(
        other.open(CONTEXT, &sealed_under_k1),
        Err(SecretError::Unreadable)
    );
    // the id rewritten to a key that IS configured: the tag fails (the id is in the AAD and in the derivation)
    let rewritten = sealed_under_k1.replacen("vz1.k1.", "vz1.k2.", 1);
    assert_eq!(envelope_key_id(&rewritten), Some("k2"));
    assert_eq!(a.open(CONTEXT, &rewritten), Err(SecretError::Unreadable));
    // and the same master under two ids does not open across them either (the id is an input of the key)
    let same_master_two_ids = cipher_of(&[("a1", k1)]);
    let renamed = cipher_of(&[("b1", k1)]);
    let sealed = same_master_two_ids.seal(CONTEXT, SECRET).unwrap();
    assert_eq!(
        renamed.open(CONTEXT, &sealed.replacen("vz1.a1.", "vz1.b1.", 1)),
        Err(SecretError::Unreadable)
    );
}

#[test]
fn rotation_new_seals_use_the_primary_old_envelopes_still_open_and_a_removed_key_does_not() {
    let (k1, k2) = (random_key(), random_key());
    // before: one key
    let before = cipher_of(&[("k1", k1)]);
    let old = before.seal(CONTEXT, SECRET).unwrap();
    assert_eq!(envelope_key_id(&old), Some("k1"));
    // rotation: k2 is the primary, k1 only opens
    let during = cipher_of(&[("k2", k2), ("k1", k1)]);
    assert_eq!(during.primary_key_id(), "k2");
    assert_eq!(
        during.open(CONTEXT, &old).as_deref(),
        Ok(SECRET),
        "an old envelope opens"
    );
    let fresh = during.seal(CONTEXT, SECRET).unwrap();
    assert_eq!(
        envelope_key_id(&fresh),
        Some("k2"),
        "a new seal is under the primary"
    );
    // the re-seal pass: open, then seal again; the count of envelopes that still name the old key goes to 0
    let mut stored = vec![
        old.clone(),
        fresh.clone(),
        before.seal(CONTEXT, "other").unwrap(),
    ];
    let naming_k1 = |rows: &[String]| {
        rows.iter()
            .filter(|r| envelope_key_id(r) == Some("k1"))
            .count()
    };
    assert_eq!(naming_k1(&stored), 2);
    for row in &mut stored {
        let plain = during.open(CONTEXT, row).unwrap();
        *row = during.seal(CONTEXT, &plain).unwrap();
    }
    assert_eq!(
        naming_k1(&stored),
        0,
        "no envelope names the old key after the pass"
    );
    // after: k1 destroyed, k2 only
    let after = cipher_of(&[("k2", k2)]);
    assert_eq!(after.open(CONTEXT, &stored[0]).as_deref(), Ok(SECRET));
    assert_eq!(
        after.open(CONTEXT, &old),
        Err(SecretError::Unreadable),
        "the removed key opens nothing"
    );
    assert_eq!(
        after.stats().unknown_key,
        1,
        "the operator can see that a key id is missing"
    );
    // the older cipher cannot read what the new primary sealed (a rollback without the new key)
    assert_eq!(before.open(CONTEXT, &fresh), Err(SecretError::Unreadable));
}

#[test]
fn the_envelope_key_id_is_read_without_opening() {
    assert_eq!(envelope_key_id("vz1.k1.AAAA"), Some("k1"));
    assert_eq!(envelope_key_id("vz1.old-3_x.AAAA"), Some("old-3_x"));
    for text in [
        "",
        "vz1",
        "vz1.",
        "vz1..x",
        "vz2.k1.x",
        "vz1.K1.x",
        "vz1.k1",
        "k1.x",
        "vz1.seventeen-chars-xx.x",
    ] {
        assert_eq!(envelope_key_id(text), None, "{text:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the nonce
// ---------------------------------------------------------------------------------------------------------------------

fn nonce_of_envelope(sealed: &str) -> u128 {
    // the nonce is the first twelve bytes of the body, that is its first sixteen characters
    let body = sealed.strip_prefix("vz1.k1.").unwrap();
    let raw = URL_SAFE_NO_PAD.decode(&body[..16]).unwrap();
    let mut bytes = [0u8; 16];
    bytes[4..].copy_from_slice(&raw);
    u128::from_be_bytes(bytes)
}

#[test]
fn a_million_seals_repeat_no_nonce() {
    let cipher = cipher_of(&[("k1", random_key())]);
    let mut nonces: Vec<u128> = Vec::with_capacity(1_000_000);
    for _ in 0..1_000_000 {
        nonces.push(nonce_of_envelope(&cipher.seal("c", "v").unwrap()));
    }
    nonces.sort_unstable();
    let repeats = nonces.windows(2).filter(|pair| pair[0] == pair[1]).count();
    assert_eq!(repeats, 0, "a repeated 96-bit nonce under one key");
    assert_eq!(cipher.stats().sealed, 1_000_000);
    // random, not a counter: the nonces are spread over the space, not consecutive
    let spread = nonces
        .windows(2)
        .filter(|pair| pair[1] - pair[0] == 1)
        .count();
    assert!(
        spread < 3,
        "{spread} consecutive nonces: a counter, not a random source"
    );
    // and the bits are all used: the top bit of the first byte is set about half the time
    let high = nonces.iter().filter(|n| (**n >> 95) & 1 == 1).count();
    assert!((400_000..600_000).contains(&high), "{high}");
}

#[test]
fn nonces_are_unique_across_threads_and_every_envelope_opens() {
    let cipher = std::sync::Arc::new(cipher_of(&[("k1", random_key())]));
    let handles: Vec<_> = (0..8)
        .map(|t| {
            let cipher = cipher.clone();
            std::thread::spawn(move || {
                (0..5_000)
                    .map(|n| {
                        let value = format!("secret {t}/{n}");
                        let sealed = cipher.seal("ctx", &value).unwrap();
                        assert_eq!(cipher.open("ctx", &sealed).as_deref(), Ok(value.as_str()));
                        nonce_of_envelope(&sealed)
                    })
                    .collect::<Vec<u128>>()
            })
        })
        .collect();
    let mut all: Vec<u128> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    assert_eq!(all.len(), 40_000);
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), 40_000, "a nonce repeated across threads");
    let stats = cipher.stats();
    assert_eq!(
        (stats.sealed, stats.opened, stats.open_failed),
        (40_000, 40_000, 0)
    );
}

#[test]
fn a_failing_random_source_is_a_failed_seal_and_never_an_envelope() {
    let keys = ring_of(&[("k1", random_key())]);
    // two nonces, then the source is gone
    let cipher = scripted(keys, vec![[1u8; 12], [2u8; 12]]);
    assert!(cipher.seal(CONTEXT, SECRET).is_ok());
    assert!(cipher.seal(CONTEXT, SECRET).is_ok());
    for _ in 0..3 {
        assert_eq!(cipher.seal(CONTEXT, SECRET), Err(SecretError::Failed));
    }
    assert_eq!(
        cipher.stats().sealed,
        2,
        "a refused seal is not counted as a seal"
    );
    // the cap and the empty-key checks come before the source is asked: a too long secret is still `TooLong`
    assert_eq!(
        cipher.seal(CONTEXT, &"x".repeat(MAX_SECRET_BYTES + 1)),
        Err(SecretError::TooLong)
    );
}

#[test]
fn a_process_seals_at_most_the_recorded_limit_under_its_key_and_opens_on() {
    use crate::SEALS_PER_KEY_PER_PROCESS;
    assert_eq!(
        SEALS_PER_KEY_PER_PROCESS,
        1 << 22,
        "the recorded usage limit of the profile (2^22 per process, 2^32 per key)"
    );
    let cipher = cipher_of(&[("k1", random_key())]).with_seal_limit(3);
    let sealed: Vec<String> = (0..3)
        .map(|n| cipher.seal(CONTEXT, &format!("v{n}")).unwrap())
        .collect();
    for _ in 0..5 {
        assert_eq!(
            cipher.seal(CONTEXT, "one more"),
            Err(SecretError::Failed),
            "the limit is reached: fail closed"
        );
    }
    // a refused seal is not counted, and what was sealed still opens
    assert_eq!(cipher.stats().sealed, 3);
    for (n, envelope) in sealed.iter().enumerate() {
        assert_eq!(
            cipher.open(CONTEXT, envelope).as_deref(),
            Ok(format!("v{n}").as_str())
        );
    }
    // the size checks still come first: a secret that is too long is `TooLong`, not the limit's failure
    assert_eq!(
        cipher.seal(CONTEXT, &"x".repeat(MAX_SECRET_BYTES + 1)),
        Err(SecretError::TooLong)
    );
    // a restart (a new cipher, under a new primary key after a rotation) starts again
    let next = cipher_of(&[("k2", random_key())]).with_seal_limit(3);
    assert!(next.seal(CONTEXT, "fresh").is_ok());
}

// ---------------------------------------------------------------------------------------------------------------------
// nothing leaks
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn no_error_no_debug_and_no_counter_holds_the_secret_the_context_the_envelope_or_the_key() {
    let master = random_key();
    let encoded_key = STANDARD.encode(master);
    let cipher = cipher_of(&[("k1", master)]);
    let sealed = cipher.seal(CONTEXT, SECRET).unwrap();
    let mut shown = String::new();
    // every kind of failure, with the canaries in every argument
    let wrong_context = format!("{CONTEXT}-canary-ctx-91d3");
    for result in [
        cipher.open(&wrong_context, &sealed),
        cipher.open(CONTEXT, &format!("{sealed}x")),
        cipher.open(CONTEXT, &sealed.replace("vz1.k1.", "vz1.k9.")),
        cipher.open(CONTEXT, SECRET),
        cipher.seal(&"c".repeat(MAX_CONTEXT_BYTES + 1), SECRET),
        cipher.seal(
            CONTEXT,
            &format!("{SECRET}{}", "x".repeat(MAX_SECRET_BYTES)),
        ),
    ] {
        let error = result.expect_err("a failure");
        shown.push_str(&format!("{error} {error:?} {}\n", error.as_str()));
    }
    shown.push_str(&format!("{cipher:?} {cipher:#?} {:?}\n", cipher.stats()));
    for canary in [
        SECRET,
        "Canary",
        "canary-ctx",
        "00000000-0000-0000-0000-0000000000c1",
        &encoded_key[..20],
        &sealed[8..40],
    ] {
        assert!(!shown.contains(canary), "`{canary}` is in: {shown}");
    }
}

#[test]
fn a_panic_message_of_a_failed_open_would_hold_nothing_either() {
    // the cipher never panics on bad input (no unwrap on input): the whole corpus of the battery above went through `open` and returned
    // an error each time; this one asserts the same for inputs of every length around the format's limits
    let cipher = cipher_of(&[("k1", random_key())]);
    for length in 0..200 {
        let text = format!("vz1.k1.{}", "A".repeat(length));
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cipher.open(CONTEXT, &text)));
        assert_eq!(
            result.expect("no panic"),
            Err(SecretError::Unreadable),
            "{length}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the stats
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_counters_count_what_happened() {
    let cipher = cipher_of(&[("k1", random_key())]);
    assert_eq!(cipher.stats(), crate::CipherStats::default());
    let sealed = cipher.seal(CONTEXT, SECRET).unwrap();
    cipher.open(CONTEXT, &sealed).unwrap();
    cipher.open(CONTEXT, &sealed).unwrap();
    let _ = cipher.open("another", &sealed);
    let _ = cipher.open(CONTEXT, "garbage");
    let _ = cipher.open(CONTEXT, &sealed.replace("vz1.k1.", "vz1.k7."));
    let _ = cipher.seal(CONTEXT, &"x".repeat(MAX_SECRET_BYTES + 1));
    assert_eq!(
        cipher.stats(),
        crate::CipherStats {
            sealed: 1,
            opened: 2,
            open_failed: 3,
            unknown_key: 1
        }
    );
    assert_eq!(cipher.key_ids(), ["k1"]);
}

// ---------------------------------------------------------------------------------------------------------------------
// the contract of the port
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_real_cipher_passes_the_contract_suite_of_the_port() {
    let cipher = cipher_of(&[("k1", random_key())]);
    let other = cipher_of(&[("k1", random_key())]);
    port_contract_secret_cipher(&cipher, &other);
    // another key under ANOTHER id too
    let other_id = cipher_of(&[("k2", random_key())]);
    port_contract_secret_cipher(&cipher, &other_id);
    // a ring of several keys behaves as the primary alone
    let rotated = cipher_of(&[("k3", random_key()), ("k1", random_key())]);
    port_contract_secret_cipher(&rotated, &other);
}

#[test]
fn the_cipher_is_a_secret_cipher_behind_the_port_and_is_shareable() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<AesGcmCipher>();
    let cipher: std::sync::Arc<dyn SecretCipher> =
        std::sync::Arc::new(cipher_of(&[("k1", random_key())]));
    let sealed = cipher.seal("c", "v").unwrap();
    assert_eq!(cipher.open("c", &sealed).as_deref(), Ok("v"));
}
