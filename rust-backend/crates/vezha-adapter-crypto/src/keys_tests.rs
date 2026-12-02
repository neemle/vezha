//! The key configuration: what is accepted and what is refused, and that the refusal names the problem and never the key.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};

use crate::{KeyConfigErrorKind as Kind, KeyRing, MAX_KEYS, MIN_DISTINCT_BYTES};

/// 32 random bytes from the system CSPRNG (a test key is made at the time of the test, never written down).
pub(crate) fn random_key() -> [u8; 32] {
    let rng = SystemRandom::new();
    loop {
        let mut key = [0u8; 32];
        rng.fill(&mut key).expect("the system random source");
        // a random key has about 31 different bytes; this loop is for the one run in 10^15 that does not
        if crate::keys::MIN_DISTINCT_BYTES
            <= key.iter().collect::<std::collections::BTreeSet<_>>().len()
        {
            return key;
        }
    }
}

pub(crate) fn random_entry(id: &str) -> String {
    format!("{id}:{}", STANDARD.encode(random_key()))
}

fn error_of(text: &str) -> crate::KeyConfigError {
    KeyRing::parse(text).expect_err("this configuration must be refused")
}

#[test]
fn a_ring_is_made_of_entries_and_the_first_is_the_primary() {
    let text = format!(
        "{}, {}\n{}",
        random_entry("k2"),
        random_entry("k1"),
        random_entry("old-3")
    );
    let ring = KeyRing::parse(&text).expect("three keys");
    assert_eq!(ring.primary_key_id(), "k2");
    assert_eq!(ring.key_ids(), ["k2", "k1", "old-3"]);
    assert!(ring.get("k1").is_some() && ring.get("nope").is_none());
    // one entry is enough, and the separators are commas and any white space
    assert_eq!(
        KeyRing::parse(&random_entry("only")).unwrap().key_ids(),
        ["only"]
    );
    let tabs = format!("{}\t{}", random_entry("a"), random_entry("b"));
    assert_eq!(KeyRing::parse(&tabs).unwrap().key_ids(), ["a", "b"]);
    let leading = format!(" , {} ,, ", random_entry("a"));
    assert_eq!(KeyRing::parse(&leading).unwrap().key_ids(), ["a"]);
}

#[test]
fn the_four_spellings_of_a_key_are_accepted_and_mean_the_same_key() {
    let key = random_key();
    let cipher_of = |encoded: String| {
        let ring = KeyRing::parse(&format!("k1:{encoded}")).expect("a spelling of a key");
        crate::AesGcmCipher::new(ring)
    };
    use vezha_application::SecretCipher;
    let standard = cipher_of(STANDARD.encode(key));
    let sealed = standard.seal("ctx", "value").unwrap();
    for encoded in [
        STANDARD_NO_PAD.encode(key),
        URL_SAFE.encode(key),
        URL_SAFE_NO_PAD.encode(key),
    ] {
        assert_eq!(
            cipher_of(encoded).open("ctx", &sealed).as_deref(),
            Ok("value")
        );
    }
}

#[test]
fn a_key_that_is_not_thirty_two_bytes_is_refused() {
    for length in [0usize, 1, 16, 24, 31, 33, 48, 64] {
        let mut bytes = vec![0u8; length];
        SystemRandom::new().fill(&mut bytes).unwrap();
        let err = error_of(&format!("k1:{}", STANDARD.encode(&bytes)));
        // an empty key is an empty text after the colon: not an entry at all, the others are the wrong length
        assert!(
            matches!(
                err.kind,
                Kind::WrongLength | Kind::BadEncoding | Kind::NotKeyIdAndKey
            ),
            "{length}: {err:?}"
        );
        if length != 0 {
            assert_eq!(
                (err.kind, err.entry),
                (Kind::WrongLength, Some(1)),
                "{length}"
            );
        }
    }
}

#[test]
fn an_all_zero_key_and_a_key_with_few_different_bytes_are_refused() {
    let zeros = STANDARD.encode([0u8; 32]);
    assert_eq!(error_of(&format!("k1:{zeros}")).kind, Kind::WeakKey);
    let ones = STANDARD.encode([0xffu8; 32]);
    assert_eq!(error_of(&format!("k1:{ones}")).kind, Kind::WeakKey);
    // a typed pattern: the bytes 0..4 repeated
    let pattern: Vec<u8> = (0..32).map(|i| (i % 4) as u8).collect();
    assert_eq!(
        error_of(&format!("k1:{}", STANDARD.encode(&pattern))).kind,
        Kind::WeakKey
    );
    // the edge: MIN_DISTINCT_BYTES - 1 different values is refused, MIN_DISTINCT_BYTES is accepted
    let edge = |distinct: usize| -> String {
        let bytes: Vec<u8> = (0..32).map(|i| (i % distinct) as u8 + 1).collect();
        format!("k1:{}", STANDARD.encode(bytes))
    };
    assert_eq!(MIN_DISTINCT_BYTES, 8);
    assert_eq!(error_of(&edge(MIN_DISTINCT_BYTES - 1)).kind, Kind::WeakKey);
    assert!(KeyRing::parse(&edge(MIN_DISTINCT_BYTES)).is_ok());
    // a weak key in the second entry names the second entry
    let err = error_of(&format!("{} k2:{zeros}", random_entry("k1")));
    assert_eq!((err.kind, err.entry), (Kind::WeakKey, Some(2)));
}

#[test]
fn a_configuration_that_is_not_one_is_refused_with_the_name_of_the_problem() {
    let good = random_entry("k1");
    for (text, kind, entry) in [
        ("", Kind::Empty, None),
        ("   \n\t , ,", Kind::Empty, None),
        ("justakey", Kind::NotKeyIdAndKey, Some(1)),
        (":AAAA", Kind::BadKeyId, Some(1)),
        ("K1:AAAA", Kind::BadKeyId, Some(1)),
        ("-k:AAAA", Kind::BadKeyId, Some(1)),
        ("k.1:AAAA", Kind::BadKeyId, Some(1)),
        ("k|1:AAAA", Kind::BadKeyId, Some(1)),
        ("sixteen-chars-ok:AAAA", Kind::WrongLength, Some(1)),
        ("seventeen-chars-xx:AAAA", Kind::BadKeyId, Some(1)),
        ("k1:!!!!", Kind::BadEncoding, Some(1)),
    ] {
        let err = error_of(text);
        assert_eq!((err.kind, err.entry), (kind, entry), "{text:?}");
    }
    // a good first entry, a bad second
    let err = error_of(&format!("{good} k2:%%%"));
    assert_eq!((err.kind, err.entry), (Kind::BadEncoding, Some(2)));
    // padding in the middle of a key, a key with a stray character
    let key = STANDARD.encode(random_key());
    let spoilt = format!("k1:{}==", &key[..key.len() - 1]);
    assert_eq!(error_of(&spoilt).kind, Kind::BadEncoding);
}

#[test]
fn a_repeated_key_id_and_a_repeated_key_are_refused() {
    let key = random_key();
    let a = format!("k1:{}", STANDARD.encode(key));
    assert_eq!(
        error_of(&format!("{a} k1:{}", STANDARD.encode(random_key()))).kind,
        Kind::DuplicateKeyId
    );
    // the same key under two ids is a rotation that rotates nothing (also in another spelling)
    let err = error_of(&format!("{a} k2:{}", URL_SAFE_NO_PAD.encode(key)));
    assert_eq!((err.kind, err.entry), (Kind::DuplicateKey, Some(2)));
}

#[test]
fn at_most_eight_keys() {
    let many = |n: usize| {
        (0..n)
            .map(|i| random_entry(&format!("k{i}")))
            .collect::<Vec<_>>()
            .join(",")
    };
    assert_eq!(MAX_KEYS, 8);
    assert_eq!(KeyRing::parse(&many(MAX_KEYS)).unwrap().key_ids().len(), 8);
    let err = error_of(&many(MAX_KEYS + 1));
    assert_eq!((err.kind, err.entry), (Kind::TooMany, None));
}

#[test]
fn a_refusal_and_the_debug_of_a_ring_never_hold_a_key() {
    let key = random_key();
    let encoded = STANDARD.encode(key);
    let urlsafe = URL_SAFE_NO_PAD.encode(key);
    // refusals about an entry that carries a real key
    for text in [
        format!("K1:{encoded}"),
        format!("k1:{encoded}x"),
        format!("k1:{encoded} k1:{encoded}"),
        format!("k1:{encoded} k2:{urlsafe}"),
    ] {
        let err = error_of(&text);
        let shown = format!("{err} {err:?}");
        assert!(
            !shown.contains(&encoded[..16]) && !shown.contains(&urlsafe[..16]),
            "{shown}"
        );
    }
    let ring = KeyRing::parse(&format!("k1:{encoded}")).unwrap();
    let shown = format!("{ring:?} {ring:#?}");
    assert!(
        !shown.contains(&encoded[..16]) && !shown.contains(&urlsafe[..16]),
        "{shown}"
    );
    assert!(shown.contains("k1"), "the ids are shown: {shown}");
    let cipher = crate::AesGcmCipher::new(ring);
    let shown = format!("{cipher:?} {cipher:#?}");
    assert!(
        !shown.contains(&encoded[..16]) && !shown.contains(&urlsafe[..16]),
        "{shown}"
    );
}
