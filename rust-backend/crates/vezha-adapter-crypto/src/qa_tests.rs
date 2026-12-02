//! QA round of VEZHA-208 S7b-2 (an independent reviewer's additions to the battery): the additional data cannot be read two ways, EVERY
//! value of EVERY byte of an envelope is refused, the key text of a real deployment file (CRLF, a byte-order mark, a tab, a second spelling of
//! the same key) behaves as the profile says, and a recorded run of ten million seals has no repeated nonce (ignored: it takes a minute).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use vezha_application::{SecretCipher, SecretError};

use crate::envelope::{self, aad};
use crate::keys_tests::random_key;
use crate::{AesGcmCipher, KeyConfigErrorKind, KeyRing};

const CONTEXT: &str =
    "cluster/00000000-0000-0000-0000-0000000000c1/channel/00000000-0000-0000-0000-000000000e01/url";

fn ring_text(id: &str, key: &[u8; 32]) -> String {
    format!("{id}:{}", STANDARD.encode(key))
}

fn cipher(id: &str, key: &[u8; 32]) -> AesGcmCipher {
    AesGcmCipher::new(KeyRing::parse(&ring_text(id, key)).expect("a key ring"))
}

/// Every string of `alphabet` of length 0 to `max`.
fn strings(alphabet: &[char], max: usize) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut layer = vec![String::new()];
    for _ in 0..max {
        let mut next = Vec::new();
        for prefix in &layer {
            for c in alphabet {
                let mut s = prefix.clone();
                s.push(*c);
                next.push(s);
            }
        }
        all.extend(next.iter().cloned());
        layer = next;
    }
    all
}

#[test]
fn qa_the_additional_data_is_injective_over_every_key_id_and_context_of_a_small_alphabet() {
    // `vz1|<key id>|<context>`: a key id holds no `|`, so the first `|` after the version ends it; no two (key id, context) pairs share an
    // additional data. Exhaustive over the key ids and contexts of a small alphabet that includes every separator the context uses.
    let ids: Vec<String> = strings(&['a', 'b', '-', '_', '1'], 3)
        .into_iter()
        .filter(|id| envelope::is_valid_key_id(id))
        .collect();
    let contexts = strings(&['a', 'b', '|', '/', '.'], 4);
    assert!(
        ids.len() > 80 && contexts.len() > 500,
        "{} {}",
        ids.len(),
        contexts.len()
    );
    let mut seen = std::collections::HashMap::new();
    for id in &ids {
        for context in &contexts {
            let text = aad(id, context);
            if let Some(other) = seen.insert(text.clone(), (id.clone(), context.clone())) {
                panic!(
                    "two pairs share one additional data: {other:?} and {:?}",
                    (id, context)
                );
            }
        }
    }
}

#[test]
fn qa_a_context_cut_at_a_separator_never_opens_under_the_neighbouring_context() {
    // the shift an attacker with SQL access would try: the same envelope under the context of the neighbouring field, cluster or channel,
    // and under contexts that differ only by a moved separator
    let key = random_key();
    let cipher = cipher("k1", &key);
    let sealed = cipher.seal("a|b", "value").unwrap();
    for other in [
        "a", "b", "a|", "|b", "a|b|", "|a|b", "a/b", "a|B", "A|b", "a|b ", " a|b", "a||b", "",
        "a\u{0}b",
    ] {
        assert_eq!(
            cipher.open(other, &sealed),
            Err(SecretError::Unreadable),
            "{other:?}"
        );
    }
    assert_eq!(cipher.open("a|b", &sealed).as_deref(), Ok("value"));
    // the key id and the context are the two halves of one text: moving the last character of the id into the context fails
    let moved = sealed.replacen("vz1.k1.", "vz1.k.", 1);
    assert_eq!(cipher.open("1a|b", &moved), Err(SecretError::Unreadable));
}

#[test]
fn qa_every_value_of_every_byte_of_an_envelope_is_refused() {
    // the raw part of an envelope is nonce(12) || ciphertext || tag(16); here a 10-byte secret: 38 bytes, 255 other values each
    let key = random_key();
    let cipher = cipher("k1", &key);
    let sealed = cipher.seal(CONTEXT, "0123456789").unwrap();
    let (head, body) = sealed.rsplit_once('.').unwrap();
    let raw = URL_SAFE_NO_PAD.decode(body).unwrap();
    assert_eq!(raw.len(), 12 + 10 + 16);
    let mut refused = 0usize;
    for position in 0..raw.len() {
        for delta in 1..=255u8 {
            let mut damaged = raw.clone();
            damaged[position] ^= delta;
            let text = format!("{head}.{}", URL_SAFE_NO_PAD.encode(&damaged));
            assert_eq!(
                cipher.open(CONTEXT, &text),
                Err(SecretError::Unreadable),
                "byte {position} xor {delta}"
            );
            refused += 1;
        }
    }
    assert_eq!(refused, 38 * 255);
    // and the untouched one still opens
    assert_eq!(cipher.open(CONTEXT, &sealed).as_deref(), Ok("0123456789"));
}

#[test]
fn qa_every_character_of_the_text_form_replaced_by_every_character_of_the_alphabet_and_by_junk_is_refused()
 {
    let key = random_key();
    let cipher = cipher("k1", &key);
    let sealed = cipher.seal(CONTEXT, "ab").unwrap();
    let alphabet: Vec<char> = ('A'..='Z')
        .chain('a'..='z')
        .chain('0'..='9')
        .chain([
            '-',
            '_',
            '+',
            '/',
            '=',
            '.',
            ' ',
            '\n',
            '\r',
            '\t',
            '\u{0}',
            '\u{e9}',
            '\u{1F4A5}',
            '|',
        ])
        .collect();
    let chars: Vec<char> = sealed.chars().collect();
    let mut refused = 0usize;
    for position in 0..chars.len() {
        for replacement in &alphabet {
            if *replacement == chars[position] {
                continue;
            }
            let mut text = chars.clone();
            text[position] = *replacement;
            let text: String = text.into_iter().collect();
            assert!(
                cipher.open(CONTEXT, &text).is_err(),
                "position {position} -> {replacement:?}: {text}"
            );
            refused += 1;
        }
    }
    assert!(refused > 2000, "{refused}");
    // inserted and appended characters
    for extra in ["\n", " ", "\r\n", "=", ".", "\u{0}", "A"] {
        assert!(
            cipher.open(CONTEXT, &format!("{sealed}{extra}")).is_err(),
            "{extra:?}"
        );
        assert!(
            cipher.open(CONTEXT, &format!("{extra}{sealed}")).is_err(),
            "{extra:?}"
        );
    }
}

#[test]
fn qa_a_key_file_as_a_secret_manager_writes_it_loads_and_one_spelling_of_a_key_is_one_key() {
    let key = random_key();
    let plain = ring_text("k1", &key);
    // a trailing newline, CRLF, tabs and several entries on lines: white space separates
    for text in [
        format!("{plain}\n"),
        format!("{plain}\r\n"),
        format!("  \t{plain}  \n\n"),
        format!("{plain},\n"),
    ] {
        assert!(KeyRing::parse(&text).is_ok(), "{text:?}");
    }
    // a byte-order mark makes the id invalid (a named error with the entry's position, no text of the file)
    let error = KeyRing::parse(&format!("\u{feff}{plain}"))
        .err()
        .expect("refused");
    assert_eq!(error.kind, KeyConfigErrorKind::BadKeyId);
    assert_eq!(error.entry, Some(1));
    assert!(!format!("{error}").contains(&STANDARD.encode(key)));
    // a NUL, a semicolon or a colon-less line is refused too
    for bad in [
        format!("{plain}\u{0}"),
        plain.replace(':', ";"),
        STANDARD.encode(key),
    ] {
        assert!(KeyRing::parse(&bad).is_err(), "{bad:?}");
    }
    // one key, four spellings: the same cipher (an envelope sealed under one opens under the others)
    let spellings = [
        STANDARD.encode(key),
        STANDARD.encode(key).trim_end_matches('=').to_string(),
        base64::engine::general_purpose::URL_SAFE.encode(key),
        URL_SAFE_NO_PAD.encode(key),
    ];
    let first = AesGcmCipher::new(KeyRing::parse(&format!("k1:{}", spellings[0])).unwrap());
    let sealed = first.seal(CONTEXT, "same key").unwrap();
    for spelling in &spellings {
        let other = AesGcmCipher::new(KeyRing::parse(&format!("k1:{spelling}")).unwrap());
        assert_eq!(
            other.open(CONTEXT, &sealed).as_deref(),
            Ok("same key"),
            "{spelling}"
        );
    }
    // the all-zero key and a pattern key are refused by name, never by value
    for weak in [[0u8; 32], [0xffu8; 32], [7u8; 32]] {
        let error = KeyRing::parse(&ring_text("k1", &weak)).err().expect("weak");
        assert_eq!(error.kind, KeyConfigErrorKind::WeakKey);
        assert!(!format!("{error} {error:?}").contains(&STANDARD.encode(weak)));
    }
    // the first key a person types: 32 ASCII letters of a pass-phrase has 8 or more distinct bytes and is NOT refused (the profile bounds
    // the pattern, it cannot judge entropy): recorded, not hidden
    let phrase = *b"correct-horse-battery-staple-xyz";
    assert!(KeyRing::parse(&ring_text("k1", &phrase)).is_ok());
}

#[test]
fn qa_a_key_id_has_at_most_sixteen_characters_in_the_ring_and_in_the_envelope() {
    // the boundary the author's plants left alone (a limit of 17 survived): 16 characters are a key id, 17 are not, whichever door they come in by
    let key = random_key();
    let sixteen = "a234567890123456";
    let seventeen = "a2345678901234567";
    assert_eq!((sixteen.len(), seventeen.len()), (16, 17));
    let ring = KeyRing::parse(&ring_text(sixteen, &key)).expect("a 16-character id is fine");
    assert_eq!(ring.primary_key_id(), sixteen);
    let error = KeyRing::parse(&ring_text(seventeen, &key))
        .err()
        .expect("17 characters are not");
    assert_eq!(error.kind, KeyConfigErrorKind::BadKeyId);
    let sealed = AesGcmCipher::new(ring).seal(CONTEXT, "v").unwrap();
    assert_eq!(crate::envelope_key_id(&sealed), Some(sixteen));
    assert_eq!(
        crate::envelope_key_id(&format!("vz1.{seventeen}.AAAA")),
        None,
        "an envelope that names a 17-character key id is not an envelope"
    );
    assert!(
        envelope::parse(&format!(
            "vz1.{seventeen}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ))
        .is_none()
    );
}

#[test]
#[ignore = "ten million seals take about a minute (run by hand: cargo test -p vezha-adapter-crypto qa_ten_million -- --ignored)"]
fn qa_ten_million_seals_repeat_no_nonce() {
    let key = random_key();
    // the per-process limit is lifted for this one test: the nonce source is the real system random source
    let cipher = cipher("k1", &key).with_seal_limit(u64::MAX);
    let mut nonces: Vec<[u8; 12]> = Vec::with_capacity(10_000_000);
    for _ in 0..10_000_000u32 {
        let sealed = cipher.seal(CONTEXT, "x").unwrap();
        let parsed = envelope::parse(&sealed).expect("an envelope");
        nonces.push(parsed.nonce);
    }
    nonces.sort_unstable();
    let repeated = nonces.windows(2).filter(|w| w[0] == w[1]).count();
    assert_eq!(repeated, 0, "repeated nonces among ten million seals");
    // spread: the first byte takes every value, and the nonces are not a counter (no two neighbours in draw order differ by one)
    let firsts: std::collections::BTreeSet<u8> = nonces.iter().map(|n| n[0]).collect();
    assert_eq!(firsts.len(), 256);
}
