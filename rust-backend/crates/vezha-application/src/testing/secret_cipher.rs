//! The secret cipher double (VEZHA-208 S7b-1) and the contract suite of the [`SecretCipher`] port.
//!
//! [`TestCipher`] is NOT cryptography. It is a reversible scramble with a keyed checksum, deterministic and dependency-free, whose
//! only job is to let the repositories and the use cases be tested with a cipher that has the SHAPE of a real one: it binds a context,
//! never returns the plaintext, makes two seals of one value differ, and refuses a changed envelope, another context and another key.
//! It must never be wired into a process (it lives in `testing`, which the production build does not compile). The suite
//! [`port_contract_secret_cipher`] is what the real implementation will have to pass as well (rulebook 810.1 adds the primitive-level
//! known-answer and nonce tests that belong to the real one).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::secret_cipher::{MAX_SEALED_BYTES, MAX_SECRET_BYTES, SecretCipher, SecretError};

/// A reversible, keyed, context-bound scramble for tests. NOT cryptography.
pub struct TestCipher {
    key: u64,
    nonce: AtomicU64,
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

fn stream(key: u64, nonce: u64, index: usize) -> u8 {
    let word = mix(key ^ nonce.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (index as u64));
    word.to_le_bytes()[0]
}

fn checksum(key: u64, context: &str, nonce: u64, body: &[u8]) -> u64 {
    let mut state = mix(key ^ nonce);
    for byte in context.bytes().chain([0xff]).chain(body.iter().copied()) {
        state = mix(state ^ u64::from(byte));
    }
    state
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

impl TestCipher {
    /// A cipher under `key` (two ciphers with different keys do not open each other's envelopes).
    pub fn new(key: u64) -> Self {
        TestCipher {
            key,
            nonce: AtomicU64::new(1),
        }
    }
}

impl SecretCipher for TestCipher {
    fn seal(&self, context: &str, plaintext: &str) -> Result<String, SecretError> {
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(SecretError::TooLong);
        }
        let nonce = self.nonce.fetch_add(1, Ordering::SeqCst);
        let body: Vec<u8> = plaintext
            .bytes()
            .enumerate()
            .map(|(i, b)| b ^ stream(self.key, nonce, i))
            .collect();
        let tag = checksum(self.key, context, nonce, &body);
        Ok(format!(
            "tc1.{nonce:016x}.{}.{tag:016x}",
            if body.is_empty() {
                "-".to_string()
            } else {
                hex(&body)
            }
        ))
    }

    fn open(&self, context: &str, sealed: &str) -> Result<String, SecretError> {
        let mut parts = sealed.split('.');
        let (Some("tc1"), Some(nonce), Some(body), Some(tag), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(SecretError::Unreadable);
        };
        let nonce = u64::from_str_radix(nonce, 16).map_err(|_| SecretError::Unreadable)?;
        let tag = u64::from_str_radix(tag, 16).map_err(|_| SecretError::Unreadable)?;
        let body = if body == "-" {
            Vec::new()
        } else {
            unhex(body).ok_or(SecretError::Unreadable)?
        };
        if checksum(self.key, context, nonce, &body) != tag {
            return Err(SecretError::Unreadable);
        }
        let plain: Vec<u8> = body
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ stream(self.key, nonce, i))
            .collect();
        String::from_utf8(plain).map_err(|_| SecretError::Unreadable)
    }
}

/// A cipher that returns the plaintext as its envelope: the flaw the repository suites must catch (a secret stored in clear).
pub struct IdentityCipher;

impl SecretCipher for IdentityCipher {
    fn seal(&self, _context: &str, plaintext: &str) -> Result<String, SecretError> {
        Ok(plaintext.to_string())
    }

    fn open(&self, _context: &str, sealed: &str) -> Result<String, SecretError> {
        Ok(sealed.to_string())
    }
}

const SECRET: &str = "s3cr3t-Value-ü-42:with spaces and 'quotes' \"too\"";

/// The secret cipher contract. `cipher` is the implementation under test; `other` is an instance under ANOTHER key (it must refuse
/// what `cipher` sealed and the other way round).
pub fn port_contract_secret_cipher(cipher: &dyn SecretCipher, other: &dyn SecretCipher) {
    let context = "channel/00000000-0000-0000-0000-000000000001/token";
    let sealed = cipher
        .seal(context, SECRET)
        .expect("secret cipher: seal a value");
    assert_eq!(
        cipher.open(context, &sealed).as_deref(),
        Ok(SECRET),
        "secret cipher: a sealed value opens to what was sealed"
    );
    assert!(
        !sealed.contains(SECRET) && !sealed.contains("s3cr3t"),
        "secret cipher: the envelope does not contain the plaintext"
    );
    assert!(
        !sealed.is_empty()
            && sealed.len() <= MAX_SEALED_BYTES
            && sealed.bytes().all(|b| b.is_ascii_graphic()),
        "secret cipher: the envelope is one printable token with no whitespace, at most {MAX_SEALED_BYTES} bytes"
    );

    // a fresh nonce: two seals of one value differ, and both open
    let again = cipher.seal(context, SECRET).expect("seal again");
    assert_ne!(
        sealed, again,
        "secret cipher: two seals of one value in one context differ"
    );
    assert_eq!(cipher.open(context, &again).as_deref(), Ok(SECRET));

    // empty and large values round-trip; one byte over the cap is refused
    let empty = cipher.seal(context, "").expect("seal the empty value");
    assert_eq!(cipher.open(context, &empty).as_deref(), Ok(""));
    let biggest = "x".repeat(MAX_SECRET_BYTES);
    let big = cipher
        .seal(context, &biggest)
        .expect("secret cipher: a secret of the largest size seals");
    assert!(big.len() <= MAX_SEALED_BYTES);
    assert_eq!(cipher.open(context, &big).as_deref(), Ok(biggest.as_str()));
    assert_eq!(
        cipher.seal(context, &"x".repeat(MAX_SECRET_BYTES + 1)),
        Err(SecretError::TooLong),
        "secret cipher: a secret over the cap is refused"
    );

    // the context is bound: the same envelope for another channel or another field is refused
    for other_context in [
        "channel/00000000-0000-0000-0000-000000000002/token",
        "channel/00000000-0000-0000-0000-000000000001/url",
        "",
    ] {
        assert_eq!(
            cipher.open(other_context, &sealed),
            Err(SecretError::Unreadable),
            "secret cipher: an envelope does not open for another context"
        );
    }

    // another key refuses it, both ways
    assert_eq!(
        other.open(context, &sealed),
        Err(SecretError::Unreadable),
        "secret cipher: another key does not open the envelope"
    );
    let theirs = other.seal(context, SECRET).expect("the other cipher seals");
    assert_eq!(cipher.open(context, &theirs), Err(SecretError::Unreadable));

    // a changed character anywhere, a truncation, an extension, text of another shape
    let chars: Vec<char> = sealed.chars().collect();
    for at in 0..chars.len() {
        // '!' is in no alphabet; 'q' / 'r' are valid in base 64 and in no hex, and never the same character after a case fold
        for replacement in ['!', if chars[at] == 'q' { 'r' } else { 'q' }] {
            let mut changed = chars.clone();
            changed[at] = replacement;
            let changed: String = changed.into_iter().collect();
            assert_eq!(
                cipher.open(context, &changed),
                Err(SecretError::Unreadable),
                "secret cipher: a changed character (at {at}) is refused"
            );
        }
    }
    for cut in [0, 1, chars.len() / 2, chars.len() - 1] {
        let truncated: String = chars[..cut].iter().collect();
        assert_eq!(
            cipher.open(context, &truncated),
            Err(SecretError::Unreadable),
            "secret cipher: a truncated envelope (to {cut}) is refused"
        );
    }
    for garbage in [
        format!("{sealed}A"),
        format!("A{sealed}"),
        "not an envelope".to_string(),
        SECRET.to_string(),
        "\u{0}".to_string(),
    ] {
        assert_eq!(
            cipher.open(context, &garbage),
            Err(SecretError::Unreadable),
            "secret cipher: text that is not an envelope is refused"
        );
    }

    // no error holds the value, the envelope or the context
    for error in [
        SecretError::NotConfigured,
        SecretError::TooLong,
        SecretError::Unreadable,
        SecretError::Failed,
    ] {
        let text = format!("{error}{error:?}{}", error.as_str());
        assert!(!text.contains(SECRET) && !text.contains(context));
    }
}
