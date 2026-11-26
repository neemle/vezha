//! The join and reconnect codes (VEZHA-233): 12 characters of Crockford base32 (60 bits).
//!
//! Until VEZHA-233 a code was 6 digits (900 000 values), so even the five guesses of VEZHA-165 and
//! the cooldown of VEZHA-230 left a guesser about 5.6e-5 per mint. A code of 12 characters out of
//! 32 has 2^60 (1.15e18) values: with the 1000 guesses the new format is given per code a guesser
//! reaches 1000 / 2^60 = 8.7e-16 (about 2^-50) per mint, so the attempt limit stops being the thing that
//! protects the code and can be generous.
//!
//! What is stored and what is minted is the RAW code, 12 upper-case characters of [`ALPHABET`]
//! (no `I`, `L`, `O`, `U`): the stored form is the one an older replica compares byte for byte.
//! `display` (test-only: the frontend groups the code, this is its reference) shows it as
//! `XXXX-XXXX-XXXX`; [`normalize`] is what is done to what a
//! person typed before it is compared (the agent passes the typed string through unchanged, so
//! the backend is the one place that normalises). Codes of the old format (6 digits) that are
//! still stored when this ships keep working until they expire (10 minutes) with their old
//! attempt limit, see [`attempt_limit_for`].

use rand::TryRngCore;

/// Crockford base32: the digits and the letters without `I`, `L`, `O` and `U` (the letters that
/// are read as `1`, `1`, `0` and, for `U`, as `V`).
pub(crate) const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Characters of a code: 12 x 5 bits = 60 bits.
pub(crate) const CODE_LEN: usize = 12;

/// [`CODE_LEN`] as the database compares it (`char_length(otp)`).
pub(crate) const CODE_LEN_SQL: i32 = CODE_LEN as i32;

/// Characters of one display group.
#[cfg(test)]
pub(crate) const GROUP_LEN: usize = 4;

/// Guesses one stored code of the NEW format takes, after which it is dead until a new code is
/// minted (the old format keeps `grpc_modes::ENROLMENT_OTP_MAX_ATTEMPTS` and the cooldown of
/// VEZHA-230). 1000 guesses of a 60-bit code are about 2^-50, so the limit exists for the log and for
/// the load, not to stop a walk.
pub(crate) const NEW_FORMAT_MAX_ATTEMPTS: i32 = 1000;

/// The longest input [`normalize`] looks at, in bytes. A code with its separators is 14 bytes;
/// anything longer than this cannot be a code and is not scanned (the answer is the ordinary
/// refusal, the attempt is counted like any other).
pub(crate) const MAX_INPUT_LEN: usize = 64;

/// A uniform index in `0..n` out of bytes drawn from `next_byte`: bytes at or above the largest
/// multiple of `n` that fits in 256 are thrown away (rejection sampling), so no index is more
/// likely than another (`byte % n` alone favours the first `256 % n` indices). For `n` = 32,
/// a divisor of 256, nothing is ever thrown away; the loop is there for every other `n` and keeps
/// the generator correct if the alphabet ever changes.
pub(crate) fn uniform_index(n: usize, mut next_byte: impl FnMut() -> u8) -> usize {
    assert!((1..=256).contains(&n), "an index needs 1 to 256 values");
    let zone = (256 / n) * n;
    loop {
        let byte = usize::from(next_byte());
        if byte < zone {
            return byte % n;
        }
    }
}

/// Bytes from the operating system's CSPRNG, drawn in blocks.
struct OsBytes {
    block: [u8; 64],
    next: usize,
}

impl OsBytes {
    fn new() -> OsBytes {
        OsBytes {
            block: [0; 64],
            next: 64,
        }
    }

    fn byte(&mut self) -> u8 {
        if self.next == self.block.len() {
            // A host whose entropy source fails cannot mint a secret: stopping is the only
            // safe answer (the request fails, nothing is stored).
            rand::rngs::OsRng
                .try_fill_bytes(&mut self.block)
                .expect("the operating system's random source failed");
            self.next = 0;
        }
        let byte = self.block[self.next];
        self.next += 1;
        byte
    }
}

/// A code made of the bytes `next_byte` yields (the test seam of [`generate`]).
pub(crate) fn generate_from(mut next_byte: impl FnMut() -> u8) -> String {
    (0..CODE_LEN)
        .map(|_| char::from(ALPHABET[uniform_index(ALPHABET.len(), &mut next_byte)]))
        .collect()
}

/// A new code: [`CODE_LEN`] characters of [`ALPHABET`] from the operating system's CSPRNG.
pub(crate) fn generate() -> String {
    let mut os = OsBytes::new();
    generate_from(|| os.byte())
}

/// Whether `code` has the shape of a code of the new format (what is stored, raw).
#[cfg(test)]
pub(crate) fn is_new_format(code: &str) -> bool {
    code.len() == CODE_LEN && code.bytes().all(|b| ALPHABET.contains(&b))
}

/// The raw code grouped for reading: `XXXX-XXXX-XXXX`. Anything that is not a raw code is
/// returned as it is.
#[cfg(test)]
pub(crate) fn display(raw: &str) -> String {
    if !is_new_format(raw) {
        return raw.to_string();
    }
    raw.as_bytes()
        .chunks(GROUP_LEN)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// What is compared with the stored code: the input without ASCII white space and hyphens,
/// ASCII letters in upper case, and the Crockford folding `O` to `0`, `I` and `L` to `1`.
/// Digits-only codes of the old format pass through unchanged. Nothing outside ASCII is touched:
/// a look-alike (a Cyrillic `О`, a full-width `０`, a dash that is not `-`, a dotless `ı`) stays
/// what it is and cannot match, which is also why upper-casing is ASCII-only (`'ı'.to_uppercase()`
/// is `I`). An input longer than [`MAX_INPUT_LEN`] bytes gives the empty string, which no stored
/// code equals.
pub(crate) fn normalize(input: &str) -> String {
    if input.len() > MAX_INPUT_LEN {
        return String::new();
    }
    input
        .chars()
        .filter(|c| !(c.is_ascii_whitespace() || *c == '-'))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect()
}

/// The guesses the stored code `stored` takes: [`NEW_FORMAT_MAX_ATTEMPTS`] for a code of the new
/// format, the old limit for the 6-digit codes that are still stored. The database statement
/// that takes the attempt makes the same decision (`char_length(otp) = CODE_LEN`) in the same
/// statement, so the count stays exact under parallel guesses; this function is for the code that
/// reads the answer.
pub(crate) fn attempt_limit_for(stored: &str) -> i32 {
    if stored.chars().count() == CODE_LEN {
        NEW_FORMAT_MAX_ATTEMPTS
    } else {
        crate::grpc_modes::ENROLMENT_OTP_MAX_ATTEMPTS
    }
}
