//! VEZHA-233, independent QA: the statistics and the folding proof of the new enrolment code, plain tier.
//!
//! The developer's tests check the alphabet, the sampler for other alphabet sizes, and a frequency bound
//! with a wide tolerance. These add what a reviewer asks first:
//!
//! * a chi-square test of the generator over 10^6 symbols with a FIXED seed (a byte stream the test
//!   owns, so the verdict never changes between runs), overall and for the first and last positions;
//! * the exact statement behind it: for the 32-symbol alphabet every one of the 256 byte values maps
//!   to a symbol and every symbol gets exactly 8 of them (so nothing needs rejecting and nothing is biased);
//! * the folding proof: `normalize` has the 32 minted symbols as fixed points, and the only other
//!   ASCII letters it maps INTO the alphabet are the lower-case spellings plus `O`/`o` (to `0`) and
//!   `I`/`i`/`L`/`l` (to `1`), none of which a minted code contains, so two different minted codes can
//!   never have the same normal form and the typed keyspace is exactly 32^12 = 2^60;
//! * the padding boundary of the 64-byte bound (a valid code padded with hyphens is accepted up to 64
//!   bytes and refused from 65: the answer is the ordinary refusal, never a panic).

use crate::enrolment_code::{
    ALPHABET, CODE_LEN, MAX_INPUT_LEN, generate_from, normalize, uniform_index,
};

/// A deterministic byte stream (splitmix64), the fixed seed of the statistics.
fn seeded_bytes(seed: u64) -> impl FnMut() -> u8 {
    let mut state = seed;
    let mut buffer = [0u8; 8];
    let mut next = 8usize;
    move || {
        if next == 8 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            buffer = z.to_le_bytes();
            next = 0;
        }
        let byte = buffer[next];
        next += 1;
        byte
    }
}

fn chi_square(counts: &[u64], expected: f64) -> f64 {
    counts
        .iter()
        .map(|&observed| {
            let d = observed as f64 - expected;
            d * d / expected
        })
        .sum()
}

fn index_of(symbol: u8) -> usize {
    ALPHABET
        .iter()
        .position(|&s| s == symbol)
        .expect("a symbol of the alphabet")
}

/// 31 degrees of freedom: the 0.1 % critical value is 61.10 (a fair generator exceeds it once in a
/// thousand seeds; the seed is fixed, so this either always passes or always fails).
const CHI_SQUARE_31_P001: f64 = 61.10;

#[test]
fn a_million_symbols_from_a_fixed_seed_are_uniform_overall_and_per_position() {
    let codes = 1_000_000 / CODE_LEN + 1; // 83 334 codes, 1 000 008 symbols
    let mut next = seeded_bytes(0x00E2_3300_0000_0001);
    let mut overall = [0u64; 32];
    let mut first = [0u64; 32];
    let mut last = [0u64; 32];
    for _ in 0..codes {
        let code = generate_from(&mut next);
        assert_eq!(code.len(), CODE_LEN);
        let bytes = code.as_bytes();
        for &b in bytes {
            overall[index_of(b)] += 1;
        }
        first[index_of(bytes[0])] += 1;
        last[index_of(bytes[CODE_LEN - 1])] += 1;
    }
    let total = (codes * CODE_LEN) as f64;
    let overall_stat = chi_square(&overall, total / 32.0);
    let first_stat = chi_square(&first, codes as f64 / 32.0);
    let last_stat = chi_square(&last, codes as f64 / 32.0);
    assert!(
        overall_stat < CHI_SQUARE_31_P001,
        "overall chi-square {overall_stat} (31 dof, critical {CHI_SQUARE_31_P001})"
    );
    assert!(
        first_stat < CHI_SQUARE_31_P001,
        "first position chi-square {first_stat}"
    );
    assert!(
        last_stat < CHI_SQUARE_31_P001,
        "last position chi-square {last_stat}"
    );
}

#[test]
fn the_sampler_is_not_vacuous_a_biased_stream_fails_the_same_chi_square() {
    // the statistic must be able to fail: a stream whose bytes are all below 200 (a short tail, the
    // classic modulo-bias shape fed through a sampler that ignores the tail) is far outside the bound
    let mut next = seeded_bytes(7);
    let mut counts = [0u64; 32];
    for _ in 0..1_000_000 {
        let byte = next() % 200;
        counts[usize::from(byte) % 32] += 1;
    }
    assert!(chi_square(&counts, 1_000_000.0 / 32.0) > CHI_SQUARE_31_P001 * 10.0);
}

#[test]
fn every_byte_value_maps_to_a_symbol_and_every_symbol_gets_exactly_eight_of_them() {
    // 256 % 32 == 0: the sampler's zone is 256, nothing is rejected, and the map is exactly 8-to-1
    let mut counts = [0usize; 32];
    for byte in 0..=255u8 {
        let mut fed = false;
        let index = uniform_index(32, || {
            assert!(!fed, "byte {byte} was thrown away although 32 divides 256");
            fed = true;
            byte
        });
        counts[index] += 1;
    }
    assert!(counts.iter().all(|&c| c == 8), "{counts:?}");
}

#[test]
fn a_minted_symbol_is_its_own_normal_form_and_the_folding_cannot_join_two_minted_codes() {
    // fixed points: every symbol of the alphabet normalises to itself
    for &symbol in ALPHABET.iter() {
        let text = (symbol as char).to_string();
        assert_eq!(normalize(&text), text);
    }
    // the preimages of every symbol among ASCII characters: itself, its lower case, and for `0`
    // also `O`/`o`, for `1` also `I`/`i`/`L`/`l`; nothing else maps into the alphabet, and the
    // letters that are not in the alphabet (`I L O U`) are not minted
    for symbol in ALPHABET.iter().copied() {
        let mut preimages: Vec<char> = (0u8..128)
            .map(char::from)
            .filter(|c| normalize(&c.to_string()) == (symbol as char).to_string())
            .collect();
        preimages.sort_unstable();
        let mut expected: Vec<char> = vec![symbol as char, (symbol as char).to_ascii_lowercase()];
        match symbol {
            b'0' => expected.extend(['O', 'o']),
            b'1' => expected.extend(['I', 'i', 'L', 'l']),
            _ => {}
        }
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(preimages, expected, "the spellings of {}", symbol as char);
    }
    // `U` is neither a symbol nor folded to one (Crockford decodes it as an error, here it cannot match)
    assert_eq!(normalize("U"), "U");
    assert!(!ALPHABET.contains(&b'U'));
    // entropy: 12 characters out of 32 symbols, 5 bits each
    assert_eq!(ALPHABET.len().ilog2() as usize * CODE_LEN, 60);
    // injective on minted codes: two different codes of the alphabet never share a normal form
    let mut next = seeded_bytes(99);
    let mut seen = std::collections::HashMap::new();
    for _ in 0..20_000 {
        let code = generate_from(&mut next);
        let normal = normalize(&code);
        assert_eq!(normal, code, "a minted code is its own normal form");
        if let Some(other) = seen.insert(normal, code.clone()) {
            assert_eq!(
                other, code,
                "two different minted codes share a normal form"
            );
        }
    }
}

#[test]
fn a_valid_code_padded_with_separators_is_accepted_up_to_64_bytes_and_refused_from_65() {
    let code = "7K3M9PQ2VX4Z";
    assert_eq!(code.len(), CODE_LEN);
    let padding = MAX_INPUT_LEN - CODE_LEN;
    assert_eq!(normalize(&format!("{}{code}", "-".repeat(padding))), code);
    assert_eq!(normalize(&format!("{code}{}", " ".repeat(padding))), code);
    assert_eq!(normalize(&format!("{}{code}", "-".repeat(padding + 1))), "");
    // a refusal, not a panic, for any length and any bytes
    for len in [65usize, 100, 4096, 1 << 20] {
        assert_eq!(normalize(&"a".repeat(len)), "");
    }
}

#[test]
fn white_space_that_is_not_ascii_white_space_is_not_stripped_and_cannot_match() {
    let code = "7K3M9PQ2VX4Z";
    // vertical tab (not ASCII white space for `is_ascii_whitespace`), NBSP, zero-width space, line
    // separator, ideographic space: each stays in the text, so the compare fails
    for odd in [
        '\u{000B}', '\u{00A0}', '\u{200B}', '\u{2028}', '\u{3000}', '\u{FEFF}',
    ] {
        let typed = format!("{}{odd}{}", &code[..6], &code[6..]);
        assert_ne!(normalize(&typed), code, "U+{:04X}", odd as u32);
    }
    // the ASCII white space characters (space, tab, line feed, form feed, carriage return) are stripped
    for ws in [' ', '\t', '\n', '\u{000C}', '\r'] {
        let typed = format!("{}{ws}{}", &code[..6], &code[6..]);
        assert_eq!(normalize(&typed), code, "{ws:?}");
    }
}
