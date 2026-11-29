//! The 12-character enrolment codes (VEZHA-233): the format, the alphabet, the generator, the
//! normalisation of what a person types, the attempt limit of the two formats, and the
//! statement that takes the attempt.
//!
//! The plain tests need no database; the `#[ignore]`d ones need `VEZHA_TEST_DATABASE_URL`
//! (`rust-backend/TESTING.md`, `## VEZHA-233 enrolment codes`). The tests that go through the
//! real Enrollment server (a minted code typed in every form, a new code surviving wrong
//! guesses, the parallel guesses) are in `grpc_ingress_tests/enrolment_code_flow_tests.rs`.
//! Nothing here reads a process-global counter: every database test counts in the rows of its
//! own database.

use super::*;
use crate::characterization::assert_clean_environment;
use crate::datetime::{self, Timestamp};
use crate::enrolment_code::{
    ALPHABET, CODE_LEN, GROUP_LEN, MAX_INPUT_LEN, NEW_FORMAT_MAX_ATTEMPTS, attempt_limit_for,
    display, generate, generate_from, is_new_format, normalize, uniform_index,
};
use crate::grpc_modes::{
    ENROLMENT_OTP_MAX_ATTEMPTS, EnrolmentAttempt, EnrolmentOtp, take_enrolment_otp_attempt,
    validate_join_otp, validate_reconnect_otp,
};
use crate::oidc_stub::SeedUser;
use crate::pg_test_harness::TestDb;

const GRPC_MODES_SOURCE: &str = crate::source_corpus::GRPC_MODES;
const MAIN_SOURCE: &str = crate::source_corpus::MAIN;

// ---------------------------------------------------------------------------
// the alphabet and the generator
// ---------------------------------------------------------------------------

#[test]
fn the_alphabet_is_crockford_base32_without_i_l_o_and_u() {
    assert_eq!(ALPHABET.len(), 32);
    assert_eq!(ALPHABET, b"0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    for confusable in *b"ILOU" {
        assert!(
            !ALPHABET.contains(&confusable),
            "{} must not be in the alphabet",
            char::from(confusable)
        );
    }
    let mut sorted = ALPHABET.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 32, "no character twice");
    assert!(
        ALPHABET
            .iter()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase()),
        "digits and upper-case letters only: the stored form is upper case"
    );
    // 32 values = 5 bits a character, 12 characters = 60 bits
    assert_eq!(CODE_LEN, 12);
    assert_eq!(ALPHABET.len().trailing_zeros() as usize * CODE_LEN, 60);
}

#[test]
fn ten_thousand_generated_codes_are_twelve_characters_of_the_alphabet_and_all_different() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..10_000 {
        let code = generate();
        assert_eq!(code.len(), 12, "{code}");
        assert!(is_new_format(&code), "{code}");
        assert!(
            code.bytes().all(|b| ALPHABET.contains(&b)),
            "a character outside the alphabet: {code}"
        );
        assert!(
            !code.contains(['I', 'L', 'O', 'U']) && code == code.to_ascii_uppercase(),
            "{code}"
        );
        assert!(
            seen.insert(code.clone()),
            "{code} twice in 10 000 draws of 2^60"
        );
    }
}

#[test]
fn the_generated_characters_are_spread_evenly_over_the_alphabet_and_over_the_positions() {
    // 10 000 codes = 120 000 characters, 3 750 per symbol; the standard deviation is 60, so
    // +-20 % is twelve of them: a real bias (a missing symbol, a doubled one) cannot hide, a
    // fair generator cannot fail.
    let mut per_symbol = [0usize; 32];
    let mut first_position = [0usize; 32];
    for _ in 0..10_000 {
        let code = generate();
        for (position, byte) in code.bytes().enumerate() {
            let index = ALPHABET
                .iter()
                .position(|a| *a == byte)
                .expect("in alphabet");
            per_symbol[index] += 1;
            if position == 0 {
                first_position[index] += 1;
            }
        }
    }
    for (index, count) in per_symbol.iter().enumerate() {
        assert!(
            (3_000..=4_500).contains(count),
            "{}: {count} of 120 000",
            char::from(ALPHABET[index])
        );
    }
    for (index, count) in first_position.iter().enumerate() {
        assert!(
            (200..=430).contains(count),
            "first position {}: {count} of 10 000 (mean 312)",
            char::from(ALPHABET[index])
        );
    }
}

#[test]
fn rejection_sampling_gives_every_index_the_same_number_of_bytes_for_any_alphabet_size() {
    // Offer each byte value 0..=255 once as the FIRST draw (a byte that is thrown away makes the
    // sampler ask again; the second draw is a fixed 0 and its result is not counted). Count the
    // index each accepted byte produced: with the rejection every index gets the same number of
    // bytes; with `byte % n` alone the first 256 % n indices get one byte more (26 against 25
    // for n = 10).
    for n in [1usize, 2, 3, 5, 7, 10, 31, 32, 33, 100, 128, 200, 255, 256] {
        let zone = (256 / n) * n;
        let mut counts = vec![0usize; n];
        for byte in 0..=255u8 {
            let mut draws = 0;
            let index = uniform_index(n, || {
                draws += 1;
                if draws == 1 { byte } else { 0 }
            });
            if draws == 1 {
                counts[index] += 1;
            } else {
                assert!(
                    usize::from(byte) >= zone,
                    "n = {n}: byte {byte} was thrown away below the zone"
                );
            }
        }
        assert!(
            counts.iter().all(|c| *c == zone / n),
            "n = {n}: every index must get {} bytes, got {counts:?}",
            zone / n
        );
    }
}

#[test]
fn a_byte_in_the_biased_tail_is_thrown_away_and_the_next_one_is_used() {
    // n = 10: the zone is 250, bytes 250..=255 are the tail
    let mut bytes = [255u8, 250, 254, 7].into_iter();
    let index = uniform_index(10, || bytes.next().expect("a byte"));
    assert_eq!(index, 7, "the three tail bytes were skipped");
    assert_eq!(
        bytes.next(),
        None,
        "and the one after the accepted byte was not read"
    );
    // n = 32 divides 256: nothing is ever thrown away, every byte is an index
    for byte in 0..=255u8 {
        let mut once = std::iter::once(byte);
        assert_eq!(
            uniform_index(32, || once.next().expect("one byte only")),
            usize::from(byte) % 32
        );
    }
    // n = 256: every byte is accepted as it is; n = 1: always 0
    assert_eq!(uniform_index(256, || 200), 200);
    assert_eq!(uniform_index(1, || 255), 0);
}

#[test]
fn the_alphabet_size_has_no_modulo_bias_to_start_with_and_the_code_takes_one_byte_a_character() {
    assert_eq!(
        256 % ALPHABET.len(),
        0,
        "32 divides 256: `byte % 32` is uniform"
    );
    let mut taken = 0usize;
    let code = generate_from(|| {
        taken += 1;
        u8::try_from(taken * 17 % 256).unwrap()
    });
    assert_eq!(
        taken, CODE_LEN,
        "no byte is ever rejected for a 32-symbol alphabet"
    );
    assert_eq!(code.len(), CODE_LEN);
    // a known draw: byte b is symbol b % 32
    let mut bytes = (0u8..12).map(|n| n * 21);
    let code = generate_from(|| bytes.next().unwrap());
    let expected: String = (0u8..12)
        .map(|n| char::from(ALPHABET[usize::from(n * 21) % 32]))
        .collect();
    assert_eq!(code, expected);
}

#[test]
fn the_generator_draws_from_the_operating_system_and_not_from_a_seeded_or_thread_source() {
    let source = include_str!("enrolment_code.rs");
    assert!(
        source.contains("rand::rngs::OsRng") && source.contains("try_fill_bytes"),
        "the bytes come from the OS CSPRNG"
    );
    for weak in [
        "thread_rng",
        "rand::rng()",
        "seed_from",
        "SmallRng",
        "StdRng",
    ] {
        // the doc comments name none of them either
        assert!(!source.contains(weak), "`{weak}` in the code generator");
    }
}

// ---------------------------------------------------------------------------
// display and normalise
// ---------------------------------------------------------------------------

#[test]
fn a_code_is_displayed_in_three_groups_of_four_and_the_display_normalises_back() {
    assert_eq!(GROUP_LEN, 4);
    assert_eq!(display("0123456789AB"), "0123-4567-89AB");
    for _ in 0..1_000 {
        let raw = generate();
        let shown = display(&raw);
        assert_eq!(shown.len(), 14, "{shown}");
        let groups: Vec<&str> = shown.split('-').collect();
        assert_eq!(groups.len(), 3, "{shown}");
        assert!(groups.iter().all(|g| g.len() == 4), "{shown}");
        assert_eq!(normalize(&shown), raw, "the grouped form is the same code");
        assert_eq!(normalize(&shown.to_ascii_lowercase()), raw);
        assert_eq!(normalize(&raw), raw, "a raw code is its own normal form");
    }
    // not a raw code: shown as it is
    for other in [
        "123456",
        "",
        "0123456789A",
        "0123456789ABC",
        "0123456789Ab",
        "ILOU00000000",
    ] {
        assert_eq!(display(other), other);
    }
}

#[test]
fn every_symbol_of_the_alphabet_is_its_own_normal_form() {
    // the stored code is compared byte for byte with the NORMALISED input, so no generated
    // symbol may be changed by the normalisation (that would make the code unreachable)
    for symbol in ALPHABET {
        let text = String::from_utf8(vec![*symbol]).unwrap();
        assert_eq!(normalize(&text), text, "{text}");
    }
}

#[test]
fn normalise_folds_case_separators_and_the_crockford_look_alikes() {
    let table: [(&str, &str); 24] = [
        ("0123456789AB", "0123456789AB"),
        ("0123-4567-89AB", "0123456789AB"),
        ("0123 4567 89AB", "0123456789AB"),
        ("  0123-4567-89AB\n", "0123456789AB"),
        ("\t0123\t4567\r\n89AB ", "0123456789AB"),
        ("0123-4567-89ab", "0123456789AB"),
        ("abcd-efgh-jkmn", "ABCDEFGHJKMN"),
        ("o123456789ab", "0123456789AB"),
        ("O123456789AB", "0123456789AB"),
        ("0I23456789AB", "0123456789AB"),
        ("0i23456789AB", "0123456789AB"),
        ("0L23456789AB", "0123456789AB"),
        ("0l23456789AB", "0123456789AB"),
        ("oOiIlL------", "001111"),
        ("1111-LLLL-iiII", "111111111111"),
        // digits only: the codes of the old format pass through
        ("123456", "123456"),
        ("000001", "000001"),
        ("123-456", "123456"),
        (" 654321 ", "654321"),
        // nothing to keep
        ("", ""),
        ("   ", ""),
        ("-", ""),
        ("---- ----", ""),
        // U is not folded: it is not a Crockford symbol for anything we mint
        ("UUUU", "UUUU"),
    ];
    for (input, expected) in table {
        assert_eq!(normalize(input), expected, "input {input:?}");
    }
}

#[test]
fn look_alikes_outside_ascii_do_not_become_symbols() {
    // upper-casing is ASCII-only: the dotless i, the long s and the Kelvin sign would otherwise
    // become I, S and K
    let lookalikes: [(&str, &str); 14] = [
        ("\u{041E}", "Cyrillic O"),
        ("\u{0410}", "Cyrillic A"),
        ("\u{0435}", "Cyrillic e"),
        ("\u{FF10}", "full-width 0"),
        ("\u{FF21}", "full-width A"),
        ("\u{0131}", "dotless i"),
        ("\u{0130}", "dotted I"),
        ("\u{017F}", "long s"),
        ("\u{212A}", "Kelvin sign"),
        ("\u{00A0}", "no-break space"),
        ("\u{2013}", "en dash"),
        ("\u{2011}", "non-breaking hyphen"),
        ("\u{200B}", "zero-width space"),
        ("\u{0660}", "Arabic-Indic zero"),
    ];
    for (text, what) in lookalikes {
        let normal = normalize(text);
        assert_eq!(
            normal, text,
            "{what}: untouched, so it cannot equal an ASCII symbol"
        );
        assert!(!normal.is_ascii(), "{what}");
        // and in the middle of an otherwise valid code the whole thing is no longer that code
        let code = format!("0123-45{text}7-89AB");
        assert!(!is_new_format(&normalize(&code)), "{what}: {code:?}");
        assert_ne!(normalize(&code), "01234567".to_string() + "89AB", "{what}");
    }
    // a Cyrillic look-alike of a symbol is not the symbol
    assert_ne!(
        normalize("0123456789A\u{0412}"),
        "0123456789AB",
        "Cyrillic Ve for B"
    );
    assert_ne!(
        normalize("0123456789\u{0410}B"),
        "0123456789AB",
        "Cyrillic A"
    );
    // the same in the position of a folded letter: a Cyrillic O is not a zero
    assert_ne!(normalize("\u{041E}123456789AB"), "0123456789AB");
}

#[test]
fn a_very_long_input_is_not_scanned_and_cannot_match_anything() {
    assert_eq!(MAX_INPUT_LEN, 64);
    // exactly at the bound: still normalised (a code in 10 groups of white space would be one)
    let at_bound = format!("{}0123456789AB", " ".repeat(MAX_INPUT_LEN - 12));
    assert_eq!(at_bound.len(), MAX_INPUT_LEN);
    assert_eq!(normalize(&at_bound), "0123456789AB");
    // one byte over: the empty string, which no stored code equals
    let over = format!("{}0123456789AB", " ".repeat(MAX_INPUT_LEN - 11));
    assert_eq!(over.len(), MAX_INPUT_LEN + 1);
    assert_eq!(normalize(&over), "");
    assert_eq!(normalize(&"A".repeat(1_000_000)), "");
    assert_eq!(normalize(&"-".repeat(10_000)), "");
    // multi-byte text is measured in bytes
    assert_eq!(normalize(&"\u{041E}".repeat(40)), "");
    assert_eq!(normalize(&"\u{041E}".repeat(32)), "\u{041E}".repeat(32));
}

#[test]
fn control_characters_nul_and_odd_whitespace_in_an_input_are_handled_without_a_panic() {
    assert_eq!(normalize("0123\u{0}4567-89AB"), "0123\u{0}456789AB");
    assert!(!is_new_format(&normalize("0123\u{0}4567-89AB")));
    // form feed is ASCII white space (stripped); a vertical tab is not in the set and stays
    assert_eq!(normalize("\u{0c}0123456789AB\u{0c}"), "0123456789AB");
    assert!(!is_new_format(&normalize("0123\u{0b}456789AB")));
    for input in [
        "\u{FEFF}0123456789AB",
        "0123456789AB\u{0}",
        "\u{7f}",
        "\r\n",
        "\u{1F600}",
    ] {
        let normal = normalize(input);
        assert!(
            !is_new_format(&normal) || normal == "0123456789AB",
            "{input:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// the limit per format
// ---------------------------------------------------------------------------

#[test]
fn the_new_format_takes_a_thousand_guesses_and_the_old_one_keeps_five() {
    assert_eq!(NEW_FORMAT_MAX_ATTEMPTS, 1000);
    assert_eq!(ENROLMENT_OTP_MAX_ATTEMPTS, 5);
    assert_eq!(attempt_limit_for("0123456789AB"), 1000);
    assert_eq!(attempt_limit_for(&generate()), 1000);
    assert_eq!(attempt_limit_for("123456"), 5, "a legacy code");
    assert_eq!(attempt_limit_for("epoch-60"), 5);
    assert_eq!(attempt_limit_for(""), 5);
    assert_eq!(
        attempt_limit_for("0123456789A"),
        5,
        "eleven characters is no new code"
    );
    assert_eq!(attempt_limit_for("0123456789ABC"), 5, "thirteen neither");
    // the database decides with `char_length(otp) = $6`, the Rust side with the same number
    assert_eq!(crate::enrolment_code::CODE_LEN_SQL, 12);
}

#[test]
fn the_brute_force_arithmetic_of_the_new_format() {
    // a guesser who knows only the id gets 1000 compared guesses per stored code (the new format
    // is dead after them, the cooldown does not renew it): 1000 / 2^60 per mint
    let values = 2f64.powi(60);
    let per_mint = f64::from(NEW_FORMAT_MAX_ATTEMPTS) / values;
    assert_eq!(values, (1u64 << 60) as f64);
    assert!(per_mint < 8.7e-16 && per_mint > 8.6e-16, "{per_mint:e}");
    // 2^-50 and, against the 6-digit code's 5 / 900 000 (5.6e-6; 5.6e-5 over a code's life with the
    // 60 s cooldown), a factor of ten billion
    assert!(
        (per_mint / 2f64.powi(-50) - 1.0).abs() < 0.03,
        "about 2^-50"
    );
    let legacy_per_mint = 5.0 / 900_000.0;
    assert!(
        legacy_per_mint / per_mint > 6e9,
        "{:e}",
        legacy_per_mint / per_mint
    );
    // even at the per-peer limit of VEZHA-230 (20 failures / 10 minutes) from 1000 addresses for
    // a whole code life, the compared guesses are capped by the code's own 1000
    assert!(1000.0 * 20.0 > f64::from(NEW_FORMAT_MAX_ATTEMPTS));
}

// ---------------------------------------------------------------------------
// source pins
// ---------------------------------------------------------------------------

/// The part of `grpc_modes.rs` that validates an enrolment code (comments included).
fn validation_source() -> &'static str {
    let start = GRPC_MODES_SOURCE
        .find("async fn validate_enrolment_otp(")
        .expect("validate_enrolment_otp exists");
    let end = GRPC_MODES_SOURCE[start..]
        .find("async fn validate_join_otp(")
        .expect("validate_join_otp follows it")
        + start;
    &GRPC_MODES_SOURCE[start..end]
}

#[test]
fn the_typed_code_is_normalised_before_it_is_compared_in_constant_time_and_never_with_equality() {
    let source = validation_source();
    let normalise_at = source
        .find("crate::enrolment_code::normalize(otp)")
        .expect("the typed code is normalised");
    let compare_at = source
        .find("crate::constant_time_eq(saved_otp.as_bytes(), otp.as_bytes())")
        .expect("and compared in constant time");
    assert!(
        normalise_at < compare_at,
        "normalise first, then compare: {source}"
    );
    for plain in [
        "saved_otp ==",
        "== saved_otp",
        "saved_otp.eq",
        "== otp",
        "otp ==",
    ] {
        assert!(!source.contains(plain), "`{plain}` crept in: {source}");
    }
    // the limit the answer is judged by comes from the stored code
    assert!(
        source.contains("attempt_limit_for(&saved_otp)"),
        "the used-up warning follows the format of the stored code: {source}"
    );
}

#[test]
fn the_attempt_statement_is_one_update_that_picks_the_limit_from_the_stored_code() {
    for (table, key) in [
        ("cluster_join_otps", "cluster_id"),
        ("server_reconnect_otps", "server_id"),
    ] {
        let start = GRPC_MODES_SOURCE
            .find(&format!("\"UPDATE {table} \\"))
            .unwrap_or_else(|| panic!("the attempt statement of {table}"));
        let end = GRPC_MODES_SOURCE[start..]
            .find("RETURNING otp, attempts\"")
            .expect("it returns the stored code and the count")
            + start;
        let statement = &GRPC_MODES_SOURCE[start..end];
        assert!(
            statement.contains(&format!("WHERE {key} = $1")),
            "{statement}"
        );
        assert_eq!(statement.matches("UPDATE").count(), 1, "{statement}");
        assert!(
            !statement.contains("SELECT"),
            "the count and the limit are read and written in the one statement: {statement}"
        );
        assert!(
            statement.contains(
                "attempts < CASE WHEN char_length(otp) = $6 THEN $5::INTEGER ELSE $3::INTEGER END"
            ),
            "the limit is chosen per row, inside the statement: {statement}"
        );
        assert!(
            statement.contains(
                "char_length(otp) <> $6 \\\n                            AND (last_attempt_at"
            ),
            "only the old format may be renewed by the cooldown: {statement}"
        );
        assert!(
            statement.contains("CASE WHEN char_length(otp) <> $6 AND attempts >= $3"),
            "only the old format restarts its count: {statement}"
        );
    }
    assert!(
        GRPC_MODES_SOURCE.contains("&crate::enrolment_code::NEW_FORMAT_MAX_ATTEMPTS,")
            && GRPC_MODES_SOURCE.contains("&crate::enrolment_code::CODE_LEN_SQL,"),
        "the two numbers reach the statement"
    );
}

#[test]
fn the_two_mint_routes_make_new_codes_in_both_stores_and_the_emailed_code_stays_six_digits() {
    assert_eq!(
        MAIN_SOURCE
            .matches("let otp = enrolment_code::generate();")
            .count(),
        2,
        "join and reconnect (the in-memory twins went with VEZHA-33 D2)"
    );
    assert_eq!(
        MAIN_SOURCE
            .matches("let otp = generate_numeric_otp();")
            .count(),
        1,
        "the e-mail channel code of VEZHA-102 is the only 6-digit code left"
    );
    assert!(
        MAIN_SOURCE.contains("let value: u32 = rand::random_range(100_000..1_000_000);"),
        "and it is untouched"
    );
}

// ---------------------------------------------------------------------------
// the statement, against a real database
// ---------------------------------------------------------------------------

/// A cluster and a server, one stored code of each kind, living for three days so the tests can
/// move the clock a long way.
struct Fixture {
    db: TestDb,
    cluster: Uuid,
    server: Uuid,
}

impl Fixture {
    async fn create(join_code: &str, reconnect_code: &str) -> Fixture {
        assert_clean_environment();
        let db = TestDb::create().await.expect("create the test database");
        let admin = connect_postgres(db.url(), "enrolment-code-setup")
            .await
            .expect("connect");
        let owner = SeedUser::new("owner@vezha.test");
        owner.insert(&admin).await;
        let (cluster, server) = (Uuid::new_v4(), Uuid::new_v4());
        admin
            .batch_execute(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{}', 'c', 300);
                 INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's');
                 INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '{join_code}', NOW() + interval '3 days');
                 INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ('{server}', '{reconnect_code}', NOW() + interval '3 days');",
                owner.id
            ))
            .await
            .expect("seed the cluster, the server and their codes");
        Fixture {
            db,
            cluster,
            server,
        }
    }

    fn subject(&self, kind: EnrolmentOtp) -> Uuid {
        match kind {
            EnrolmentOtp::Join => self.cluster,
            EnrolmentOtp::Reconnect => self.server,
        }
    }

    async fn client(&self, name: &str) -> tokio_postgres::Client {
        connect_postgres(self.db.url(), name)
            .await
            .expect("connect")
    }

    fn table(kind: EnrolmentOtp) -> (&'static str, &'static str) {
        match kind {
            EnrolmentOtp::Join => ("cluster_join_otps", "cluster_id"),
            EnrolmentOtp::Reconnect => ("server_reconnect_otps", "server_id"),
        }
    }

    async fn set_attempts(&self, kind: EnrolmentOtp, attempts: i32) {
        let (table, key) = Fixture::table(kind);
        self.client("set-attempts")
            .await
            .execute(
                &format!("UPDATE {table} SET attempts = $1 WHERE {key} = $2"),
                &[&attempts, &self.subject(kind)],
            )
            .await
            .expect("set the count");
    }

    async fn attempts(&self, kind: EnrolmentOtp) -> i32 {
        let (table, key) = Fixture::table(kind);
        self.client("read-attempts")
            .await
            .query_one(
                &format!("SELECT attempts FROM {table} WHERE {key} = $1"),
                &[&self.subject(kind)],
            )
            .await
            .expect("the stored code")
            .get(0)
    }

    /// The statement the mint routes run (the new code, the count back to zero).
    async fn mint(&self, kind: EnrolmentOtp, code: &str) {
        let sql = match kind {
            EnrolmentOtp::Join => {
                "INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ($1, $2, NOW() + interval '3 days') \
                 ON CONFLICT (cluster_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL"
            }
            EnrolmentOtp::Reconnect => {
                "INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ($1, $2, NOW() + interval '3 days') \
                 ON CONFLICT (server_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL"
            }
        };
        self.client("mint")
            .await
            .execute(sql, &[&self.subject(kind), &code])
            .await
            .expect("store the code");
    }
}

const NEW_CODE: &str = "0123456789AB";
const KINDS: [EnrolmentOtp; 2] = [EnrolmentOtp::Join, EnrolmentOtp::Reconnect];

async fn take(
    client: &tokio_postgres::Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    now: Timestamp,
) -> EnrolmentAttempt {
    take_enrolment_otp_attempt(client, kind, subject, now, 60)
        .await
        .expect("the statement runs")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_new_format_code_is_given_out_exactly_a_thousand_times_and_the_next_guess_is_refused() {
    let fixture = Fixture::create(NEW_CODE, NEW_CODE).await;
    let client = fixture.client("boundary").await;
    for kind in KINDS {
        let subject = fixture.subject(kind);
        let now = datetime::now();
        // 997 taken, so the next three are the interesting ones (the whole run from zero is the
        // parallel test below)
        fixture.set_attempts(kind, 997).await;
        for expected in [998, 999, 1000] {
            assert_eq!(
                take(&client, kind, subject, now).await,
                EnrolmentAttempt::Compare(NEW_CODE.to_string(), expected),
                "{kind:?}: attempt {expected} is still given out"
            );
        }
        assert_eq!(
            take(&client, kind, subject, now).await,
            EnrolmentAttempt::Refused,
            "{kind:?}: the 1001st is refused (off by one either way fails here)"
        );
        assert_eq!(
            fixture.attempts(kind).await,
            1000,
            "{kind:?}: a refusal writes nothing"
        );
        assert_eq!(
            take(&client, kind, subject, now).await,
            EnrolmentAttempt::Refused,
            "{kind:?}: and stays refused"
        );
        assert_eq!(fixture.attempts(kind).await, 1000, "{kind:?}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_dead_new_format_code_stays_dead_when_the_cooldown_has_long_passed() {
    let fixture = Fixture::create(NEW_CODE, NEW_CODE).await;
    let client = fixture.client("dead").await;
    for kind in KINDS {
        let subject = fixture.subject(kind);
        fixture.set_attempts(kind, 999).await;
        let t0 = datetime::now();
        assert!(matches!(
            take(&client, kind, subject, t0).await,
            EnrolmentAttempt::Compare(_, 1000)
        ));
        // the cooldown of an old-format code (60 s here) has passed many times over: the clock is
        // moved by one minute, an hour and two days (the row lives for three)
        for seconds in [61, 3_600, 2 * 86_400] {
            assert_eq!(
                take(&client, kind, subject, datetime::plus_seconds(t0, seconds)).await,
                EnrolmentAttempt::Refused,
                "{kind:?}: dead {seconds} s later"
            );
        }
        assert_eq!(
            fixture.attempts(kind).await,
            1000,
            "{kind:?}: the count never restarted"
        );
        // only a new code ends it
        fixture.mint(kind, "ZZZZ9999YYYY").await;
        assert_eq!(
            take(&client, kind, subject, datetime::now()).await,
            EnrolmentAttempt::Compare("ZZZZ9999YYYY".to_string(), 1)
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_old_format_code_keeps_its_limit_of_five_and_its_cooldown_beside_a_new_one() {
    let fixture = Fixture::create("123456", "654321").await;
    let client = fixture.client("legacy").await;
    for kind in KINDS {
        let subject = fixture.subject(kind);
        let legacy = if kind == EnrolmentOtp::Join {
            "123456"
        } else {
            "654321"
        };
        let t0 = datetime::now();
        for expected in 1..=5 {
            assert_eq!(
                take(&client, kind, subject, t0).await,
                EnrolmentAttempt::Compare(legacy.to_string(), expected),
                "{kind:?}"
            );
        }
        assert_eq!(
            take(&client, kind, subject, t0).await,
            EnrolmentAttempt::Refused,
            "{kind:?}: the sixth"
        );
        assert_eq!(
            take(&client, kind, subject, datetime::plus_seconds(t0, 30)).await,
            EnrolmentAttempt::Refused,
            "{kind:?}: inside the cooldown"
        );
        assert_eq!(
            take(&client, kind, subject, datetime::plus_seconds(t0, 61)).await,
            EnrolmentAttempt::Compare(legacy.to_string(), 1),
            "{kind:?}: the cooldown of VEZHA-230 still unlocks an old code, and the count starts again"
        );
        // a mint of the new format over the used-up old code: the new limit applies at once
        fixture.mint(kind, NEW_CODE).await;
        for expected in 1..=6 {
            assert_eq!(
                take(&client, kind, subject, t0).await,
                EnrolmentAttempt::Compare(NEW_CODE.to_string(), expected),
                "{kind:?}: the sixth guess of a new code is not refused"
            );
        }
        // and the other way: an old-format code minted over a dead new one is limited to five
        fixture.set_attempts(kind, 1000).await;
        fixture.mint(kind, "246810").await;
        for expected in 1..=5 {
            assert!(
                matches!(take(&client, kind, subject, t0).await, EnrolmentAttempt::Compare(_, n) if n == expected)
            );
        }
        assert_eq!(
            take(&client, kind, subject, t0).await,
            EnrolmentAttempt::Refused,
            "{kind:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_expired_new_format_code_costs_no_attempt_and_is_refused() {
    let fixture = Fixture::create(NEW_CODE, NEW_CODE).await;
    let client = fixture.client("expiry").await;
    for kind in KINDS {
        let subject = fixture.subject(kind);
        let past_expiry = datetime::plus_seconds(datetime::now(), 4 * 86_400);
        assert_eq!(
            take(&client, kind, subject, past_expiry).await,
            EnrolmentAttempt::Refused,
            "{kind:?}"
        );
        assert_eq!(
            fixture.attempts(kind).await,
            0,
            "{kind:?}: an expired code takes no attempt"
        );
        // not expired: the same row is given out
        assert!(matches!(
            take(&client, kind, subject, datetime::now()).await,
            EnrolmentAttempt::Compare(_, 1)
        ));
    }
}

/// 1200 attempts for a code of the new format from 40 separate connections (what replicas and a
/// pool do), 30 each, started together: exactly 1000 are given the code to compare, each with
/// its own count, and the other 200 are refused. The counter is one statement; a read followed by
/// a write would let several connections see the same count and give out more than 1000.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_connections_taking_twelve_hundred_attempts_are_given_the_new_code_exactly_a_thousand_times()
 {
    let _turn = crate::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let fixture = Fixture::create(NEW_CODE, NEW_CODE).await;
    for kind in KINDS {
        let subject = fixture.subject(kind);
        let mut clients = Vec::new();
        for n in 0..40 {
            clients.push(fixture.client(&format!("limit-race-{n}")).await);
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(clients.len()));
        let tasks: Vec<_> = clients
            .into_iter()
            .map(|client| {
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    let now = datetime::now();
                    let mut counts = Vec::new();
                    let mut refused = 0usize;
                    for _ in 0..30 {
                        match take_enrolment_otp_attempt(&client, kind, subject, now, 60)
                            .await
                            .expect("the statement runs")
                        {
                            EnrolmentAttempt::Compare(code, count) => {
                                assert_eq!(code, NEW_CODE);
                                counts.push(count);
                            }
                            EnrolmentAttempt::Refused => refused += 1,
                        }
                    }
                    (counts, refused)
                })
            })
            .collect();
        let (mut counts, mut refused) = (Vec::new(), 0usize);
        for task in tasks {
            let (given, no) = task.await.expect("the attempt task");
            counts.extend(given);
            refused += no;
        }
        counts.sort_unstable();
        assert_eq!(
            counts,
            (1..=1000).collect::<Vec<i32>>(),
            "{kind:?}: exactly the counts 1 to 1000, each once"
        );
        assert_eq!(refused, 200, "{kind:?}");
        assert_eq!(fixture.attempts(kind).await, 1000, "{kind:?}");
    }
}

/// Two guesses at the very edge of the limit, from two connections at the same instant, many
/// rounds: with the count at 999 exactly one of the pair is given the code (count 1000), the
/// other refused; a split read and write gives both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_simultaneous_guesses_at_the_edge_of_the_limit_give_the_code_out_once() {
    let _turn = crate::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let fixture = Fixture::create(NEW_CODE, NEW_CODE).await;
    for kind in KINDS {
        let subject = fixture.subject(kind);
        let (a, b) = (
            fixture.client("edge-a").await,
            fixture.client("edge-b").await,
        );
        for round in 0..40 {
            fixture.mint(kind, NEW_CODE).await;
            fixture.set_attempts(kind, 999).await;
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let now = datetime::now();
            let (ra, rb) = tokio::join!(
                async {
                    barrier.wait().await;
                    take_enrolment_otp_attempt(&a, kind, subject, now, 60).await
                },
                async {
                    barrier.wait().await;
                    take_enrolment_otp_attempt(&b, kind, subject, now, 60).await
                }
            );
            let given = [ra, rb]
                .into_iter()
                .map(|r| r.expect("the statement runs"))
                .filter(|r| matches!(r, EnrolmentAttempt::Compare(_, 1000)))
                .count();
            assert_eq!(
                given, 1,
                "{kind:?} round {round}: the 1000th attempt is given out once"
            );
            assert_eq!(fixture.attempts(kind).await, 1000, "{kind:?} round {round}");
        }
    }
}

/// The whole check, normalisation included, against the stored code of the new format.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_new_code_is_accepted_typed_raw_lower_case_grouped_spaced_and_with_the_look_alikes_folded()
 {
    // a code with a 0 and a 1 in it, so that o/O and i/I/l/L can be typed for them
    let stored = "0123456789AB";
    let fixture = Fixture::create(stored, stored).await;
    let client = fixture.client("typed").await;
    let accepted = [
        "0123456789AB",
        "0123456789ab",
        "0123-4567-89AB",
        "0123-4567-89ab",
        "0123 4567 89AB",
        " 0123-4567-89AB ",
        "\t0123456789AB\n",
        "o123456789AB",
        "O123456789AB",
        "0I23456789AB",
        "0l23456789AB",
        "oL23-4567-89ab",
    ];
    let refused = [
        "",
        " ",
        "-",
        "0123456789A",
        "0123456789ABC",
        "0123456789AC",
        "1123456789AB",
        "0123456789AB0123456789AB",
        "0123456789A\u{0412}",
        "\u{041E}123456789AB",
        "\u{FF10}123456789AB",
        "0123\u{2013}4567\u{2013}89AB",
        "0123\u{A0}4567\u{A0}89AB",
        "0123456789AB\u{0}",
        "uuuuuuuuuuuu",
        "123456",
    ];
    for kind in KINDS {
        let subject = fixture.subject(kind);
        let validate = |code: String| {
            let client = &client;
            async move {
                match kind {
                    EnrolmentOtp::Join => {
                        validate_join_otp(client, subject, &code, datetime::now(), 60).await
                    }
                    EnrolmentOtp::Reconnect => {
                        validate_reconnect_otp(client, subject, &code, datetime::now(), 60).await
                    }
                }
                .expect("the check runs")
            }
        };
        let mut taken = 0;
        for typed in accepted {
            taken += 1;
            assert!(
                validate(typed.to_string()).await,
                "{kind:?}: {typed:?} must open the code"
            );
        }
        for typed in refused {
            taken += 1;
            assert!(
                !validate(typed.to_string()).await,
                "{kind:?}: {typed:?} must not"
            );
        }
        // a 100 KiB input and a megabyte: refused, counted like any other guess, no panic
        for len in [100 * 1024, 1024 * 1024] {
            taken += 1;
            assert!(!validate("A".repeat(len)).await, "{kind:?}: {len} bytes");
        }
        assert_eq!(
            fixture.attempts(kind).await,
            taken,
            "{kind:?}: every guess took exactly one attempt"
        );
    }
}

/// An old 6-digit code still verifies, typed as it always was, and locks at five.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_old_six_digit_code_still_verifies_and_still_locks_at_five() {
    let fixture = Fixture::create("123456", "654321").await;
    let client = fixture.client("legacy-validate").await;
    let now = datetime::now();
    // the right code on the fifth attempt still opens it (the limit is five GUESSES)
    for _ in 0..4 {
        assert!(
            !validate_join_otp(&client, fixture.cluster, "000000", now, 60)
                .await
                .unwrap()
        );
    }
    assert!(
        validate_join_otp(&client, fixture.cluster, "123456", now, 60)
            .await
            .unwrap()
    );
    // five wrong, then the right one is refused
    for _ in 0..5 {
        assert!(
            !validate_reconnect_otp(&client, fixture.server, "000000", now, 60)
                .await
                .unwrap()
        );
    }
    assert!(
        !validate_reconnect_otp(&client, fixture.server, "654321", now, 60)
            .await
            .unwrap()
    );
    assert_eq!(fixture.attempts(EnrolmentOtp::Reconnect).await, 5);
}

/// The right code is accepted at attempt 1000 and refused at 1001; a wrong guess that uses the
/// 1000th attempt up kills the code for the right one too.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_right_code_opens_a_new_code_at_attempt_a_thousand_and_not_at_a_thousand_and_one() {
    let fixture = Fixture::create(NEW_CODE, NEW_CODE).await;
    let client = fixture.client("thousand").await;
    let now = datetime::now();
    for kind in KINDS {
        let subject = fixture.subject(kind);
        let check = |code: &'static str| {
            let client = &client;
            async move {
                match kind {
                    EnrolmentOtp::Join => {
                        validate_join_otp(client, subject, code, datetime::now(), 60).await
                    }
                    EnrolmentOtp::Reconnect => {
                        validate_reconnect_otp(client, subject, code, datetime::now(), 60).await
                    }
                }
                .expect("the check runs")
            }
        };
        fixture.set_attempts(kind, 999).await;
        assert!(
            check("0123-4567-89AB").await,
            "{kind:?}: the 1000th attempt is the right code"
        );
        assert!(
            !check("0123-4567-89AB").await,
            "{kind:?}: the 1001st is refused, the right code or not"
        );
        // used up by a wrong guess
        fixture.set_attempts(kind, 999).await;
        assert!(!check("ZZZZ-ZZZZ-ZZZZ").await);
        assert!(!check("0123-4567-89AB").await, "{kind:?}: dead");
        // and with the cooldown long over
        let later = datetime::plus_seconds(now, 86_400);
        let still = match kind {
            EnrolmentOtp::Join => validate_join_otp(&client, subject, NEW_CODE, later, 60).await,
            EnrolmentOtp::Reconnect => {
                validate_reconnect_otp(&client, subject, NEW_CODE, later, 60).await
            }
        };
        assert!(!still.unwrap(), "{kind:?}: a day later it is still dead");
    }
}
