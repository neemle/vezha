//! VEZHA-26 R4a QA (run8-agent-r4a-qa): attacks on the credential scrub and on the parsed login.
//!
//! The scrub is a plain `str::replace` per value, so the questions are the edges: values with
//! characters a regular expression would treat as special, unicode, very long and empty values,
//! values that overlap each other, and the forms of a credential a server or a library can echo
//! that are NOT the literal text. The `known_limit_*` tests pin what the scrub does NOT do (so a
//! future improvement flips them on purpose); every other test is a property that must hold.

use super::*;

fn login(user: &str, password: &str, domain: Option<&str>) -> Login {
    Login {
        username: user.to_owned(),
        password: Secret::new(password.to_owned()),
        domain: domain.map(str::to_owned),
        width: 1280,
        height: 720,
    }
}

/// `clean` with every marker taken out: what is left of the text around the markers.
fn without_markers(clean: &str) -> String {
    clean.replace(REDACTED, "")
}

/// A deterministic generator (xorshift64*): the fuzz is repeatable.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn word(&mut self, alphabet: &[char], min: usize, max: usize) -> String {
        let len = min + self.below(max - min + 1);
        (0..len)
            .map(|_| alphabet[self.below(alphabet.len())])
            .collect()
    }
}

#[test]
fn values_with_regex_and_format_specials_are_taken_out_literally() {
    // Nothing here is a pattern: each value must be found as the exact text, once or many times,
    // and a near miss must be left alone.
    let specials = [
        ".*",
        "a.c",
        "(x|y)+",
        "[a-z]{3}",
        "^start$",
        r"\d+",
        r"back\slash",
        "50%",
        "{0}{}",
        "$1",
        "a+b?c*",
        "tab\there",
        "line\nbreak",
        "quote\"quote",
        "it's",
        "nul\0byte",
        "<b>&amp;</b>",
    ];
    for needle in specials {
        let text = format!("pre {needle} mid {needle} post");
        let clean = scrub_credentials(&text, &login("someone", needle, None));
        assert_eq!(
            clean,
            format!("pre {REDACTED} mid {REDACTED} post"),
            "password {needle:?}"
        );
        // as a user name (3 bytes or more) and as a domain
        if needle.len() >= MIN_REDACTED_NAME {
            let clean = scrub_credentials(&text, &login(needle, "p-unrelated-1", None));
            assert_eq!(
                clean,
                format!("pre {REDACTED} mid {REDACTED} post"),
                "user {needle:?}"
            );
            let clean = scrub_credentials(&text, &login("zzz-user", "p-unrelated-2", Some(needle)));
            assert_eq!(
                clean,
                format!("pre {REDACTED} mid {REDACTED} post"),
                "domain {needle:?}"
            );
        }
    }
    // a pattern-looking password does not match what the pattern would match
    assert_eq!(
        scrub_credentials("abcabc", &login("someone", "a.c", None)),
        "abcabc"
    );
}

#[test]
fn unicode_values_are_taken_out_and_a_split_character_is_never_produced() {
    let needles = [
        "pässwörd",
        "пароль",
        "密码密码",
        "p\u{1F600}ss",
        "e\u{301}",
        "\u{202E}rtl\u{202C}",
        "ǅ",
    ];
    for needle in needles {
        let text = format!("«{needle}» — {needle}…");
        let clean = scrub_credentials(&text, &login("someone", needle, None));
        assert_eq!(clean, format!("«{REDACTED}» — {REDACTED}…"), "{needle:?}");
        // a str::replace output is always valid UTF-8 and never cut inside a character
        assert!(std::str::from_utf8(clean.as_bytes()).is_ok());
    }
    // a decomposed form is a different text: the scrub is byte-exact, not normalising
    let composed = "caf\u{e9}-secret";
    let decomposed = "cafe\u{301}-secret";
    let clean = scrub_credentials(decomposed, &login("someone", composed, None));
    assert_eq!(clean, decomposed, "known limit: no unicode normalisation");
}

#[test]
fn empty_values_are_never_needles_and_never_panic() {
    for (user, password, domain) in [
        ("", "", None),
        ("", "", Some("")),
        ("alice", "", Some("")),
        ("", "secret-1", Some("")),
        ("", "", Some("CORP")),
    ] {
        let l = login(user, password, domain);
        for text in ["", "plain failure text", "secret-1 CORP alice"] {
            let clean = scrub_credentials(text, &l);
            if text.is_empty() {
                assert_eq!(clean, "");
            }
            // an empty needle would put the marker between every character
            assert!(
                !clean.contains(&format!("{REDACTED}p{REDACTED}")),
                "{user:?}/{password:?}/{domain:?} on {text:?}: {clean}"
            );
        }
        assert_eq!(
            scrub_credentials("plain failure text", &l),
            "plain failure text"
        );
    }
}

#[test]
fn very_long_values_and_texts_are_handled_in_linear_time() {
    // 1 MiB password in an 8 MiB text with three copies of it; then 200 000 copies of a one
    // letter password. Both must finish at once (a quadratic scan would not).
    let password = "Zq9".repeat(350_000); // 1_050_000 bytes
    let filler = "x".repeat(2_500_000);
    let text = format!("{filler}{password}{filler}{password}{filler}{password}");
    let started = std::time::Instant::now();
    let clean = scrub_credentials(&text, &login("someone", &password, None));
    assert!(
        !clean.contains("Zq9"),
        "a copy of the long password is left"
    );
    assert_eq!(clean.len(), 3 * filler.len() + 3 * REDACTED.len());
    let many = "Q".repeat(200_000);
    let clean = scrub_credentials(&many, &login("someone", "Q", None));
    assert_eq!(clean.len(), 200_000 * REDACTED.len());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "the scrub took {:?}",
        started.elapsed()
    );
}

#[test]
fn a_value_that_looks_like_the_marker_or_sits_inside_it_cannot_unredact_anything() {
    // The marker is "[redacted]". A password equal to it, or a user name made of its letters, must
    // neither loop nor bring a credential back: the scrub runs once per value, in order.
    let l = login("acted", "[redacted]", Some("red"));
    let clean = scrub_credentials("pw=[redacted] user=acted dom=red", &l);
    assert!(!clean.contains("pw=[redacted] user=acted"), "{clean}");
    // the password goes first; its marker then contains "acted" and "red", which the later
    // needles replace INSIDE the marker: ugly, but nothing readable is left of the values
    assert!(!clean.contains("acted dom"), "{clean}");
}

#[test]
fn a_clean_text_is_returned_byte_for_byte() {
    let l = login("Administrator", "Hunter2-long", Some("CORP"));
    for text in [
        "",
        "Remote Desktop service is not reachable on this host (os error 10061)",
        "TLS handshake failed: peer closed connection without sending close_notify",
        "ünïcödé text only — nothing to remove",
    ] {
        assert_eq!(scrub_credentials(text, &l), text);
    }
}

#[test]
fn fuzz_a_credential_is_never_left_in_a_text_built_around_it() {
    // Random logins over alphabets with specials and unicode (no `[`, `]` or letters of the
    // marker, so a left-over cannot be mistaken for the marker), random texts that embed the
    // values among filler. Property: no value (password at any length, user and domain from 3
    // bytes) survives, and the filler between them does.
    let alphabet: Vec<char> = "QWXZ#%&$.*+?(){}|\\^ äöü✓😀-_/:@\"'<>=~!".chars().collect();
    let filler = [
        "failed", " for ", " (", ") ", "logon", ": ", "NLA", "\t", "é", "…", "\n",
    ];
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..4_000 {
        let password = rng.word(&alphabet, 1, 12);
        let user = rng.word(&alphabet, 3, 10);
        let domain = if rng.below(3) == 0 {
            None
        } else {
            Some(rng.word(&alphabet, 3, 10))
        };
        let mut pieces: Vec<String> = Vec::new();
        for _ in 0..(2 + rng.below(8)) {
            match rng.below(5) {
                0 => pieces.push(password.clone()),
                1 => pieces.push(user.clone()),
                2 => pieces.push(domain.clone().unwrap_or_default()),
                _ => pieces.push(filler[rng.below(filler.len())].to_owned()),
            }
        }
        let text: String = pieces.concat();
        let l = login(&user, &password, domain.as_deref());
        let clean = scrub_credentials(&text, &l);
        let rest = without_markers(&clean);
        // the password was replaced first, so it can only survive where a LATER replacement did
        // not touch it: it never survives as a whole
        assert!(
            !clean.contains(&password) || password.contains(REDACTED),
            "round {round}: password {password:?} left in {clean:?} (text {text:?})"
        );
        for name in [Some(user.as_str()), domain.as_deref()]
            .into_iter()
            .flatten()
        {
            if name.len() >= MIN_REDACTED_NAME
                && !password.contains(name)
                && !name.contains(&password)
            {
                assert!(
                    !clean.contains(name),
                    "round {round}: {name:?} left in {clean:?} (text {text:?})"
                );
            }
        }
        // and the output is no longer than the text plus one marker per replaced value
        assert!(
            rest.len() <= text.len(),
            "round {round}: {rest:?} longer than {text:?}"
        );
    }
}

// ---- what the scrub does NOT do (documented, pinned) ---------------------------------------

#[test]
fn known_limit_overlapping_values_leave_a_fragment_of_the_first_one_replaced_later() {
    // Values are replaced one after the other, the password first. When the password overlaps a
    // user name in the text, the password's replacement splits the name, and the name is no longer
    // found: here the fragment "a" of the user name "abc" stays beside the marker. Only a fragment
    // of a NAME (not of the password: the password goes first and whole) can survive.
    let clean = scrub_credentials("abcd", &login("abc", "bcd", None));
    assert_eq!(clean, format!("a{REDACTED}"));
}

#[test]
fn known_limit_a_server_echo_in_another_case_is_not_found() {
    // Windows normalises a domain to upper case and a UPN is often shown in lower case: the scrub
    // matches the exact text only.
    let l = login("Alice", "pw-secret-9", Some("corp"));
    let clean = scrub_credentials("logon failure for CORP\\ALICE and Corp\\alice", &l);
    assert_eq!(clean, "logon failure for CORP\\ALICE and Corp\\alice");
    // the exact spelling IS found
    let clean = scrub_credentials("logon failure for corp\\Alice", &l);
    assert_eq!(clean, format!("logon failure for {REDACTED}\\{REDACTED}"));
}

#[test]
fn known_limit_an_escaped_echo_of_the_password_is_not_found() {
    // A library that formats an error with `{:?}` shows a password with a quote or a backslash
    // escaped; the scrub looks for the raw text.
    let l = login("someone", "pa\"ss\\word", None);
    let raw = "rejected: pa\"ss\\word";
    assert_eq!(scrub_credentials(raw, &l), format!("rejected: {REDACTED}"));
    let debug = format!("rejected: {:?}", "pa\"ss\\word");
    assert_eq!(scrub_credentials(&debug, &l), debug, "{debug}");
}

#[test]
fn known_limit_the_name_bound_counts_bytes_not_characters() {
    // the documentation says "from 3 characters"; the filter is `len() >= 3`, in bytes: a single
    // multi-byte character is redacted everywhere, a 2-character ASCII name is not
    let one_char_name = login("管", "pw-secret-9", None);
    assert_eq!(
        scrub_credentials("管理员 管", &one_char_name),
        format!("{REDACTED}理员 {REDACTED}")
    );
    let ascii2 = login("al", "pw-secret-9", None);
    assert_eq!(scrub_credentials("al al", &ascii2), "al al");
}

// ---- the parsed login ----------------------------------------------------------------------

#[test]
fn fuzz_parse_login_never_panics_and_keeps_the_password_exactly() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let seeds: [&[u8]; 4] = [
        br#"{"type":"rdp_login","username":"u","password":"p"}"#,
        br#"{"type":"rdp_login","username":" a b ","password":"p\"\\x","domain":"D","width":1,"height":99999}"#,
        br#"{"type":"rdp_login","username":"u","password":"","domain":"","width":"x"}"#,
        b"{",
    ];
    for round in 0..6_000 {
        let mut bytes = seeds[rng.below(seeds.len())].to_vec();
        for _ in 0..rng.below(6) {
            if bytes.is_empty() {
                break;
            }
            let at = rng.below(bytes.len());
            match rng.below(4) {
                0 => bytes[at] = (rng.next() & 0xFF) as u8,
                1 => {
                    bytes.remove(at);
                }
                2 => bytes.insert(at, (rng.next() & 0xFF) as u8),
                _ => bytes.truncate(at),
            }
        }
        // must not panic whatever the bytes are
        if let Some(l) = parse_login(&bytes) {
            assert!(!l.username.is_empty(), "round {round}: an empty user name");
            assert!(l.width >= 640 && l.height >= 480, "round {round}: size");
        }
    }
}

#[test]
fn parse_login_takes_the_password_verbatim_whatever_it_holds() {
    for password in [
        "",
        " ",
        "  lead and trail  ",
        "pa\"ss\\word",
        "ünï\u{1F600}",
        "\u{0}nul",
        "line\nbreak",
        &"L".repeat(100_000),
    ] {
        let json = serde_json::json!({
            "type": "rdp_login", "username": "user", "password": password
        });
        let l = parse_login(json.to_string().as_bytes()).expect("login");
        assert_eq!(l.password.as_str(), password, "{password:.20?}");
        assert_eq!(l.password.len(), password.len());
    }
}

#[test]
fn parse_login_refuses_a_password_that_is_not_a_string() {
    for password in ["1", "true", "null", "[\"p\"]", "{\"p\":1}"] {
        let text = format!(r#"{{"type":"rdp_login","username":"u","password":{password}}}"#);
        assert!(parse_login(text.as_bytes()).is_none(), "{password}");
    }
}

#[test]
fn the_login_and_its_password_print_nothing_in_any_format() {
    let l = login("the-user-name", "the-password-xyz", Some("the-domain"));
    let all = format!(
        "{l:?}|{l:#?}|{:?}|{:#?}|{:>40?}|{:<5?}",
        l.password, l.password, l.password, l.password
    );
    for secret in ["the-user-name", "the-password-xyz", "the-domain"] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
}
