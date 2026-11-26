//! VEZHA-61 slice A, independent QA (run8-v61a-qa): what the dev's tests do not reach. Adversarial
//! inputs against the bundle parser, the canonical message, the key set, the version order and the
//! download URL / redirect rules. Platform independent (no unix-only item), so these also compile
//! on the Windows job.
use super::bundle::{b64, hex, keyset, running, sk, Spec, NOW};
use super::signing::{
    canonical_message, echo, parse_bundle, require_https, verify_offer, KeySet, Offer, Verified,
    CLOCK_FLOOR_UNIX, MAX_BUNDLE_BYTES,
};
use super::*;
use ed25519_dalek::Signer;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn check(keys: &KeySet, text: &str, spec: &Spec, now: u64) -> Result<Verified, String> {
    verify_offer(
        keys,
        text,
        &Offer {
            target_version: &spec.version,
            expected_sha256: &spec.sha_hex(),
            command_scope: &UpdateScope::default(),
        },
        &running(),
        now,
    )
}

/// The group order of the Ed25519 base point, little endian.
const L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn sig_bytes(spec: &Spec, key: &ed25519_dalek::SigningKey) -> [u8; 64] {
    key.sign(&spec.message()).to_bytes()
}

// ---- (1) cryptography ----

#[test]
fn a_non_canonical_s_is_refused_malleability() {
    // sig' = R || (S + L): the same point equation holds, so a NON-strict verifier accepts it.
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let honest = sig_bytes(&spec, &key);
    let mut forged = honest;
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(honest[32 + i]) + u16::from(L_LE[i]) + carry;
        forged[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes");
    assert_ne!(forged, honest);
    let text = spec.json_with(&b64(&forged));
    assert!(check(&keys, &spec.bundle(&key), &spec, NOW).is_ok());
    let r = check(&keys, &text, &spec, NOW);
    assert!(r.is_err(), "malleable signature accepted: {r:?}");
}

#[test]
fn the_signature_halves_cannot_be_tampered_with() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let honest = sig_bytes(&spec, &key);
    // every single-bit flip of the 64 bytes is refused (512 cases)
    for byte in 0..64 {
        for bit in 0..8 {
            let mut s = honest;
            s[byte] ^= 1 << bit;
            assert!(
                check(&keys, &spec.json_with(&b64(&s)), &spec, NOW).is_err(),
                "flip {byte}/{bit} accepted"
            );
        }
    }
}

#[test]
fn every_small_order_and_non_canonical_point_is_refused_as_a_key() {
    // the 8 small-order points (canonical encodings), plus the non-canonical encodings of the
    // identity (y = p+1) and of the order-4 point (y = p)
    let weak = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for w in weak {
        let r = KeySet::parse(&format!("k1:{w}"), "", "");
        assert!(r.is_err(), "weak key {w} accepted into the key set");
    }
}

#[test]
fn the_canonical_message_overflow_boundary_and_collisions() {
    let sha = [7u8; 32];
    let max = "a".repeat(65_535);
    assert!(canonical_message(&max, "1", "l", "x", &sha, 1).is_ok());
    let over = "a".repeat(65_536);
    assert!(canonical_message(&over, "1", "l", "x", &sha, 1).is_err());
    assert!(canonical_message("k", &over, "l", "x", &sha, 1).is_err());
    assert!(canonical_message("k", "1", &over, "x", &sha, 1).is_err());
    assert!(canonical_message("k", "1", "l", &over, &sha, 1).is_err());
    // injectivity over a pool of tuples built from a tiny alphabet that includes NUL and the
    // length-prefix bytes themselves
    let atoms = [
        "", "a", "b", "\0", "\0\0", "\0a", "a\0", "\u{1}", "\u{1}\0", "\0\u{1}", "ab",
    ];
    let mut seen = std::collections::HashMap::new();
    let mut n = 0usize;
    for k in atoms {
        for v in atoms {
            for o in atoms {
                for a in atoms {
                    let m = canonical_message(k, v, o, a, &sha, 5).unwrap();
                    n += 1;
                    if let Some(prev) = seen.insert(m, (k, v, o, a)) {
                        panic!("collision: {prev:?} and {:?}", (k, v, o, a));
                    }
                }
            }
        }
    }
    assert_eq!(n, atoms.len().pow(4));
    // expiry is 8 bytes big endian at the very end, sha 32 bytes before it
    let m = canonical_message("k", "1", "l", "x", &sha, 0x0102_0304_0506_0708).unwrap();
    assert_eq!(&m[m.len() - 8..], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(&m[m.len() - 40..m.len() - 8], &sha);
    assert_eq!(&m[..22], b"vezha-agent-update/v2\0");
}

// ---- (2) bundle parsing ----

fn replace_json(spec: &Spec, key: &ed25519_dalek::SigningKey, from: &str, to: &str) -> String {
    let t = spec.bundle(key);
    assert!(t.contains(from), "{from} not in {t}");
    t.replacen(from, to, 1)
}

#[test]
fn json_strictness_table() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let good = spec.bundle(&key);
    assert!(check(&keys, &good, &spec, NOW).is_ok());
    let exp = spec.expiry.to_string();
    let sig = spec.signature(&key);
    let mut bad: Vec<(&str, String)> = vec![
        (
            "duplicate top-level field",
            good.replacen("\"v\":2", "\"v\":2,\"v\":2", 1),
        ),
        (
            "duplicate kid",
            good.replacen("\"kid\":\"k1\"", "\"kid\":\"k1\",\"kid\":\"k1\"", 1),
        ),
        (
            "duplicate in scope",
            good.replacen("\"os\":\"linux\"", "\"os\":\"linux\",\"os\":\"linux\"", 1),
        ),
        (
            "unknown top-level field",
            good.replacen("\"v\":2", "\"v\":2,\"x\":1", 1),
        ),
        (
            "unknown scope field",
            good.replacen("\"os\":\"linux\"", "\"os\":\"linux\",\"x\":1", 1),
        ),
        ("float expiry", good.replacen(&exp, &format!("{exp}.0"), 1)),
        ("exponent expiry", good.replacen(&exp, "1.9e9", 1)),
        ("negative expiry", good.replacen(&exp, "-1", 1)),
        ("negative zero expiry", good.replacen(&exp, "-0", 1)),
        (
            "leading zero expiry",
            good.replacen(&exp, &format!("0{exp}"), 1),
        ),
        (
            "plus sign expiry",
            good.replacen(&exp, &format!("+{exp}"), 1),
        ),
        (
            "string expiry",
            good.replacen(&exp, &format!("\"{exp}\""), 1),
        ),
        (
            "overflow expiry",
            good.replacen(&exp, "18446744073709551616", 1),
        ),
        ("huge expiry", good.replacen(&exp, &"9".repeat(400), 1)),
        ("v as float", good.replacen("\"v\":2", "\"v\":2.0", 1)),
        ("v as string", good.replacen("\"v\":2", "\"v\":\"2\"", 1)),
        ("v as 3", good.replacen("\"v\":2", "\"v\":3", 1)),
        (
            "v as 4294967298",
            good.replacen("\"v\":2", "\"v\":4294967298", 1),
        ),
        (
            "scope as array",
            good.replacen("\"scope\":{", "\"scope\":[", 1),
        ),
        (
            "null kid",
            good.replacen("\"kid\":\"k1\"", "\"kid\":null", 1),
        ),
        ("trailing garbage", format!("{good}x")),
        ("trailing object", format!("{good}{{}}")),
        ("trailing NUL", format!("{good}\0")),
        ("leading BOM", format!("\u{feff}{good}")),
        ("leading NUL", format!("\0{good}")),
        ("two bundles", format!("{good}{good}")),
        (
            "lone surrogate in kid",
            good.replacen("\"kid\":\"k1\"", "\"kid\":\"\\ud800\"", 1),
        ),
        (
            "NUL in kid",
            good.replacen("\"kid\":\"k1\"", "\"kid\":\"k\\u00001\"", 1),
        ),
        (
            "non-ascii kid",
            good.replacen("\"kid\":\"k1\"", "\"kid\":\"k\u{0661}\"", 1),
        ),
        (
            "space in version",
            good.replacen("\"version\":\"0.9.0\"", "\"version\":\"0.9.0 \"", 1),
        ),
        (
            "newline in version",
            good.replacen("\"version\":\"0.9.0\"", "\"version\":\"0.9.0\\n\"", 1),
        ),
        ("empty signature", good.replacen(&sig, "", 1)),
        (
            "deep nesting in an unknown field",
            format!(
                "{{\"v\":2,\"x\":{}1{},\"kid\":\"k1\"}}",
                "[".repeat(1500),
                "]".repeat(1500)
            ),
        ),
        ("only braces", "{}".to_string()),
        ("array", "[]".to_string()),
        ("null", "null".to_string()),
    ];
    // the same signature bytes in other base64 spellings (the verifier must take exactly one)
    let raw = sig_bytes(&spec, &key);
    let std = b64(&raw);
    let urlsafe = std.replace('+', "-").replace('/', "_");
    let nopad = std.trim_end_matches('=').to_string();
    assert!(
        std.ends_with("=="),
        "a 64-byte signature has two padding characters"
    );
    let spaced = format!("{} {}", &std[..20], &std[20..]);
    let nl = format!("{}\\n{}", &std[..20], &std[20..]);
    bad.push(("base64 without padding", spec.json_with(&nopad)));
    bad.push(("base64 url-safe alphabet", spec.json_with(&urlsafe)));
    bad.push(("base64 with a space", spec.json_with(&spaced)));
    bad.push(("base64 with a newline", spec.json_with(&nl)));
    bad.push((
        "base64 with extra padding",
        spec.json_with(&format!("{std}=")),
    ));
    bad.push((
        "base64 padding stripped by one",
        spec.json_with(&std[..std.len() - 1]),
    ));
    // last character carrying non-zero trailing bits: same 64 bytes, non-canonical encoding
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let last = std.trim_end_matches('=').chars().last().unwrap();
    let idx = alphabet.find(last).unwrap();
    let alt = alphabet.chars().nth(idx ^ 1).unwrap();
    let mut trailing = std.trim_end_matches('=').to_string();
    trailing.pop();
    trailing.push(alt);
    trailing.push_str("==");
    bad.push((
        "base64 non-canonical trailing bits",
        spec.json_with(&trailing),
    ));
    for (what, text) in &bad {
        let r = check(&keys, text, &spec, NOW);
        assert!(r.is_err(), "{what}: ACCEPTED");
        // and the parser alone never panics (done by catch_unwind below)
        assert!(
            catch_unwind(AssertUnwindSafe(|| parse_bundle(text))).is_ok(),
            "{what}: panic"
        );
    }
}

#[test]
fn json_spellings_that_are_legitimately_the_same_value_verify_the_same() {
    // pins (not defects): insignificant whitespace, key order and unicode escapes decode to the same
    // fields, and the signature covers the decoded fields, so every spelling means the same update
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let honest = check(&keys, &spec.bundle(&key), &spec, NOW).unwrap();
    let pretty = format!(
        " \n{{\n \"signature\" : \"{}\",\n \"expiry\":{},\n\"scope\":{{\"sha256\":\"{}\",\"arch\":\"x86_64\",\"os\":\"linux\",\"version\":\"0.9.0\"}},\"kid\":\"k1\",\"v\":2}}\n\n",
        spec.signature(&key),
        spec.expiry,
        spec.sha_hex()
    );
    assert_eq!(check(&keys, &pretty, &spec, NOW).unwrap(), honest);
    let escaped = replace_json(&spec, &key, "\"kid\":\"k1\"", "\"kid\":\"k\\u0031\"");
    assert_eq!(check(&keys, &escaped, &spec, NOW).unwrap(), honest);
}

#[test]
fn the_size_limit_is_exact_and_applies_before_any_parse() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let full = spec.bundle(&key);
    for total in [MAX_BUNDLE_BYTES - 1, MAX_BUNDLE_BYTES] {
        let lead = format!("{}{full}", " ".repeat(total - full.len()));
        assert_eq!(lead.len(), total);
        assert!(
            check(&keys, &lead, &spec, NOW).is_ok(),
            "{total} leading blanks"
        );
    }
    let over = format!("{}{full}", " ".repeat(MAX_BUNDLE_BYTES + 1 - full.len()));
    assert_eq!(over.len(), MAX_BUNDLE_BYTES + 1);
    let e = check(&keys, &over, &spec, NOW).unwrap_err();
    assert!(e.contains("longer than"), "{e}");
    // a multi-byte character straddling the limit is counted in BYTES
    let wide = format!("{full}{}", "\u{3000}".repeat(1400)); // 3 bytes each, > 4096 in all
    assert!(wide.len() > MAX_BUNDLE_BYTES);
    assert!(check(&keys, &wide, &spec, NOW)
        .unwrap_err()
        .contains("longer than"));
}

#[test]
fn a_huge_input_is_refused_in_constant_time_and_memory() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    // 256 MiB of '{': refused by length, not by parsing a nesting 256 million deep
    let big = "{".repeat(256 * 1024 * 1024);
    let t = std::time::Instant::now();
    let e = check(&keys, &big, &spec, NOW).unwrap_err();
    let took = t.elapsed();
    eprintln!("QA61 256 MiB bundle refused in {took:?}");
    assert!(e.contains("longer than"));
    assert!(took < Duration::from_secs(2), "took {took:?}");
    let blanks = " ".repeat(64 * 1024 * 1024);
    let t = std::time::Instant::now();
    let e = check(&keys, &blanks, &spec, NOW).unwrap_err();
    let took = t.elapsed();
    eprintln!("QA61 64 MiB blank bundle refused in {took:?}");
    assert!(e.contains("longer than"), "{e}");
    assert!(took < Duration::from_secs(20), "took {took:?}");
}

// ---- (3) policy ----

#[test]
fn version_order_table() {
    // (candidate, running, strictly newer?)
    let table = [
        ("0.9.0", "0.10.0", false),
        ("0.10.0", "0.9.0", true),
        ("0.8.36", "0.8.35", true),
        ("0.8.35", "0.8.35", false),
        ("0.8.35+build7", "0.8.35", false),
        ("0.8.35", "0.8.35+build7", false),
        ("0.8.36+a", "0.8.35+z", true),
        ("0.8.35", "0.8.35-rc.1", true),
        ("0.8.35-rc.1", "0.8.35", false),
        ("0.8.35-rc.2", "0.8.35-rc.10", false),
        ("0.8.35-rc.10", "0.8.35-rc.2", true),
        ("0.8.35-alpha", "0.8.35-alpha.1", false),
        ("0.8.35-alpha.1", "0.8.35-alpha", true),
        ("0.8.35-1", "0.8.35-a", false),
        ("0.8.35-a", "0.8.35-1", true),
        ("1.0.0", "0.99.99", true),
        ("1.0", "1.0.0", false),
        ("1.0.1", "1.0", true),
        ("v0.9.0", "0.8.35", true),
        ("0.09.0", "0.9.0", false),
        ("0.9.0", "0.09.0", false),
        ("18446744073709551615", "1", false), // 20 digits: more than 18, not a version
        ("999999999999999999", "1", true),
        ("0.9.0.0.0.1", "0.9.0", true),
    ];
    for (cand, run, want) in table {
        let got = is_strictly_newer(cand, run);
        match (got, want) {
            (Ok(g), w) => assert_eq!(g, w, "{cand} vs {run}"),
            (Err(_), _) => assert_eq!(cand, "18446744073709551615", "{cand} vs {run} unreadable"),
        }
    }
    for bad in [
        "",
        "v",
        "1..2",
        "1.2.",
        ".1",
        "1.2.3.4.5.6.7",
        "1.0.0-",
        "1.0.0+",
        "1.0.0-rc.01",
        "1.0.0-rc..1",
        "1.0.0 ",
        " 1.0.0",
        "1.0.0\n",
        "1.0.0-rc\n",
        "１.０.０",
        "1.0.0-é",
        "0x10",
        "1e3",
        "-1",
        "+1",
    ] {
        assert!(parse_version(bad).is_none(), "{bad:?} parsed");
    }
}

#[test]
fn a_running_version_that_cannot_be_read_refuses_every_update() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    for v in ["", "garbage", "0.8", "0.8.35-", "dev", "0.8.35 "] {
        let run = RunningBuild {
            version: v.to_string(),
            ..running()
        };
        let r = verify_offer(
            &keys,
            &spec.bundle(&key),
            &Offer {
                target_version: &spec.version,
                expected_sha256: &spec.sha_hex(),
                command_scope: &UpdateScope::default(),
            },
            &run,
            NOW,
        );
        if v == "0.8" {
            assert!(r.is_ok(), "0.8 is a readable version: {r:?}");
        } else {
            assert!(r.is_err(), "running {v:?}: accepted");
        }
    }
    // and the real build version is readable (a build whose own version is not would refuse all)
    assert!(parse_version(&RunningBuild::current().version).is_some());
}

#[test]
fn the_signed_version_must_be_the_offered_string_not_merely_an_equal_version() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec {
        version: "0.9.0+x".into(),
        ..Spec::good()
    };
    let text = spec.bundle(&key);
    for offered in ["0.9.0", "0.9.0+y", "v0.9.0+x", "0.9.0+X", "0.9.00+x"] {
        let r = verify_offer(
            &keys,
            &text,
            &Offer {
                target_version: offered,
                expected_sha256: &spec.sha_hex(),
                command_scope: &UpdateScope::default(),
            },
            &running(),
            NOW,
        );
        assert!(r.is_err(), "{offered} accepted");
    }
    assert!(check(&keys, &text, &spec, NOW).is_ok());
}

#[test]
fn expiry_and_clock_boundaries() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    for (expiry, now, ok) in [
        (NOW + 1, NOW, true),
        (NOW, NOW, false),
        (NOW - 1, NOW, false),
        (u64::MAX, NOW, true),
        (0, NOW, false),
        (CLOCK_FLOOR_UNIX + 1, CLOCK_FLOOR_UNIX, true),
        (CLOCK_FLOOR_UNIX + 1, CLOCK_FLOOR_UNIX - 1, false),
        (u64::MAX, 0, false),
        (u64::MAX, 1, false),
        (u64::MAX, u64::MAX, false),
        (u64::MAX, u64::MAX - 1, true),
    ] {
        let spec = Spec {
            expiry,
            ..Spec::good()
        };
        let r = check(&keys, &spec.bundle(&key), &spec, now);
        assert_eq!(r.is_ok(), ok, "expiry {expiry} now {now}: {r:?}");
    }
}

#[test]
fn the_offered_checksum_is_compared_to_the_signed_one_in_any_case_and_only_exactly() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let text = spec.bundle(&key);
    let sha = spec.sha_hex();
    let run = |offered: &str| {
        verify_offer(
            &keys,
            &text,
            &Offer {
                target_version: &spec.version,
                expected_sha256: offered,
                command_scope: &UpdateScope::default(),
            },
            &running(),
            NOW,
        )
    };
    assert!(run(&sha).is_ok());
    assert!(run(&sha.to_uppercase()).is_ok());
    for bad in [
        format!("{sha} "),
        format!(" {sha}"),
        sha[..63].to_string(),
        format!("{sha}0"),
        format!("0x{sha}"),
        String::new(),
    ] {
        assert!(run(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn download_urls_by_table() {
    for ok in [
        "https://h.example/a",
        "HtTpS://H.EXAMPLE/a",
        "https://h.example:8443/a?b=c#d",
        "https://h.example./a",
        "  https://h.example/a", // the url crate trims leading blanks: parsed as https
        "https://h.example\t/a",
        "https:/h.example/a",
        "https:h.example/a",
        "https:///h.example/a",
        "https://@h.example/a",     // an EMPTY userinfo carries no credential
        "\u{0}https://h.example/a", // leading C0 controls are trimmed by the parser, the same one that connects
    ] {
        assert_eq!(require_https(ok), Ok(()), "{ok:?}");
    }
    for bad in [
        "http://h.example/a",
        "HTTP://h.example/a",
        "httpss://h.example/a",
        "https+unix://h.example/a",
        "ws://h.example/a",
        "wss://h.example/a",
        "file:///a",
        "https://good.example@evil.example/a",
        "https://good.example:pw@evil.example/a",
        "https://:pw@evil.example/a",
        "https://",
        "https://:443/a",
        "https://h.example:99999/a",
        "https://h .example/a",
        "https://[::1/a",
        "x\nhttps://h.example/a",
    ] {
        let r = require_https(bad);
        assert!(r.is_err(), "{bad:?} accepted");
    }
    // a backslash ends the authority (WHATWG): the host the agent connects to is the one BEFORE
    // it, which is also the host `require_https` and the redirect rules see (one parser for all)
    let u = reqwest::Url::parse("https://evil.example\\@good.example/a").unwrap();
    assert_eq!(u.host_str(), Some("evil.example"));
    assert_eq!(
        require_https("https://evil.example\\@good.example/a"),
        Ok(())
    );
}

#[test]
fn redirects_from_https_never_reach_http_by_any_chain() {
    let u = |s: &str| reqwest::Url::parse(s).unwrap();
    let o = u("https://h.example/a");
    // direct
    assert!(!redirect_allowed(
        &o,
        std::slice::from_ref(&o),
        &u("http://h.example/b")
    ));
    assert!(!redirect_allowed(
        &o,
        std::slice::from_ref(&o),
        &u("http://h.example:443/b")
    ));
    assert!(!redirect_allowed(
        &o,
        std::slice::from_ref(&o),
        &u("HTTP://H.EXAMPLE/b")
    ));
    // after an https hop
    let hop = u("https://h.example/b");
    assert!(redirect_allowed(&o, std::slice::from_ref(&o), &hop));
    assert!(!redirect_allowed(
        &o,
        &[o.clone(), hop.clone()],
        &u("http://h.example/c")
    ));
    // a same-host https hop on another port, another host, userinfo, a 4th hop
    assert!(!redirect_allowed(
        &o,
        std::slice::from_ref(&o),
        &u("https://h.example:8443/b")
    ));
    assert!(!redirect_allowed(
        &o,
        std::slice::from_ref(&o),
        &u("https://evil.example/b")
    ));
    assert!(!redirect_allowed(
        &o,
        std::slice::from_ref(&o),
        &u("https://h.example.evil/b")
    ));
    assert!(!redirect_allowed(
        &o,
        std::slice::from_ref(&o),
        &u("https://u@h.example/b")
    ));
    let four = vec![o.clone(), hop.clone(), hop.clone(), hop.clone()];
    assert!(!redirect_allowed(&o, &four, &hop));
    // the legacy flow's http origin may be upgraded to https and then never back
    let h = u("http://h.example/a");
    assert!(redirect_allowed(
        &h,
        std::slice::from_ref(&h),
        &u("https://h.example/a")
    ));
    assert!(!redirect_allowed(
        &h,
        &[h.clone(), u("https://h.example/a")],
        &u("http://h.example/a")
    ));
}

// ---- the key set ----

#[test]
fn the_key_set_specification_edge_cases() {
    let k1 = hex(&sk(1).verifying_key().to_bytes());
    let k2 = hex(&sk(2).verifying_key().to_bytes());
    // accepted spellings
    assert!(KeySet::parse(&format!("a:{k1}"), "", "")
        .unwrap()
        .is_enforcing());
    assert!(KeySet::parse(&format!(" a:{k1} , b:{} ", k2.to_uppercase()), "", "").is_ok());
    // blank means no key set (the documented legacy switch)
    for blank in ["", " ", "\t", "  \n "] {
        assert!(
            !KeySet::parse(blank, "", "").unwrap().is_enforcing(),
            "{blank:?}"
        );
    }
    // anything else that is not a valid key set is an Err, never "no key set"
    for bad in [
        ",".to_string(),
        ",,".to_string(),
        "a".to_string(),
        "a:".to_string(),
        ":".to_string(),
        format!(":{k1}"),
        format!("a:{k1}:{k2}"),
        format!("a:{k1},"),
        format!(",a:{k1}"),
        format!("a:{k1},a:{k2}"),
        format!("a:{k1},b:{k1}"),
        format!("a:{k1},b:{k2},c:{k1}"),
        format!("a b:{k1}"),
        format!("a:0x{k1}"),
        format!("é:{k1}"),
        format!("{}:{k1}", "k".repeat(33)),
        format!("a:{}", &k1[..62]),
        format!("a:{k1}00"),
        "garbage".to_string(),
        "\0".to_string(),
        format!("a;b:{k1}"),
    ] {
        assert!(KeySet::parse(&bad, "", "").is_err(), "{bad:?} did not fail");
    }
    // a malformed deny list is an Err too, even beside a good key
    let good = format!("a:{k1}");
    for (kids, shas) in [
        (",", ""),
        ("a b", ""),
        ("", ","),
        ("", "zz"),
        ("", &"A".repeat(64)[..]),
        ("", &"a".repeat(63)[..]),
    ] {
        assert!(
            KeySet::parse(&good, kids, shas).is_err(),
            "{kids:?} {shas:?}"
        );
    }
    assert!(KeySet::parse(&good, "x,y", &"a".repeat(64)).is_ok());
}

#[test]
fn qa_finding_pin_a_deny_list_without_keys_does_not_enforce_anything() {
    // PIN of current behaviour (see TESTING.md, VEZHA-61 slice A QA, finding N2): VEZHA_UPDATE_REVOKED_*
    // set while VEZHA_UPDATE_KEYS is unset or blank (a typo in the variable name, an empty CI
    // secret) is a valid, NON-enforcing key set: the legacy unsigned flow, and the deny lists are
    // consulted nowhere.
    let ks = KeySet::parse("", "k1", &"a".repeat(64)).unwrap();
    assert!(!ks.is_enforcing());
    let policy = UpdatePolicy::from_keys(ks);
    assert!(!policy.https_only);
    assert!(signature_policy(policy.keys.is_enforcing(), "").is_ok());
}

#[tokio::test]
async fn a_malformed_embedded_key_set_refuses_the_update_before_any_network_or_file_access() {
    // meaningful only in a build whose VEZHA_UPDATE_KEYS (or a deny list) is malformed (QA runs the
    // suite that way); in the shipped build the embedded set parses and this test is a no-op
    if KeySet::embedded().is_ok() {
        return;
    }
    let r = perform_upgrade_scoped(
        "http://127.0.0.1:9/never",
        &"a".repeat(64),
        "99.0.0",
        "",
        None,
        &UpdateScope::default(),
    )
    .await;
    let e = r.expect_err("a malformed key set must refuse").to_string();
    assert!(e.contains("unusable"), "{e}");
}

// ---- (4) hostile input: a second fuzz with its own generator, structure aware ----

#[test]
fn qa_fuzz_20000_structure_aware_mutations_never_panic_and_never_verify_as_another_update() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let honest_text = spec.bundle(&key);
    let honest = check(&keys, &honest_text, &spec, NOW).unwrap();
    let mut state = 0x0123_4567_89ab_cdefu64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let tokens = [
        "null",
        "true",
        "[]",
        "{}",
        "-1",
        "1e999",
        "18446744073709551616",
        "\"\"",
        "\"\\ud800\"",
        "\"\\u0000\"",
        "0",
        "1.5",
        "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
    ];
    let mut panics = 0usize;
    let mut oks = 0usize;
    let mut errs = 0usize;
    let rounds = 20_000;
    for _ in 0..rounds {
        let mut v: serde_json::Value = serde_json::from_str(&honest_text).unwrap();
        for _ in 0..(1 + next() % 3) {
            let paths: [&[&str]; 8] = [
                &["v"],
                &["kid"],
                &["scope"],
                &["scope", "version"],
                &["scope", "os"],
                &["scope", "arch"],
                &["scope", "sha256"],
                &["expiry"],
            ];
            let p = paths[(next() % 8) as usize];
            let token = tokens[(next() % tokens.len() as u64) as usize];
            let repl: serde_json::Value =
                serde_json::from_str(token).unwrap_or(serde_json::Value::Null);
            let slot = match p {
                [a] => v.get_mut(*a),
                [a, b] => v.get_mut(*a).and_then(|s| s.get_mut(*b)),
                _ => None,
            };
            if let Some(slot) = slot {
                match next() % 3 {
                    0 => *slot = repl,
                    1 => {
                        // remove
                        match p {
                            [a] => {
                                v.as_object_mut().unwrap().remove(*a);
                            }
                            [a, b] => {
                                if let Some(o) = v.get_mut(*a).and_then(|s| s.as_object_mut()) {
                                    o.remove(*b);
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {
                        if let Some(s) = slot.as_str() {
                            let mut b = s.as_bytes().to_vec();
                            if !b.is_empty() {
                                let at = (next() as usize) % b.len();
                                b[at] = b"0aZ-._ \0/"[(next() % 9) as usize];
                            }
                            *slot =
                                serde_json::Value::String(String::from_utf8_lossy(&b).into_owned());
                        }
                    }
                }
            }
        }
        let mut text = serde_json::to_string(&v).unwrap();
        // textual layer: duplicate a random field, or cut/extend
        match next() % 6 {
            0 => {
                let at = (next() as usize) % text.len();
                if text.is_char_boundary(at) {
                    text.truncate(at);
                }
            }
            1 => text.push_str(["x", "}", ",", "{}", "\0"][(next() % 5) as usize]),
            2 => text = text.replacen("\"expiry\"", "\"expiry\":1,\"expiry\"", 1),
            3 => text = text.replacen("\"scope\"", "\"scope\":{},\"scope\"", 1),
            _ => {}
        }
        let res = catch_unwind(AssertUnwindSafe(|| check(&keys, &text, &spec, NOW)));
        match res {
            Err(_) => panics += 1,
            Ok(Err(_)) => errs += 1,
            Ok(Ok(got)) => {
                oks += 1;
                assert_eq!(got, honest, "accepted as another update: {text}");
            }
        }
    }
    eprintln!("QA61 fuzz rounds={rounds} panics={panics} errs={errs} oks_equal_to_honest={oks}");
    assert_eq!(panics, 0);
    assert_eq!(oks + errs, rounds);
}

/// Printable ASCII only: what may be put in a log line or a CommandResult.
fn is_log_safe(s: &str) -> bool {
    s.chars().all(|c| c == ' ' || c.is_ascii_graphic())
}

#[test]
fn echo_escapes_and_caps_text_from_outside() {
    // FLIPPED from `qa_finding_pin_a_parse_error_echoes_bundle_text_with_control_characters_...`
    // (QA finding N3, fixed by the TL review)
    assert_eq!(echo("plain 0.9.0-rc.1", 64), "plain 0.9.0-rc.1");
    assert_eq!(
        echo("a\nb\u{1b}[31m\r\0\u{202e}\u{e9}\u{7f}", 64),
        "a\\nb\\u{1b}[31m\\r\\u{0}\\u{202e}\\u{e9}\\u{7f}"
    );
    assert_eq!(echo(&"x".repeat(100), 64), format!("{}...", "x".repeat(64)));
    assert_eq!(echo(&"x".repeat(64), 64), "x".repeat(64));
    assert_eq!(echo("", 64), "");
    // multi-byte characters count as characters, not bytes, and are cut on a boundary
    assert_eq!(
        echo(&"\u{e9}".repeat(70), 64).matches("\\u{e9}").count(),
        64
    );
}

#[test]
fn a_hostile_bundle_or_offer_is_never_echoed_raw_into_a_refusal() {
    // FLIPPED pin (QA finding N3): every refusal of a hostile bundle or offer is printable ASCII
    // and of bounded length, so it can neither forge a log line nor flood one.
    let long_name = format!("{{\"{}\":1}}", "A".repeat(3000));
    let hostile = [
        "{\"a\\u001b[31m\\nFORGED LOG LINE\":1}".to_string(),
        "{\"v\":\"\\u001b[2J\\r\\nforged\"}".to_string(),
        "{\"v\":2,\"kid\":\"k\\n1\",\"scope\":{\"version\":\"1\",\"os\":\"linux\",\"arch\":\"x\",\"sha256\":\"\"},\"expiry\":1,\"signature\":\"\"}".to_string(),
        "{\"v\":2,\"kid\":\"k1\",\"kid\":\"\\u001b\"}".to_string(),
        "{\"v\":2,\"kid\":\"k1\",\"scope\":{\"\\u202e\\u0007\":1}}".to_string(),
        long_name,
    ];
    for text in &hostile {
        let e = parse_bundle(text).unwrap_err();
        assert!(is_log_safe(&e), "{e:?}");
        assert!(e.len() < 400, "{} bytes: {e:?}", e.len());
    }
    // the OFFER side: a target_version that is not the signed one is quoted, escaped and capped
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let bundle = spec.bundle(&key);
    for offered in [
        "9.9.9\n\u{1b}[31mFORGED".to_string(),
        "\u{202e}0.9.0".to_string(),
        "v".repeat(5000),
    ] {
        let e = verify_offer(
            &keys,
            &bundle,
            &Offer {
                target_version: &offered,
                expected_sha256: &spec.sha_hex(),
                command_scope: &UpdateScope::default(),
            },
            &running(),
            NOW,
        )
        .unwrap_err();
        assert!(is_log_safe(&e), "{e:?}");
        assert!(e.len() < 400, "{} bytes: {e:?}", e.len());
    }
}

#[test]
fn a_long_blank_bundle_is_refused_by_its_length_not_by_scanning_it() {
    // FLIPPED (QA finding N4): the length limit is the FIRST operation of `verify_offer`; before the
    // fix 64 MiB of blanks was "no signature" after a 3 to 4 s `trim` scan in a debug build.
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    for len in [MAX_BUNDLE_BYTES + 1, 64 * 1024 * 1024] {
        let blanks = " ".repeat(len);
        let e = check(&keys, &blanks, &spec, NOW).unwrap_err();
        assert!(e.contains("longer than"), "{len}: {e}");
    }
    // at the limit, blanks are still "no signature" (the empty-bundle refusal is unchanged)
    let at_limit = " ".repeat(MAX_BUNDLE_BYTES);
    assert!(check(&keys, &at_limit, &spec, NOW)
        .unwrap_err()
        .contains("no signature"));
}
