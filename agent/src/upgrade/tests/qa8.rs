//! VEZHA-23 agent fix batch, independent QA round (branch `run8-agent-qa`), item 6: the version
//! parser is attacked with spellings the dev's matrix does not have, and the scope parameters of
//! the command are parsed strictly. (The v1 tests of this file that attacked `verify_strict`, the
//! scope boundaries and the keyed wiring were migrated to scheme v2 by VEZHA-61 slice A: see
//! `bundle.rs` for the weak key, the strict verification and the expiry and version boundaries,
//! and `keyed.rs` for the wiring tripwire.)
//!
//! Tests named `pinned_*` document the behaviour of the code as it is (findings of
//! `rust-backend/TESTING.md ## VEZHA-23 fix batch (agent) QA (independent)`).
use super::*;
/// The version parser with the spellings an attacker (or a typo) can send.
#[test]
fn version_spellings() {
    // newer, by number
    for (cand, run) in [
        ("0.8.36", "0.8.35"),
        ("0.10.0", "0.9.9"),
        ("1.0.0", "0.99.99"),
        ("v1.0.1", "1.0.0"),
        ("V1.0.1", "1.0.0"),
        ("1.0.1+build.5", "1.0.0"),
        ("1.2.0.1", "1.2"),
        ("1.0.0", "1.0.0-rc.1"),
        ("2", "1.99"),
        ("0.0.2", "0.0.1"),
    ] {
        assert_eq!(is_strictly_newer(cand, run), Ok(true), "{cand} > {run}");
    }
    // not newer
    for (cand, run) in [
        ("0.8.35", "0.8.35"),
        ("v0.8.35", "0.8.35"),
        ("0.8.35+other", "0.8.35"),
        ("1.0.0-rc.1", "1.0.0-rc.1"), // kills U13 (a repeat of a pre-release is not newer)
        ("1.2.0", "1.2"),
        ("1.2", "1.2.0"),
        ("01.002.0003", "1.2.3"),
        ("0.8.34", "0.8.35"),
        ("1.0.0-rc.1", "1.0.0"),
        ("0.9.9", "0.10.0"),
        ("99999999999999999", "99999999999999999"),
    ] {
        assert_eq!(is_strictly_newer(cand, run), Ok(false), "{cand} !> {run}");
    }
    // unreadable
    for bad in [
        "",
        "v",
        "-",
        "1.",
        ".1",
        "1..2",
        "a.b.c",
        "1.2.3-",
        "1.2.3-rc_1",
        "1.2.3 ",
        " 1.2.3",
        "1.2.3\n",
        "1.2.3.4.5.6.7",
        "1.2.-3",
        "+1",
        "1.2.3-rc.1\u{0}",
        "١.٢.٣",
        "99999999999999999999",
        "1e3",
        "0x10",
        "1,2,3",
        "1.2.3/..",
    ] {
        assert!(is_strictly_newer(bad, "0.1.0").is_err(), "{bad:?}");
    }
}

/// FLIPPED (VEZHA-23 QA-fix batch 2, F6; it pinned the defect before): two pre-releases of the same
/// core are compared by SemVer 2.0.0 precedence, numeric identifiers NUMERICALLY: `rc.2` is older
/// than `rc.10`, `rc.10` is newer than `rc.9`. The whole precedence chain of the SemVer spec
/// (section 11) is asserted, in order, so that no adjacent pair is the wrong way round, and the
/// relation is a strict total order over it.
#[test]
fn prereleases_are_compared_by_semver_precedence() {
    assert_eq!(
        is_strictly_newer("0.9.0-rc.2", "0.9.0-rc.10"),
        Ok(false),
        "a downgrade"
    );
    assert_eq!(is_strictly_newer("0.9.0-rc.10", "0.9.0-rc.2"), Ok(true));
    assert_eq!(
        is_strictly_newer("0.9.0-rc.10", "0.9.0-rc.9"),
        Ok(true),
        "an upgrade"
    );
    // the chain of SemVer 2.0.0 section 11, lowest first
    let chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
    ];
    for (i, low) in chain.iter().enumerate() {
        for (j, high) in chain.iter().enumerate() {
            assert_eq!(
                is_strictly_newer(high, low),
                Ok(j > i),
                "{high} newer than {low}"
            );
        }
    }
    // numeric identifiers are numbers however long (no overflow), numeric < alphanumeric, a longer
    // list wins over its prefix, text is ASCII order (upper case before lower case)
    for (high, low) in [
        (
            "1.0.0-rc.99999999999999999999999",
            "1.0.0-rc.9999999999999999999999",
        ),
        ("1.0.0-rc.1a", "1.0.0-rc.99999"),
        ("1.0.0-rc.1.1", "1.0.0-rc.1"),
        ("1.0.0-rc.10.0", "1.0.0-rc.9.99"),
        ("1.0.0-b", "1.0.0-B"),
        ("1.0.0-1", "1.0.0-0"),
        ("1.0.0-rc-2", "1.0.0-rc-10"), // `-` is part of the text identifier `rc-10`: text order
        ("1.0.1-rc.1", "1.0.0"),
        ("1.0.0", "1.0.0-rc.99"),
    ] {
        assert_eq!(is_strictly_newer(high, low), Ok(true), "{high} > {low}");
        assert_eq!(is_strictly_newer(low, high), Ok(false), "{low} !> {high}");
    }
    // equal pre-releases are not newer, whatever the build metadata says
    assert_eq!(is_strictly_newer("1.0.0-rc.1", "1.0.0-rc.1"), Ok(false));
    assert_eq!(
        is_strictly_newer("1.0.0-rc.1+b2", "1.0.0-rc.1+b1"),
        Ok(false)
    );
    assert_eq!(is_strictly_newer("1.0.0-rc.1", "1.0.0-rc.1+b1"), Ok(false));
    // an identifier that is numeric with a leading zero is not a version; a numeric zero is
    for bad in [
        "1.0.0-rc.01",
        "1.0.0-01",
        "1.0.0-rc..1",
        "1.0.0-.rc",
        "1.0.0-rc.",
    ] {
        assert!(is_strictly_newer(bad, "0.1.0").is_err(), "{bad:?}");
    }
    assert_eq!(is_strictly_newer("1.0.0-rc.0", "1.0.0-rc"), Ok(true));
    assert_eq!(
        is_strictly_newer("1.0.0-0a", "1.0.0-0"),
        Ok(true),
        "0a is text, 0 is a number"
    );
}

/// FLIPPED (F7; it pinned the defect before): the doc of `signed_message` says the version is
/// limited to `[0-9A-Za-z.+-]`. The BUILD METADATA after the first `+` is now validated (dot
/// separated identifiers of `[0-9A-Za-z-]`, none empty, a single `+`) and ignored in the
/// comparison; a version with a newline, an escape sequence, a space, a second `+` or an empty
/// metadata is not a version, so it never reaches the log or the signed message.
#[test]
fn build_metadata_is_validated_and_ignored() {
    for bad in [
        "1.0.1+x\ny",
        "1.0.1+x\ny\u{1b}[2J",
        "1.0.1+\n",
        "1.0.1+",
        "1.0.1+ ",
        "1.0.1+a b",
        "1.0.1+a..b",
        "1.0.1+.a",
        "1.0.1+a.",
        "1.0.1+a+b",
        "1.0.1+é",
        "1.0.1+a_b",
        "1.0.1-rc.1+x\n",
        "1.0.1+a\0",
        "1.0.1+/..",
    ] {
        assert!(is_strictly_newer(bad, "1.0.0").is_err(), "{bad:?}");
        assert!(parse_version(bad).is_none(), "{bad:?}");
    }
    for good in [
        "1.0.1+build5",
        "1.0.1+20130313144700",
        "1.0.1+exp.sha.5114f85",
        "1.0.1+a-b",
        "1.0.1-rc.1+build.5",
        "v1.0.1+x",
        "1.0.1+001",
    ] {
        assert_eq!(is_strictly_newer(good, "1.0.0"), Ok(true), "{good:?}");
    }
    // ignored in the comparison
    assert_eq!(is_strictly_newer("1.0.0+b2", "1.0.0+b1"), Ok(false));
    assert_eq!(is_strictly_newer("1.0.0+b1", "1.0.0"), Ok(false));
    assert_eq!(is_strictly_newer("1.0.1", "1.0.0+zzz"), Ok(true));
    // so the version a bundle signs is printable and delimiter-free text: it is length-prefixed in
    // the canonical message of scheme v2 and appears there byte for byte
    let msg =
        signing::canonical_message("k", "1.0.1+build5", "linux", "x86_64", &[0u8; 32], 7).unwrap();
    assert!(msg.windows(12).any(|w| w == b"1.0.1+build5"));
}

/// The expiry parameter: digits only, no sign, no whitespace, no overflow; the other parameters are
/// taken as given and an empty one is absent.
#[test]
fn scope_params_parsing() {
    let p = |pairs: &[(&str, &str)]| {
        let m: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        scope_from_params(&m)
    };
    assert_eq!(
        p(&[("signature_expires", "1800000000")]).expiry_unix,
        Some(1_800_000_000)
    );
    for bad in [
        "",
        "+5",
        "-5",
        " 5",
        "5 ",
        "5\n",
        "1e9",
        "0x10",
        "18446744073709551616",
        "１２３",
        "1.5",
    ] {
        assert_eq!(
            p(&[("signature_expires", bad)]).expiry_unix,
            None,
            "{bad:?}"
        );
    }
    assert_eq!(
        p(&[("signature_expires", "18446744073709551615")]).expiry_unix,
        Some(u64::MAX)
    );
    assert_eq!(
        p(&[("target_os", "linux"), ("target_arch", "x86_64")])
            .os
            .as_deref(),
        Some("linux")
    );
    assert_eq!(
        p(&[("target_os", ""), ("target_arch", "")]),
        UpdateScope::default()
    );
    assert_eq!(p(&[]), UpdateScope::default());
}
