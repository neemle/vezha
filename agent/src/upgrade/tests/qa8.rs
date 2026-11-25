//! VEZHA-23 agent fix batch, independent QA round (branch `run8-agent-qa`), item 6: the self-update
//! scope. What the dev's batch says it could not test (`verify_strict`, the keyed wiring of
//! `perform_upgrade_scoped`, whose key is a `const ""`) is attacked here, and the version parser
//! is attacked with spellings the dev's matrix does not have.
//!
//! Tests named `pinned_*` document the behaviour of the code as it is (findings of
//! `rust-backend/TESTING.md ## VEZHA-23 fix batch (agent) QA (independent)`).
use super::*;
use ed25519_dalek::{Signer, SigningKey, Verifier};

fn claim(version: &str, expiry: u64) -> Claim {
    Claim {
        version: version.to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        expiry_unix: expiry,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// `verify_strict` against `verify`: the dev's note says a malleable signature "cannot be built
/// without low-level curve code". A WEAK KEY can: the identity point as the public key and the
/// signature (R = identity, S = 0) satisfy the ordinary Ed25519 equation for EVERY message, so
/// `verify` accepts it; `verify_strict` rejects a small-order key. Kills U26 (`verify_strict` ->
/// `verify`). The accepted-by-`verify` half is asserted too (the experiment is not vacuous).
#[test]
fn a_weak_public_key_with_a_universal_signature_is_refused() {
    let mut identity = [0u8; 32];
    identity[0] = 1; // the compressed identity point (y = 1)
    let mut sig = [0u8; 64];
    sig[0] = 1; // R = identity, S = 0
    let c = claim("0.9.0", 2_000_000_000);
    let sha = [7u8; 32];

    // the non-strict check (what the mutant would call) accepts it
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&identity).expect("the identity decompresses");
    let signature = ed25519_dalek::Signature::from_bytes(&sig);
    assert!(
        vk.verify(&signed_message(&c, &sha), &signature).is_ok(),
        "the experiment: the plain verify accepts the weak-key signature"
    );
    // the agent's function must not
    let err = verify_update_signature(&hex(&identity), &c, &hex(&sha), &b64(&sig))
        .expect_err("a weak key must be refused");
    assert!(err.starts_with("verify"), "{err}");
}

/// The honest signature still verifies (the strict check does not reject real keys), and the
/// malformed pieces are errors, never panics: short hash, long hash, upper-case hash (accepted:
/// hex decoding is case-insensitive), non-hex, short key, bad base64, 63-byte signature, empty.
#[test]
fn strict_verification_accepts_a_real_signature_and_malformed_input_is_an_error() {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let pk = hex(&sk.verifying_key().to_bytes());
    let c = claim("0.9.0", 2_000_000_000);
    let sha = [0xabu8; 32];
    let sig = b64(&sk.sign(&signed_message(&c, &sha)).to_bytes());
    assert!(verify_update_signature(&pk, &c, &hex(&sha), &sig).is_ok());
    assert!(verify_update_signature(&pk, &c, &hex(&sha).to_uppercase(), &sig).is_ok());
    assert!(verify_update_signature(&pk, &c, &hex(&sha), &format!("  {sig}\n")).is_ok());
    for (pk_hex, sha_hex, sig_b64) in [
        (pk.as_str(), "ab", sig.as_str()),
        (pk.as_str(), &"ab".repeat(33), sig.as_str()),
        (pk.as_str(), "zz", sig.as_str()),
        (pk.as_str(), "", sig.as_str()),
        ("abcd", &hex(&sha), sig.as_str()),
        ("", &hex(&sha), sig.as_str()),
        (pk.as_str(), &hex(&sha), "!!!not base64"),
        (pk.as_str(), &hex(&sha), &b64(&[1u8; 63])),
        (pk.as_str(), &hex(&sha), ""),
    ] {
        assert!(
            verify_update_signature(pk_hex, &c, sha_hex, sig_b64).is_err(),
            "{pk_hex:?} {sha_hex:?} {sig_b64:?}"
        );
    }
    // a signature over a different expiry, version, os, arch or hash does not verify
    for other in [
        claim("0.9.1", 2_000_000_000),
        claim("0.9.0", 2_000_000_001),
        Claim {
            os: "macos".to_string(),
            ..claim("0.9.0", 2_000_000_000)
        },
        Claim {
            arch: "aarch64".to_string(),
            ..claim("0.9.0", 2_000_000_000)
        },
    ] {
        assert!(
            verify_update_signature(&pk, &other, &hex(&sha), &sig).is_err(),
            "{other:?}"
        );
    }
    assert!(verify_update_signature(&pk, &c, &hex(&[0xacu8; 32]), &sig).is_err());
}

/// The exact boundary of the expiry and of the version check, through `check_update_scope`.
#[test]
fn scope_boundaries() {
    let running = RunningBuild {
        version: "1.2.3".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
    };
    let now = 1_800_000_000;
    let scope = |e: Option<u64>| UpdateScope {
        os: None,
        arch: None,
        expiry_unix: e,
    };
    assert!(check_update_scope(&running, "1.2.4", &scope(Some(now + 1)), now).is_ok());
    assert!(
        check_update_scope(&running, "1.2.4", &scope(Some(now)), now).is_err(),
        "expires now"
    );
    assert!(check_update_scope(&running, "1.2.4", &scope(Some(now - 1)), now).is_err());
    assert!(check_update_scope(&running, "1.2.4", &scope(Some(u64::MAX)), now).is_ok());
    assert!(check_update_scope(&running, "1.2.4", &scope(Some(0)), now).is_err());
    assert!(check_update_scope(&running, "1.2.4", &scope(None), now).is_err());
    assert!(
        check_update_scope(&running, "1.2.3", &scope(Some(now + 1)), now).is_err(),
        "repeat"
    );
    assert!(
        check_update_scope(&running, "1.2.2", &scope(Some(now + 1)), now).is_err(),
        "downgrade"
    );
    assert!(
        check_update_scope(&running, "1.10.0", &scope(Some(now + 1)), now).is_ok(),
        "1.10 > 1.2"
    );
    assert!(check_update_scope(&running, "0.99.99", &scope(Some(now + 1)), now).is_err());
    assert!(check_update_scope(&running, "", &scope(Some(now + 1)), now).is_err());
    // the platform
    let os = |o: &str| UpdateScope {
        os: Some(o.to_string()),
        arch: None,
        expiry_unix: Some(now + 1),
    };
    assert!(check_update_scope(&running, "1.2.4", &os("linux"), now).is_ok());
    assert!(check_update_scope(&running, "1.2.4", &os("windows"), now).is_err());
    assert!(
        check_update_scope(&running, "1.2.4", &os("Linux"), now).is_err(),
        "case-sensitive"
    );
    let arch = |a: &str| UpdateScope {
        os: None,
        arch: Some(a.to_string()),
        expiry_unix: Some(now + 1),
    };
    assert!(check_update_scope(&running, "1.2.4", &arch("x86_64"), now).is_ok());
    assert!(check_update_scope(&running, "1.2.4", &arch("aarch64"), now).is_err());
}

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

/// FINDING (low): two pre-releases of the same core are compared as TEXT. `rc.2` is "newer" than
/// `rc.10` and `rc.10` is not newer than `rc.9`. On a fleet that runs pre-releases, a validly
/// signed `rc.2` replays over a running `rc.10` (the downgrade the scope check exists to
/// refuse), and the genuine `rc.10` is refused over `rc.9`. Not reachable for release builds
/// (no pre-release part). Flip when the pre-release identifiers are compared the SemVer way.
#[test]
fn pinned_defect_prereleases_are_compared_as_text() {
    assert_eq!(
        is_strictly_newer("0.9.0-rc.2", "0.9.0-rc.10"),
        Ok(true),
        "a downgrade accepted"
    );
    assert_eq!(
        is_strictly_newer("0.9.0-rc.10", "0.9.0-rc.9"),
        Ok(false),
        "an upgrade refused"
    );
}

/// FINDING (info): the doc of `signed_message` says the version "is limited to `[0-9A-Za-z.+-]`" by
/// `parse_version`, so that a field never contains `\n`. The BUILD METADATA after the first `+` is
/// dropped before any check, so it is not limited: a version such as `1.0.1+x\ny` is readable and
/// is signed as given, with a newline inside the signed message. No two tuples collide (os,
/// arch, hash and expiry are fixed-shape fields at the END of the message, so the version is
/// everything between the prefix and the last four lines) and the version reaches the log; the
/// claim in the doc is just not what the code does. Flip if the metadata is validated.
#[test]
fn pinned_note_build_metadata_is_not_validated_and_can_hold_a_newline() {
    assert_eq!(is_strictly_newer("1.0.1+x\ny\u{1b}[2J", "1.0.0"), Ok(true));
    let c = claim("1.0.1+x\ny", 2_000_000_000);
    let msg = String::from_utf8(signed_message(&c, &[0u8; 32])).unwrap();
    assert_eq!(
        msg.matches('\n').count(),
        6,
        "five delimiters and one inside the version"
    );
    // the message is still unambiguous: parse it from the end
    let lines: Vec<&str> = msg.split('\n').collect();
    assert_eq!(lines[lines.len() - 4], "linux");
    assert_eq!(lines[lines.len() - 3], "x86_64");
    assert_eq!(lines[lines.len() - 1], "2000000000");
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

/// TRIPWIRE (a source-text test, honestly weak): the shipped build embeds no key, so the keyed path
/// of `perform_upgrade_scoped` (scope before the download, signature after it) cannot be executed
/// by any test; mutation M-U27/M-U28 of the QA (drop the claim, ignore the verify result) survives
/// every behavioural test. This test pins the ORDER and the shape of the wiring in the source of
/// the function, so that a refactor that drops or reorders it is noticed. It fails, by design, as
/// soon as the function is rewritten: update it together with the keyed end-to-end test that the
/// day of the first embedded key must add (see the owner note on the rollout order).
#[test]
fn tripwire_the_keyed_wiring_of_perform_upgrade_scoped() {
    let src = include_str!("../../upgrade.rs");
    let start = src
        .find("pub async fn perform_upgrade_scoped")
        .expect("the function");
    let body = &src[start..];
    let end = body.find("\n}\n").expect("the end of the function");
    let body = &body[..end];
    let at = |needle: &str| {
        body.find(needle)
            .unwrap_or_else(|| panic!("missing in the function: {needle}"))
    };
    let policy = at("signature_policy(SIGNING_PUBKEY_HEX, signature_b64)?;");
    let claim_for = at("claim_for(");
    let key_in_claim = at("SIGNING_PUBKEY_HEX,\n        &RunningBuild::current(),");
    let download = at("download_verified(");
    let verify =
        at("verify_update_signature(SIGNING_PUBKEY_HEX, claim, &actual_sha, signature_b64)");
    let refuse = at("return Err(format!(\"signature verification failed: {e}\").into());");
    let swap = at("swap_binary(&install_path, &tmp_path)?;");
    assert!(
        policy < claim_for && claim_for < download,
        "policy and scope come before the download"
    );
    assert!(claim_for < key_in_claim && key_in_claim < download);
    assert!(
        download < verify && verify < refuse && refuse < swap,
        "verify, refuse, then swap"
    );
    // the verified hash is the one the download computed, not the one the cloud claimed
    assert!(body.contains("let actual_sha = download_verified("));
    assert!(!body.contains("verify_update_signature(SIGNING_PUBKEY_HEX, claim, expected_sha256"));
}
