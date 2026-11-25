//! VEZHA-23 agent fix batch, item 6: the verification SCOPE of a signed update (version, platform,
//! expiry), the signed message, and the pin of the policy while no key is embedded.
//!
//! A TEST key pair is generated in the tests (a fixed seed); the real key does not exist yet, so
//! `SIGNING_PUBKEY_HEX` is empty and the keyed path is reached through the functions that take the
//! key as a parameter.
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::collections::HashMap;

fn key(seed: u8) -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (sk, hex)
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn running() -> RunningBuild {
    RunningBuild {
        version: "0.8.35".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
    }
}

const NOW: u64 = 1_800_000_000;

fn scope(expiry: Option<u64>) -> UpdateScope {
    UpdateScope {
        os: None,
        arch: None,
        expiry_unix: expiry,
    }
}

fn sha(data: &[u8]) -> ([u8; 32], String) {
    let d: [u8; 32] = Sha256::digest(data).into();
    let hex = d.iter().map(|b| format!("{b:02x}")).collect();
    (d, hex)
}

fn claim(version: &str, expiry: u64) -> Claim {
    Claim {
        version: version.to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        expiry_unix: expiry,
    }
}

/// The whole keyed decision of an update, composed as `perform_upgrade_scoped` composes it: the
/// scope before the download, the signature after it.
fn keyed_decision(
    pubkey: &str,
    running: &RunningBuild,
    version: &str,
    scope: &UpdateScope,
    now: u64,
    sha_hex: &str,
    sig: &str,
) -> Result<(), String> {
    signature_policy(pubkey, sig)?;
    let claim = claim_for(pubkey, running, version, scope, now)?;
    match claim {
        Some(c) => verify_update_signature(pubkey, &c, sha_hex, sig),
        None => Ok(()),
    }
}

// ---- the policy while no key is embedded (the ordering trap), pinned ----

/// PIN (item 6, kept on purpose): the four states of key and signature. The row "no key, signature
/// sent" is the ordering trap: a keyless agent REFUSES a signed update, so the first release that
/// ships a `.sig` stops every keyless agent from self-updating. Planted failure: accept a
/// signature without a key (the trap removed): the third assertion fails.
#[test]
fn the_signature_policy_for_every_state_of_the_key_is_pinned() {
    let (_, pubkey) = key(1);
    assert_eq!(signature_policy(&pubkey, "c2ln"), Ok(()));
    assert!(signature_policy(&pubkey, "")
        .unwrap_err()
        .contains("signed updates required"));
    assert_eq!(signature_policy("", ""), Ok(()));
    let e = signature_policy("", "c2ln").unwrap_err();
    assert!(e.contains("no embedded signing pubkey"), "{e}");
}

/// PIN: the build as shipped embeds NO key. This test says so on purpose: the day the key is
/// embedded it fails, and that is the day the rollout order (TESTING.md, owner note of the agent
/// fix batch) must have been decided, the transition build shipped and this pin moved to the new
/// state. Without a key no scope is enforced and an unsigned, even older or expired, update stays
/// accepted by the claim step (the download is then judged by its SHA-256 as before).
#[test]
fn the_shipped_build_embeds_no_signing_key_so_the_legacy_flow_is_unchanged() {
    assert_eq!(
        SIGNING_PUBKEY_HEX, "",
        "a key is embedded: see the rollout order in TESTING.md"
    );
    // no key: no claim, whatever the version and the expiry say
    for (version, s) in [
        ("0.0.1", scope(Some(1))),
        ("0.8.35", scope(None)),
        (
            "not a version",
            UpdateScope {
                os: Some("plan9".into()),
                arch: Some("m68k".into()),
                expiry_unix: None,
            },
        ),
    ] {
        assert_eq!(
            claim_for("", &running(), version, &s, NOW),
            Ok(None),
            "{version}"
        );
    }
    // and the real constant gives the same through the whole decision
    let (_, sha_hex) = sha(b"binary");
    assert_eq!(
        keyed_decision(
            SIGNING_PUBKEY_HEX,
            &running(),
            "0.0.1",
            &scope(None),
            NOW,
            &sha_hex,
            ""
        ),
        Ok(())
    );
    assert!(keyed_decision(
        SIGNING_PUBKEY_HEX,
        &running(),
        "9.9.9",
        &scope(None),
        NOW,
        &sha_hex,
        "c2ln"
    )
    .is_err());
}

// ---- versions ----

#[test]
fn versions_are_compared_by_number_and_a_prerelease_is_older_than_its_release() {
    let newer = |c: &str, r: &str| is_strictly_newer(c, r).unwrap();
    for (c, r) in [
        ("0.8.36", "0.8.35"),
        ("0.9.0", "0.8.35"),
        ("1.0.0", "0.99.99"),
        ("0.8.100", "0.8.99"), // numeric, not text
        ("v0.8.36", "0.8.35"),
        ("0.8.36+build7", "0.8.35"),
        ("0.9.0", "0.9.0-rc.1"),
        ("0.9.0-rc.2", "0.9.0-rc.1"),
        ("1", "0.9"),
        ("0.8.35.1", "0.8.35"),
    ] {
        assert!(newer(c, r), "{c} is newer than {r}");
        assert!(!newer(r, c), "{r} is not newer than {c}");
    }
    for (c, r) in [
        ("0.8.35", "0.8.35"),
        ("v0.8.35", "0.8.35"),
        ("0.8.35+other", "0.8.35"),
        ("0.8.35.0", "0.8.35"),
        ("0.8", "0.8.0"),
        ("0.8.35-rc.1", "0.8.35"),
        ("0.8.34", "0.8.35"),
        ("0.7.99", "0.8.35"),
        ("0.0.1", "0.8.35"),
    ] {
        assert!(!newer(c, r), "{c} is not newer than {r}");
    }
}

#[test]
fn a_version_that_cannot_be_read_is_an_error_never_newer() {
    for bad in [
        "",
        "x",
        "v",
        "1..2",
        "1.2.",
        ".1",
        "1.2.x",
        "-1",
        "1.-2",
        "latest",
        "1.2.3\n",
        "1.2.3 ",
        "1.2.3-",
        "1.2.3-a b",
        "1 .2",
        "1.2.3/../x",
        "99999999999999999999.0",
        "1.2.3.4.5.6.7",
        "９.0.0",
    ] {
        assert!(is_strictly_newer(bad, "0.8.35").is_err(), "{bad:?}");
    }
    assert!(is_strictly_newer("9.9.9", "garbage").is_err());
}

// ---- the scope ----

/// Downgrade, repeat, platform, expiry: each is refused with its own reason; the good case gives
/// the claim. Planted failures: (a) compare with `>=` (a repeat is accepted), (b) drop the OS
/// comparison, (c) accept an expiry equal to now, (d) accept a missing expiry: each fails here.
#[test]
fn the_scope_refuses_a_downgrade_a_repeat_another_platform_and_an_expired_or_missing_expiry() {
    let ok = check_update_scope(&running(), "0.8.36", &scope(Some(NOW + 60)), NOW).unwrap();
    assert_eq!(ok, claim("0.8.36", NOW + 60));

    let e = check_update_scope(&running(), "0.8.34", &scope(Some(NOW + 60)), NOW).unwrap_err();
    assert!(e.contains("downgrade"), "{e}");
    let e = check_update_scope(&running(), "0.8.35", &scope(Some(NOW + 60)), NOW).unwrap_err();
    assert!(e.contains("downgrade or a repeat"), "{e}");
    let e = check_update_scope(&running(), "0.8.36", &scope(None), NOW).unwrap_err();
    assert!(e.contains("no expiry"), "{e}");
    let e = check_update_scope(&running(), "0.8.36", &scope(Some(NOW)), NOW).unwrap_err();
    assert!(e.contains("expired"), "{e}");
    let e = check_update_scope(&running(), "0.8.36", &scope(Some(NOW - 1)), NOW).unwrap_err();
    assert!(e.contains("expired"), "{e}");
    let s = UpdateScope {
        os: Some("windows".into()),
        arch: None,
        expiry_unix: Some(NOW + 60),
    };
    let e = check_update_scope(&running(), "0.8.36", &s, NOW).unwrap_err();
    assert!(e.contains("windows") && e.contains("linux"), "{e}");
    let s = UpdateScope {
        os: None,
        arch: Some("aarch64".into()),
        expiry_unix: Some(NOW + 60),
    };
    let e = check_update_scope(&running(), "0.8.36", &s, NOW).unwrap_err();
    assert!(e.contains("aarch64") && e.contains("x86_64"), "{e}");
    // a matching platform is fine, and an unreadable version is refused
    let s = UpdateScope {
        os: Some("linux".into()),
        arch: Some("x86_64".into()),
        expiry_unix: Some(NOW + 60),
    };
    assert!(check_update_scope(&running(), "0.8.36", &s, NOW).is_ok());
    assert!(check_update_scope(&running(), "newest", &s, NOW).is_err());
}

#[test]
fn the_scope_comes_from_the_command_params_and_a_malformed_value_is_none() {
    let p = |kv: &[(&str, &str)]| -> HashMap<String, String> {
        kv.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    assert_eq!(scope_from_params(&p(&[])), UpdateScope::default());
    assert_eq!(
        scope_from_params(&p(&[
            ("target_os", "linux"),
            ("target_arch", "aarch64"),
            ("signature_expires", "1800000000"),
        ])),
        UpdateScope {
            os: Some("linux".into()),
            arch: Some("aarch64".into()),
            expiry_unix: Some(1_800_000_000),
        }
    );
    for bad in [
        "",
        "-1",
        "+5",
        "1e9",
        " 12",
        "12 ",
        "0x10",
        "99999999999999999999999",
        "1.5",
    ] {
        assert_eq!(
            scope_from_params(&p(&[("signature_expires", bad)])).expiry_unix,
            None,
            "{bad:?}"
        );
    }
}

// ---- the signature ----

fn sign(sk: &SigningKey, claim: &Claim, sha: &[u8; 32]) -> String {
    b64(&sk.sign(&signed_message(claim, sha)).to_bytes())
}

/// The message is the documented one, byte for byte (a release signer must produce exactly it).
#[test]
fn the_signed_message_is_the_documented_one() {
    let (digest, hex) = sha(b"the binary");
    let m = signed_message(&claim("0.8.36", 1_800_000_060), &digest);
    assert_eq!(
        String::from_utf8(m).unwrap(),
        format!("vezha-agent-update/v1\n0.8.36\nlinux\nx86_64\n{hex}\n1800000060")
    );
}

/// A signature over exactly (version, os, arch, sha256, expiry) verifies; changing ANY of the five
/// makes it fail. Planted failure: leave one field out of `signed_message` (for each field in
/// turn): the corresponding tamper is then accepted and fails here.
#[test]
fn a_signature_covers_version_os_arch_hash_and_expiry() {
    let (sk, pubkey) = key(7);
    let (digest, hex) = sha(b"the binary");
    let c = claim("0.8.36", 1_800_000_060);
    let sig = sign(&sk, &c, &digest);
    assert_eq!(verify_update_signature(&pubkey, &c, &hex, &sig), Ok(()));
    // surrounding whitespace in the transport fields is tolerated as before
    assert_eq!(
        verify_update_signature(&pubkey, &c, &format!(" {hex}\n"), &format!(" {sig} ")),
        Ok(())
    );
    // uppercase hex is the same hash
    assert_eq!(
        verify_update_signature(&pubkey, &c, &hex.to_uppercase(), &sig),
        Ok(())
    );

    let tampered = [
        (
            "version",
            Claim {
                version: "0.8.37".into(),
                ..c.clone()
            },
        ),
        (
            "version prefix",
            Claim {
                version: "v0.8.36".into(),
                ..c.clone()
            },
        ),
        (
            "os",
            Claim {
                os: "macos".into(),
                ..c.clone()
            },
        ),
        (
            "arch",
            Claim {
                arch: "aarch64".into(),
                ..c.clone()
            },
        ),
        (
            "expiry",
            Claim {
                expiry_unix: 1_800_000_061,
                ..c.clone()
            },
        ),
    ];
    for (what, t) in tampered {
        let e = verify_update_signature(&pubkey, &t, &hex, &sig).unwrap_err();
        assert!(e.starts_with("verify:"), "{what}: {e}");
    }
    // another binary
    let (_, other_hex) = sha(b"another binary");
    assert!(verify_update_signature(&pubkey, &c, &other_hex, &sig).is_err());
    // a field boundary cannot be moved: version "1" + os "2linux"... is a different message
    let a = Claim {
        version: "1".into(),
        os: "2linux".into(),
        ..c.clone()
    };
    let b = Claim {
        version: "12".into(),
        os: "linux".into(),
        ..c.clone()
    };
    assert_ne!(signed_message(&a, &digest), signed_message(&b, &digest));
}

/// Another key, a signature of the old scheme (over the raw SHA-256 only: a replay of what the
/// scheme before this batch would have signed), and malformed signatures and keys are refused.
#[test]
fn another_key_the_old_sha_only_scheme_and_malformed_input_are_refused() {
    let (sk, pubkey) = key(7);
    let (other_sk, _) = key(8);
    let (digest, hex) = sha(b"the binary");
    let c = claim("0.8.36", 1_800_000_060);
    assert!(verify_update_signature(&pubkey, &c, &hex, &sign(&other_sk, &c, &digest)).is_err());
    // the old scheme: Ed25519 over the 32 raw hash bytes
    let old = b64(&sk.sign(&digest).to_bytes());
    assert!(verify_update_signature(&pubkey, &c, &hex, &old).is_err());
    // malformed
    let good = sign(&sk, &c, &digest);
    for (what, sig) in [
        ("empty", String::new()),
        ("not base64", "!!!".to_string()),
        ("short", b64(&[1u8; 10])),
        ("long", b64(&[1u8; 65])),
        ("truncated", good[..good.len() - 8].to_string()),
    ] {
        assert!(
            verify_update_signature(&pubkey, &c, &hex, &sig).is_err(),
            "{what}"
        );
    }
    assert!(verify_update_signature(&pubkey, &c, "zz", &good)
        .unwrap_err()
        .contains("sha256"));
    assert!(verify_update_signature(&pubkey, &c, "abcd", &good)
        .unwrap_err()
        .contains("32 bytes"));
    assert!(verify_update_signature("zz", &c, &hex, &good)
        .unwrap_err()
        .contains("malformed"));
    assert!(verify_update_signature("abcd", &c, &hex, &good)
        .unwrap_err()
        .contains("32 bytes"));
    assert!(verify_update_signature("", &c, &hex, &good).is_err());
}

/// The same signature, end to end through the keyed decision of `perform_upgrade_scoped`: only a
/// strictly newer, in-scope, unexpired update that the key signed over exactly that scope is
/// accepted; each deviation is refused for its reason. A replay of an OLDER signed release (the
/// attack the old scheme allowed) is refused by the version check although its signature is valid.
#[test]
fn only_a_newer_in_scope_unexpired_update_signed_over_that_scope_is_accepted() {
    let (sk, pubkey) = key(9);
    let (digest, hex) = sha(b"release 0.8.36");
    let exp = NOW + 3600;
    let good_claim = claim("0.8.36", exp);
    let sig = sign(&sk, &good_claim, &digest);
    let decide = |version: &str, scope: &UpdateScope, now: u64, sig: &str| {
        keyed_decision(&pubkey, &running(), version, scope, now, &hex, sig)
    };

    assert_eq!(decide("0.8.36", &scope(Some(exp)), NOW, &sig), Ok(()));

    // the signature is valid for 0.8.36; claiming it is another version fails the signature
    let e = decide("0.8.37", &scope(Some(exp)), NOW, &sig).unwrap_err();
    assert!(e.starts_with("verify:"), "{e}");
    // an expiry the cloud edits fails the signature, not only the clock
    let e = decide("0.8.36", &scope(Some(exp + 1)), NOW, &sig).unwrap_err();
    assert!(e.starts_with("verify:"), "{e}");
    // expired
    let e = decide("0.8.36", &scope(Some(exp)), exp, &sig).unwrap_err();
    assert!(e.contains("expired"), "{e}");

    // replay of an older, validly signed release: refused by the version rule
    let old_claim = claim("0.8.30", exp);
    let old_sig = sign(&sk, &old_claim, &digest);
    assert_eq!(
        verify_update_signature(&pubkey, &old_claim, &hex, &old_sig),
        Ok(()),
        "the old release's signature is itself valid"
    );
    let e = decide("0.8.30", &scope(Some(exp)), NOW, &old_sig).unwrap_err();
    assert!(e.contains("downgrade"), "{e}");
    // and the running version itself (a repeat)
    let rep = sign(&sk, &claim("0.8.35", exp), &digest);
    let e = decide("0.8.35", &scope(Some(exp)), NOW, &rep).unwrap_err();
    assert!(e.contains("downgrade or a repeat"), "{e}");

    // a binary signed for another platform: refused whether the command says so or not
    let mac = Claim {
        os: "macos".into(),
        ..good_claim.clone()
    };
    let mac_sig = sign(&sk, &mac, &digest);
    let says = UpdateScope {
        os: Some("macos".into()),
        arch: None,
        expiry_unix: Some(exp),
    };
    let e = decide("0.8.36", &says, NOW, &mac_sig).unwrap_err();
    assert!(e.contains("macos") && e.contains("linux"), "{e}");
    let silent = scope(Some(exp));
    let e = decide("0.8.36", &silent, NOW, &mac_sig).unwrap_err();
    assert!(e.starts_with("verify:"), "{e}");

    // no signature at all, with a key: the policy refusal
    let e = decide("0.8.36", &scope(Some(exp)), NOW, "").unwrap_err();
    assert!(e.contains("signed updates required"), "{e}");
}

/// The keyed decision made at the platform the tests run on, with `RunningBuild::current()`: the
/// real os and arch of the build and its Cargo version are what a signature must name.
#[test]
fn the_running_build_is_this_build() {
    let r = RunningBuild::current();
    assert_eq!(r.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(r.os, std::env::consts::OS);
    assert_eq!(r.arch, std::env::consts::ARCH);
    assert!(
        parse_version(&r.version).is_some(),
        "the crate version is readable: {}",
        r.version
    );
}
