//! VEZHA-23 agent fix batch, item 6, as reworked by VEZHA-61 slice A: the pin of the signature
//! policy for every state of the key set, the version comparison, and the scope parameters of the
//! command. The signed bundle itself (scheme v2) is tested in `bundle.rs` and `keyed.rs`.
//!
//! The v1 scheme (one embedded key, `signed_message` over version/os/arch/sha256/expiry with
//! `SIGNING_PUBKEY_HEX`) had no field user: the constant was always empty, so no agent in the field
//! verifies a v1 signature (the orchestrator's decision, VEZHA-61 comment cc01e2ce). It was
//! REPLACED by v2, not kept next to it, and its tests were migrated: the policy pin below, the
//! version and scope-parameter tests are unchanged; the keyed and signature tests were rewritten
//! against the bundle (`bundle.rs`, `keyed.rs`).
use super::signing::{KeySet, UpdatePolicy};
use super::*;
use std::collections::HashMap;

// ---- the policy for every state of the key set, pinned ----

/// PIN (item 6, kept on purpose): the four states of key set and signature. The row "no key set,
/// signature sent" is the ordering trap: a keyless agent REFUSES a signed update, so the first
/// release that ships a signature stops every keyless agent from self-updating. Planted failure:
/// accept a signature without a key set (the trap removed): the third assertion fails.
#[test]
fn the_signature_policy_for_every_state_of_the_key_set_is_pinned() {
    assert_eq!(signature_policy(true, "{}"), Ok(()));
    assert!(signature_policy(true, "")
        .unwrap_err()
        .contains("signed updates required"));
    assert_eq!(signature_policy(false, ""), Ok(()));
    let e = signature_policy(false, "{}").unwrap_err();
    assert!(e.contains("no embedded update key set"), "{e}");
}

/// PIN: the build as shipped embeds NO key set. This test says so on purpose: the day a key set is
/// embedded it fails, and that is the day the rollout order (TESTING.md, owner note of the agent
/// fix batch; `## VEZHA-61 slice A`) must have been decided, the transition build shipped and this
/// pin moved to the new state. Without a key set no scope is enforced, an unsigned update is
/// accepted (with a warning) and the download may be plain http, as before.
#[test]
fn the_shipped_build_embeds_no_key_set_so_the_legacy_flow_is_unchanged() {
    let policy = UpdatePolicy::embedded().expect("the embedded key set parses");
    assert!(
        !policy.keys.is_enforcing(),
        "a key set is embedded: see the rollout order in TESTING.md"
    );
    assert!(!policy.https_only);
    assert_eq!(policy.keys, KeySet::default());
    assert_eq!(signing::EMBEDDED_KEYS, "");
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
