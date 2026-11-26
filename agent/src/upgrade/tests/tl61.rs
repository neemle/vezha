//! VEZHA-61 slice A, tech-lead review (run8-v61a-tl): second witnesses for the mutants the QA left
//! with one test (M14, the agreement of the command's platform and expiry with the bundle), the
//! behaviour of an agent facing a bundle format it does not read, and the key-rotation and
//! revocation limits of a build-time key set, pinned as tests so that they are decisions and not
//! accidents. Platform independent.
use super::bundle::{keyset, running, sk, Spec, NOW};
use super::signing::{verify_offer, KeySet, Offer, Verified};
use super::*;

fn verify_with(
    keys: &KeySet,
    bundle: &str,
    spec: &Spec,
    command_scope: &UpdateScope,
    now: u64,
) -> Result<Verified, String> {
    verify_offer(
        keys,
        bundle,
        &Offer {
            target_version: &spec.version,
            expected_sha256: &spec.sha_hex(),
            command_scope,
        },
        &running(),
        now,
    )
}

#[test]
fn the_commands_platform_and_expiry_must_agree_with_the_bundle_one_field_at_a_time() {
    // Witness for QA mutant M14 (the `target_arch` agreement skipped was caught by one test only):
    // each of the three optional fields of the command, alone, contradicting the bundle, refuses;
    // each, alone, agreeing, is accepted; absent is accepted.
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let bundle = spec.bundle(&key);
    let ok = |scope: UpdateScope| verify_with(&keys, &bundle, &spec, &scope, NOW);

    assert!(ok(UpdateScope::default()).is_ok());
    assert!(ok(UpdateScope {
        os: Some("linux".into()),
        arch: Some("x86_64".into()),
        expiry_unix: Some(spec.expiry),
    })
    .is_ok());
    for (name, scope) in [
        (
            "os",
            UpdateScope {
                os: Some("windows".into()),
                ..UpdateScope::default()
            },
        ),
        (
            "arch",
            UpdateScope {
                arch: Some("aarch64".into()),
                ..UpdateScope::default()
            },
        ),
        (
            "expiry later",
            UpdateScope {
                expiry_unix: Some(spec.expiry + 1),
                ..UpdateScope::default()
            },
        ),
        (
            "expiry earlier",
            UpdateScope {
                expiry_unix: Some(spec.expiry - 1),
                ..UpdateScope::default()
            },
        ),
    ] {
        let e = ok(scope).unwrap_err();
        assert!(e.contains("contradicts the signed bundle"), "{name}: {e}");
    }
}

#[test]
fn a_bundle_format_this_agent_does_not_read_is_refused_never_guessed() {
    // The `v` field is the extension point of the protocol: a v3 bundle on a v2 agent is REFUSED
    // (fail closed), whether it only changes `v` or also adds fields, and the signature of a v2
    // bundle is not valid for another `v` (the domain tag carries the format).
    use super::signing::parse_bundle;
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let honest = spec.bundle(&key);
    assert!(parse_bundle(&honest).is_ok());

    // same fields, another format number
    for v in ["0", "1", "3", "4294967295"] {
        let text = honest.replace("\"v\":2", &format!("\"v\":{v}"));
        assert_ne!(text, honest);
        let e = parse_bundle(&text).unwrap_err();
        assert!(
            e.contains(&format!("bundle format {v} is not supported")),
            "v={v}: {e}"
        );
        assert!(verify_with(&keys, &text, &spec, &UpdateScope::default(), NOW).is_err());
    }
    // a future format with a field this agent does not know: refused too (the message says the
    // FORMAT, not the field: see `fix61`, TL review finding 5)
    let future = honest.replace("\"v\":2", "\"v\":3,\"channel\":\"stable\"");
    let e = parse_bundle(&future).unwrap_err();
    eprintln!("TL61 a v3 bundle with a new field on a v2 agent: {e}");
    assert!(
        verify_with(&keys, &future, &spec, &UpdateScope::default(), NOW).is_err(),
        "a v3 bundle must never verify on a v2 agent"
    );
    // `v` missing, `v` as a string or a float: refused
    for text in [
        honest.replace("\"v\":2,", ""),
        honest.replace("\"v\":2", "\"v\":\"2\""),
        honest.replace("\"v\":2", "\"v\":2.0"),
    ] {
        assert!(parse_bundle(&text).is_err(), "{text}");
    }
}

#[test]
fn rotation_an_agent_accepts_only_bundles_signed_by_a_kid_of_its_own_key_set() {
    // The key rotation story as the code implements it, pinned: a build carries up to two active
    // keys; a release that carries a NEW key set is itself an update, so it is verified by the
    // key set of the agent that receives it (the OLD one), and must be signed by an old kid.
    let (a, b, c) = (sk(1), sk(2), sk(3));
    let old_agent = keyset(&[("a", &a), ("b", &b)]);
    let new_agent = keyset(&[("b", &b), ("c", &c)]);
    let spec_by = |kid: &str| Spec {
        kid: kid.into(),
        ..Spec::good()
    };
    let none = UpdateScope::default();
    let signed_by = |kid: &str, key: &ed25519_dalek::SigningKey| {
        let s = spec_by(kid);
        let bundle = s.bundle(key);
        (s, bundle)
    };

    // the rotation release (carries {b, c}) signed with a kid the old agent has: accepted
    let (s, bundle) = signed_by("a", &a);
    assert!(verify_with(&old_agent, &bundle, &s, &none, NOW).is_ok());
    let (s, bundle) = signed_by("b", &b);
    assert!(verify_with(&old_agent, &bundle, &s, &none, NOW).is_ok());
    // the LIMIT: a release signed only with the new kid is refused by an agent that has not yet
    // rotated, so a signer must keep signing with a kid every supported agent has until the fleet
    // has moved (one signature per bundle: the backend must pick the bundle by the agent's version)
    let (s, bundle) = signed_by("c", &c);
    let e = verify_with(&old_agent, &bundle, &s, &none, NOW).unwrap_err();
    assert!(e.contains("not in this agent's key set"), "{e}");
    assert!(verify_with(&new_agent, &bundle, &s, &none, NOW).is_ok());
    // after the rotation `a` is not in the new set: a bundle of `a` is refused
    let (s, bundle) = signed_by("a", &a);
    assert!(verify_with(&new_agent, &bundle, &s, &none, NOW).is_err());
}

#[test]
fn revocation_a_deny_list_only_protects_agents_that_have_the_build_carrying_it() {
    // What a revocation is, pinned: the deny list is part of the BUILD. An agent that has not
    // installed the build that carries it still accepts a bundle of the revoked kid, and a bundle
    // of a compromised key may carry any version number: after one is installed (version
    // 999999999999999999.0.0 parses), a legitimate fix must be higher than it, so the first
    // revocation build must be shipped before the key is used by anybody else.
    let (a, b) = (sk(1), sk(2));
    let before = keyset(&[("a", &a), ("b", &b)]);
    let after = KeySet::parse(
        &format!(
            "a:{},b:{}",
            super::bundle::pub_hex(&a),
            super::bundle::pub_hex(&b)
        ),
        "a",
        "",
    )
    .unwrap();
    let evil = Spec {
        kid: "a".into(),
        version: "999999999999999999.0.0".into(),
        ..Spec::good()
    };
    let bundle = evil.bundle(&a);
    let none = UpdateScope::default();
    // an agent without the revocation accepts the (validly signed) bundle of the compromised key
    assert!(verify_with(&before, &bundle, &evil, &none, NOW).is_ok());
    // an agent with it refuses
    let e = verify_with(&after, &bundle, &evil, &none, NOW).unwrap_err();
    assert!(e.contains("is revoked"), "{e}");
    // and the version space is burnt for an agent that did install the evil build: no honest
    // release is newer than it
    assert!(!is_strictly_newer("1.0.0", "999999999999999999.0.0").unwrap());
}
