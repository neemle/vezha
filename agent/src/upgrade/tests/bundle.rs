//! VEZHA-61 slice A: the signed bundle of scheme v2, the canonical message, the key set and the
//! checks made before a download, as pure functions (no network: `keyed.rs` runs the whole
//! upgrade). Every refusal of the specification has a test here, the golden vector pins the exact
//! bytes the signer tool of slice E must produce, and a table of hostile input (truncated,
//! oversized, garbage, deeply nested, mutated) proves the parser answers with an error and never
//! panics.
//!
//! A TEST key pair is generated in the tests from a fixed seed; no real key exists.
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use signing::{
    canonical_message, parse_bundle, require_https, verify_offer, KeySet, Offer, Verified,
    CLOCK_FLOOR_UNIX, DOMAIN, MAX_BUNDLE_BYTES,
};

pub(super) const NOW: u64 = 1_800_000_000;

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub(super) fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub(super) fn pub_hex(sk: &SigningKey) -> String {
    hex(&sk.verifying_key().to_bytes())
}

/// A key set of the given `(kid, key)` pairs, built the way the build embeds it (the spec string).
pub(super) fn keyset(entries: &[(&str, &SigningKey)]) -> KeySet {
    let spec: Vec<String> = entries
        .iter()
        .map(|(kid, key)| format!("{kid}:{}", pub_hex(key)))
        .collect();
    KeySet::parse(&spec.join(","), "", "").expect("a valid key set")
}

pub(super) fn running() -> RunningBuild {
    RunningBuild {
        version: "0.8.35".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
    }
}

/// What a signer puts in a bundle (before the signature).
#[derive(Clone, Debug)]
pub(super) struct Spec {
    pub kid: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub sha: [u8; 32],
    pub expiry: u64,
}

impl Spec {
    /// An update that [`running`] accepts at [`NOW`], signed with the kid `k1`.
    pub(super) fn good() -> Spec {
        Spec {
            kid: "k1".into(),
            version: "0.9.0".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            sha: [0xaa; 32],
            expiry: NOW + 3600,
        }
    }

    pub(super) fn message(&self) -> Vec<u8> {
        canonical_message(
            &self.kid,
            &self.version,
            &self.os,
            &self.arch,
            &self.sha,
            self.expiry,
        )
        .expect("a message")
    }

    pub(super) fn signature(&self, key: &SigningKey) -> String {
        b64(&key.sign(&self.message()).to_bytes())
    }

    /// The bundle text with an explicit signature (any string: the tests tamper with it).
    pub(super) fn json_with(&self, signature: &str) -> String {
        format!(
            "{{\"v\":2,\"kid\":\"{}\",\"scope\":{{\"version\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"sha256\":\"{}\"}},\"expiry\":{},\"signature\":\"{}\"}}",
            self.kid,
            self.version,
            self.os,
            self.arch,
            hex(&self.sha),
            self.expiry,
            signature
        )
    }

    /// The honest bundle: signed with `key`.
    pub(super) fn bundle(&self, key: &SigningKey) -> String {
        self.json_with(&self.signature(key))
    }

    pub(super) fn sha_hex(&self) -> String {
        hex(&self.sha)
    }
}

fn verify(keys: &KeySet, bundle: &str, spec: &Spec, now: u64) -> Result<Verified, String> {
    verify_as(
        keys,
        bundle,
        &spec.version,
        &spec.sha_hex(),
        &UpdateScope::default(),
        now,
    )
}

fn verify_as(
    keys: &KeySet,
    bundle: &str,
    version: &str,
    sha_hex: &str,
    command_scope: &UpdateScope,
    now: u64,
) -> Result<Verified, String> {
    verify_offer(
        keys,
        bundle,
        &Offer {
            target_version: version,
            expected_sha256: sha_hex,
            command_scope,
        },
        &running(),
        now,
    )
}

/// The refusal text must contain `needle`.
fn refused(result: Result<Verified, String>, needle: &str, what: &str) {
    match result {
        Ok(v) => panic!("{what}: accepted {v:?}"),
        Err(e) => assert!(
            e.contains(needle),
            "{what}: wrong refusal: {e} (wanted {needle:?})"
        ),
    }
}

// ---- the golden vector ----

/// The seed of the golden key: the bytes 0, 1, ... 31.
fn golden_key() -> SigningKey {
    SigningKey::from_bytes(&std::array::from_fn(|i| i as u8))
}

fn golden_spec() -> Spec {
    Spec {
        kid: "vezha-test-1".into(),
        version: "0.9.0".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        sha: [0xaa; 32],
        expiry: 1_900_000_000,
    }
}

const GOLDEN_PUBKEY_HEX: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
const GOLDEN_MESSAGE_HEX: &str = "76657a68612d6167656e742d7570646174652f763200000c76657a68612d746573742d310005302e392e3000056c696e757800067838365f3634aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000713fb300";
const GOLDEN_SIGNATURE_B64: &str =
    "8K9G3vr5Gs3DFqEqrLWGwIeKOg+GIaI3/0K70UF9sjWII+WfAryMc/jfqC+dzujoVwlZENxhfKx8UYu44wPHDg==";

/// GOLDEN VECTOR: the signer tool of slice E must produce exactly these bytes. The key is the
/// Ed25519 key of the seed 00 01 ... 1f; the message is `canonical_message` of the golden spec
/// (kid vezha-test-1, version 0.9.0, linux, x86_64, sha256 = 32 bytes of 0xaa, expiry 1900000000);
/// Ed25519 is deterministic, so the signature is fixed too. Planted failures: drop a field from the
/// message, reorder two fields, change the domain tag: this test goes red.
#[test]
fn the_golden_vector_pins_the_canonical_message_and_its_signature() {
    let key = golden_key();
    let spec = golden_spec();
    assert_eq!(pub_hex(&key), GOLDEN_PUBKEY_HEX, "the public key");
    assert_eq!(
        hex(&spec.message()),
        GOLDEN_MESSAGE_HEX,
        "the canonical message"
    );
    assert_eq!(spec.signature(&key), GOLDEN_SIGNATURE_B64, "the signature");
    // the documented layout, built by hand, field by field
    let mut by_hand = b"vezha-agent-update/v2\0".to_vec();
    for field in ["vezha-test-1", "0.9.0", "linux", "x86_64"] {
        by_hand.extend_from_slice(&(field.len() as u16).to_be_bytes());
        by_hand.extend_from_slice(field.as_bytes());
    }
    by_hand.extend_from_slice(&[0xaa; 32]);
    by_hand.extend_from_slice(&1_900_000_000u64.to_be_bytes());
    assert_eq!(spec.message(), by_hand);
    assert_eq!(by_hand.len(), 22 + 2 + 12 + 2 + 5 + 2 + 5 + 2 + 6 + 32 + 8);
    // and the whole bundle verifies against the key set of that key
    let keys = keyset(&[("vezha-test-1", &key)]);
    let v = verify(&keys, &spec.bundle(&key), &spec, NOW).expect("the golden bundle");
    assert_eq!(v.kid, "vezha-test-1");
    assert_eq!(v.version, "0.9.0");
    assert_eq!(v.sha256_hex, "aa".repeat(32));
    assert_eq!(v.expiry, 1_900_000_000);
}

#[test]
fn the_canonical_message_cannot_be_confused_between_two_tuples() {
    let m = |kid: &str, version: &str| {
        canonical_message(kid, version, "linux", "x86_64", &[1; 32], 5).unwrap()
    };
    // a byte moved across the kid/version boundary changes the message (length prefixes)
    assert_ne!(m("ab", "c"), m("a", "bc"));
    assert_ne!(m("", "abc"), m("abc", ""));
    // every field matters
    let base = canonical_message("k", "1.0.0", "linux", "x86_64", &[1; 32], 5).unwrap();
    for other in [
        canonical_message("j", "1.0.0", "linux", "x86_64", &[1; 32], 5),
        canonical_message("k", "1.0.1", "linux", "x86_64", &[1; 32], 5),
        canonical_message("k", "1.0.0", "macos", "x86_64", &[1; 32], 5),
        canonical_message("k", "1.0.0", "linux", "aarch64", &[1; 32], 5),
        canonical_message("k", "1.0.0", "linux", "x86_64", &[2; 32], 5),
        canonical_message("k", "1.0.0", "linux", "x86_64", &[1; 32], 6),
    ] {
        assert_ne!(base, other.unwrap());
    }
    // a field longer than a u16 is an error, never a truncated length
    let long = "x".repeat(70_000);
    assert!(canonical_message(&long, "1", "linux", "x86_64", &[0; 32], 1).is_err());
}

// ---- acceptance ----

#[test]
fn an_honest_bundle_is_accepted_and_its_boundaries_are_exact() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let v = verify(&keys, &spec.bundle(&key), &spec, NOW).expect("accepted");
    assert_eq!(v.kid, "k1");
    assert_eq!(v.sha256_hex, spec.sha_hex());
    // surrounding whitespace is fine, the sha may be offered in upper case
    let padded = format!("  \n{}\n", spec.bundle(&key));
    assert!(verify(&keys, &padded, &spec, NOW).is_ok());
    assert!(verify_as(
        &keys,
        &spec.bundle(&key),
        &spec.version,
        &spec.sha_hex().to_uppercase(),
        &UpdateScope::default(),
        NOW
    )
    .is_ok());
    // expiry: one second left is accepted, expiring now or one second ago is not
    for (expiry, ok) in [
        (NOW + 1, true),
        (NOW, false),
        (NOW - 1, false),
        (0, false),
        (u64::MAX, true),
    ] {
        let s = Spec {
            expiry,
            ..Spec::good()
        };
        let r = verify(&keys, &s.bundle(&key), &s, NOW);
        assert_eq!(r.is_ok(), ok, "expiry {expiry}: {r:?}");
        if !ok {
            refused(r, "expired", &format!("expiry {expiry}"));
        }
    }
    // a bundle that is both newer and a pre-release of the next version is just a version
    let s = Spec {
        version: "0.10.0-rc.1".into(),
        ..Spec::good()
    };
    assert!(verify(&keys, &s.bundle(&key), &s, NOW).is_ok());
}

/// Two active keys: either signs, the kid says which; rotation never needs a flag day.
#[test]
fn either_of_two_active_keys_verifies_and_a_kid_swap_does_not() {
    let (a, b) = (sk(1), sk(2));
    let keys = keyset(&[("k1", &a), ("k2", &b)]);
    let s1 = Spec::good();
    let s2 = Spec {
        kid: "k2".into(),
        ..Spec::good()
    };
    assert!(verify(&keys, &s1.bundle(&a), &s1, NOW).is_ok());
    assert!(verify(&keys, &s2.bundle(&b), &s2, NOW).is_ok());
    // the kid names the other key: the message is signed over the kid, and the other key is used
    refused(
        verify(&keys, &s1.json_with(&s2.signature(&b)), &s1, NOW),
        "signature verification failed",
        "k2's signature under k1",
    );
    refused(
        verify(&keys, &s2.json_with(&s1.signature(&a)), &s2, NOW),
        "signature verification failed",
        "k1's signature under k2",
    );
    // a signature by key A, made over a message that names k2, presented as k2 (a kid swap)
    refused(
        verify(&keys, &s2.bundle(&a), &s2, NOW),
        "signature verification failed",
        "kid swapped",
    );
    // and the same message under a swapped kid in the JSON only
    let swapped = s1.json_with(&s1.signature(&a)).replace("\"k1\"", "\"k2\"");
    refused(
        verify(&keys, &swapped, &s1, NOW),
        "signature verification failed",
        "kid edited in the json",
    );
}

// ---- the refusals ----

#[test]
fn every_refusal_has_its_own_reason() {
    let (key, other) = (sk(1), sk(9));
    let keys = keyset(&[("k1", &key)]);
    let good = Spec::good();
    let ok_json = good.bundle(&key);
    let cases: Vec<(&str, String, &str)> = vec![
        ("no bundle", String::new(), "signed updates required"),
        ("blank bundle", " \n\t".into(), "signed updates required"),
        (
            "a v1 base64 signature",
            good.signature(&key),
            "not a v2 bundle",
        ),
        (
            "unknown kid",
            Spec {
                kid: "k9".into(),
                ..good.clone()
            }
            .bundle(&key),
            "not in this agent's key set",
        ),
        (
            "signed by another key",
            good.bundle(&other),
            "signature verification failed",
        ),
        (
            "operating system",
            Spec {
                os: "windows".into(),
                ..good.clone()
            }
            .bundle(&key),
            "operating system",
        ),
        (
            "architecture",
            Spec {
                arch: "aarch64".into(),
                ..good.clone()
            }
            .bundle(&key),
            "architecture",
        ),
        (
            "a downgrade",
            Spec {
                version: "0.8.34".into(),
                ..good.clone()
            }
            .bundle(&key),
            "downgrade or a repeat",
        ),
        (
            "a repeat",
            Spec {
                version: "0.8.35".into(),
                ..good.clone()
            }
            .bundle(&key),
            "downgrade or a repeat",
        ),
        (
            "lower by a pre-release",
            Spec {
                version: "0.8.35-rc.1".into(),
                ..good.clone()
            }
            .bundle(&key),
            "downgrade or a repeat",
        ),
        (
            "expired by one second",
            Spec {
                expiry: NOW - 1,
                ..good.clone()
            }
            .bundle(&key),
            "expired",
        ),
        (
            "expires now",
            Spec {
                expiry: NOW,
                ..good.clone()
            }
            .bundle(&key),
            "expired",
        ),
    ];
    for (what, bundle, needle) in &cases {
        // the offer is consistent with the bundle in every case but the one under test
        let version = parse_version_of(bundle).unwrap_or_else(|| good.version.clone());
        refused(
            verify_as(
                &keys,
                bundle,
                &version,
                &good.sha_hex(),
                &UpdateScope::default(),
                NOW,
            ),
            needle,
            what,
        );
    }
    // the offer disagrees with the (genuine) bundle
    refused(
        verify_as(
            &keys,
            &ok_json,
            "0.9.1",
            &good.sha_hex(),
            &UpdateScope::default(),
            NOW,
        ),
        "is for version 0.9.0",
        "another version offered",
    );
    refused(
        verify_as(
            &keys,
            &ok_json,
            "v0.9.0",
            &good.sha_hex(),
            &UpdateScope::default(),
            NOW,
        ),
        "is for version",
        "the same version spelled differently",
    );
    refused(
        verify_as(
            &keys,
            &ok_json,
            "0.9.0",
            &"bb".repeat(32),
            &UpdateScope::default(),
            NOW,
        ),
        "checksum is not the checksum offered",
        "another sha offered",
    );
    refused(
        verify_as(&keys, &ok_json, "0.9.0", "", &UpdateScope::default(), NOW),
        "checksum is not the checksum offered",
        "no sha offered",
    );
    // the command says another platform or expiry than the bundle
    for (what, cmd) in [
        (
            "target_os",
            UpdateScope {
                os: Some("macos".into()),
                ..Default::default()
            },
        ),
        (
            "target_arch",
            UpdateScope {
                arch: Some("aarch64".into()),
                ..Default::default()
            },
        ),
        (
            "signature_expires",
            UpdateScope {
                expiry_unix: Some(good.expiry + 1),
                ..Default::default()
            },
        ),
    ] {
        refused(
            verify_as(&keys, &ok_json, "0.9.0", &good.sha_hex(), &cmd, NOW),
            "contradicts the signed bundle",
            what,
        );
    }
    let agreeing = UpdateScope {
        os: Some("linux".into()),
        arch: Some("x86_64".into()),
        expiry_unix: Some(good.expiry),
    };
    assert!(verify_as(&keys, &ok_json, "0.9.0", &good.sha_hex(), &agreeing, NOW).is_ok());
}

/// The version a test bundle carries (the cases above vary it and offer it consistently).
fn parse_version_of(bundle: &str) -> Option<String> {
    let at = bundle.find("\"version\":\"")? + 11;
    let rest = &bundle[at..];
    Some(rest[..rest.find('"')?].to_string())
}

#[test]
fn a_signature_valid_for_another_scope_is_refused() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let signed = Spec::good();
    let sig = signed.signature(&key);
    // each field edited in the bundle after it was signed (the offer follows the edit)
    let edits: Vec<(&str, Spec)> = vec![
        (
            "version",
            Spec {
                version: "0.9.1".into(),
                ..Spec::good()
            },
        ),
        (
            "os",
            Spec {
                os: "macos".into(),
                ..Spec::good()
            },
        ),
        (
            "arch",
            Spec {
                arch: "aarch64".into(),
                ..Spec::good()
            },
        ),
        (
            "sha256",
            Spec {
                sha: [0xbb; 32],
                ..Spec::good()
            },
        ),
        (
            "expiry",
            Spec {
                expiry: signed.expiry + 1,
                ..Spec::good()
            },
        ),
        (
            "expiry earlier",
            Spec {
                expiry: signed.expiry - 1,
                ..Spec::good()
            },
        ),
    ];
    for (what, edited) in edits {
        refused(
            verify(&keys, &edited.json_with(&sig), &edited, NOW),
            "signature verification failed",
            what,
        );
    }
    // the honest one is accepted
    assert!(verify(&keys, &signed.json_with(&sig), &signed, NOW).is_ok());
}

#[test]
fn a_signature_over_the_wrong_domain_or_message_shape_is_refused() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let honest = spec.message();
    assert!(honest.starts_with(DOMAIN));
    let tail = honest[DOMAIN.len()..].to_vec();
    let mut other_domains: Vec<(&str, Vec<u8>)> = vec![
        ("no domain tag", tail.clone()),
        (
            "the v1 domain tag",
            [b"vezha-agent-update/v1\0".as_slice(), &tail].concat(),
        ),
        (
            "the v1 tag with its newline",
            [b"vezha-agent-update/v1\n".as_slice(), &tail].concat(),
        ),
        (
            "a v2 tag with a newline",
            [b"vezha-agent-update/v2\n".as_slice(), &tail].concat(),
        ),
        (
            "another product",
            [b"other-product-update/v2\0".as_slice(), &tail].concat(),
        ),
        ("an empty tag", [b"\0".as_slice(), &tail].concat()),
    ];
    // the v1 message itself (newline text over version os arch sha256 expiry)
    let v1 = format!(
        "vezha-agent-update/v1\n{}\n{}\n{}\n{}\n{}",
        spec.version,
        spec.os,
        spec.arch,
        spec.sha_hex(),
        spec.expiry
    );
    other_domains.push(("the whole v1 message", v1.into_bytes()));
    // the bare sha256 (the oldest scheme)
    other_domains.push(("the bare sha256", spec.sha.to_vec()));
    for (what, message) in other_domains {
        let sig = b64(&key.sign(&message).to_bytes());
        refused(
            verify(&keys, &spec.json_with(&sig), &spec, NOW),
            "signature verification failed",
            what,
        );
    }
}

#[test]
fn a_malformed_signature_field_is_refused() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let good = spec.signature(&key);
    let mut flipped = good.clone().into_bytes();
    flipped[10] = if flipped[10] == b'A' { b'B' } else { b'A' };
    for (what, sig) in [
        ("63 bytes", b64(&[3u8; 63])),
        ("65 bytes", b64(&[3u8; 65])),
        ("truncated text", good[..good.len() - 4].to_string()),
        ("all zero", b64(&[0u8; 64])),
        ("not base64", "!!!not base64!!!".to_string()),
        ("empty", String::new()),
        ("a flipped character", String::from_utf8(flipped).unwrap()),
        (
            "a url-safe alphabet",
            good.replace('+', "-").replace('/', "_") + "x",
        ),
        ("oversized", "A".repeat(200)),
    ] {
        let r = verify(&keys, &spec.json_with(&sig), &spec, NOW);
        assert!(r.is_err(), "{what}: accepted");
    }
}

#[test]
fn the_deny_lists_refuse_a_revoked_kid_and_a_revoked_binary() {
    let (a, b) = (sk(1), sk(2));
    let spec = Spec::good();
    // a revoked kid is refused although its key is still in the set and the signature is genuine
    let keys = KeySet::parse(&format!("k1:{},k2:{}", pub_hex(&a), pub_hex(&b)), "k1", "").unwrap();
    refused(
        verify(&keys, &spec.bundle(&a), &spec, NOW),
        "is revoked",
        "k1 revoked",
    );
    let k2 = Spec {
        kid: "k2".into(),
        ..Spec::good()
    };
    assert!(
        verify(&keys, &k2.bundle(&b), &k2, NOW).is_ok(),
        "the other kid still works"
    );
    // a revoked binary is refused although everything else is in order
    let keys = KeySet::parse(
        &format!("k1:{}", pub_hex(&a)),
        "",
        &format!("{},{}", "cc".repeat(32), spec.sha_hex()),
    )
    .unwrap();
    refused(
        verify(&keys, &spec.bundle(&a), &spec, NOW),
        "deny list",
        "sha revoked",
    );
    let other = Spec {
        sha: [0xdd; 32],
        ..Spec::good()
    };
    assert!(verify(&keys, &other.bundle(&a), &other, NOW).is_ok());
}

#[test]
fn an_unset_clock_refuses_every_bundle() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    // a bundle that "expired" long ago must not look valid on a clock that reads 1970
    let old = Spec {
        expiry: 1_000_000,
        ..Spec::good()
    };
    for now in [0, 1, 1_000, CLOCK_FLOOR_UNIX - 1] {
        refused(
            verify(&keys, &old.bundle(&key), &old, now),
            "clock is not set",
            &format!("now {now}"),
        );
        let live = Spec::good();
        refused(
            verify(&keys, &live.bundle(&key), &live, now),
            "clock is not set",
            &format!("now {now}"),
        );
    }
    let live = Spec::good();
    assert!(verify(&keys, &live.bundle(&key), &live, CLOCK_FLOOR_UNIX).is_ok());
}

// ---- the weak key ----

/// `verify_strict` against `verify`: the identity point as the public key and the signature
/// (R = identity, S = 0) satisfy the ordinary Ed25519 equation for EVERY message, so a plain
/// `verify` accepts it. The key set refuses such a key when it is built (and `verify_strict` would
/// refuse it again at use). The experiment half is asserted too, so that the test is not vacuous.
#[test]
fn a_weak_public_key_is_refused_by_the_key_set() {
    use ed25519_dalek::Verifier;
    let mut identity = [0u8; 32];
    identity[0] = 1; // the compressed identity point (y = 1)
    let mut sig = [0u8; 64];
    sig[0] = 1; // R = identity, S = 0
    let spec = Spec::good();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&identity).expect("the identity decompresses");
    assert!(
        vk.verify(&spec.message(), &ed25519_dalek::Signature::from_bytes(&sig))
            .is_ok(),
        "the experiment: the plain verify accepts the weak-key signature"
    );
    assert!(vk
        .verify_strict(&spec.message(), &ed25519_dalek::Signature::from_bytes(&sig))
        .is_err());
    let e = KeySet::parse(&format!("k1:{}", hex(&identity)), "", "").unwrap_err();
    assert!(e.contains("weak key"), "{e}");
}

// ---- the key set ----

#[test]
fn the_key_set_specification_is_parsed_strictly() {
    let (a, b, c) = (
        hex(&sk(1).verifying_key().to_bytes()),
        hex(&sk(2).verifying_key().to_bytes()),
        hex(&sk(3).verifying_key().to_bytes()),
    );
    // empty, blank: no key set (not enforcing)
    for blank in ["", "  ", "\n"] {
        let set = KeySet::parse(blank, blank, blank).unwrap();
        assert!(!set.is_enforcing());
        assert_eq!(set, KeySet::default());
    }
    // one, two keys: enforcing
    assert!(KeySet::parse(&format!("k1:{a}"), "", "")
        .unwrap()
        .is_enforcing());
    assert!(KeySet::parse(&format!(" k1:{a} , k2:{b} "), "", "")
        .unwrap()
        .is_enforcing());
    // upper-case hex of a key is fine (it is a public key, not a hash)
    assert!(KeySet::parse(&format!("k1:{}", a.to_uppercase()), "", "").is_ok());
    let bad_keys: Vec<(String, &str)> = vec![
        (format!("k1:{a},k2:{b},k3:{c}"), "more than 2"),
        (format!("k1:{a},k1:{b}"), "repeats"),
        (format!("k1:{a},k2:{a}"), "repeats"),
        (format!("k1:{a},"), "empty entry"),
        (format!(",k1:{a}"), "empty entry"),
        (a.clone(), "not kid:hex"),
        (format!(":{a}"), "malformed kid"),
        (format!("k 1:{a}"), "malformed kid"),
        (format!("k/1:{a}"), "malformed kid"),
        (format!("{}:{a}", "k".repeat(33)), "malformed kid"),
        ("k1:abcd".to_string(), "32 bytes"),
        (format!("k1:{}", &a[..62]), "32 bytes"),
        (format!("k1:{a}00"), "32 bytes"),
        (format!("k1:{}zz", &a[..62]), "32 bytes"),
        ("k1:".to_string(), "32 bytes"),
        (format!("k1:{a}:x"), "32 bytes"),
    ];
    for (spec, needle) in bad_keys {
        let e = KeySet::parse(&spec, "", "").unwrap_err();
        assert!(e.contains(needle), "{spec:?}: {e}");
    }
    // the deny lists
    assert!(KeySet::parse("", "k1,k2", "").is_ok());
    assert!(KeySet::parse("", "k 1", "").is_err());
    assert!(KeySet::parse("", "k1,,k2", "").is_err());
    let sha = "ab".repeat(32);
    assert!(KeySet::parse("", "", &format!("{sha},{sha}")).is_ok());
    for bad in [
        sha.to_uppercase(),
        "ab".repeat(31),
        "ab".repeat(33),
        "zz".repeat(32),
        format!("{sha},"),
    ] {
        assert!(KeySet::parse("", "", &bad).is_err(), "{bad:?}");
    }
    // the lists are bounded
    let many_kids: Vec<String> = (0..65).map(|i| format!("k{i}")).collect();
    assert!(KeySet::parse("", &many_kids.join(","), "").is_err());
    assert!(KeySet::parse("", &many_kids[..64].join(","), "").is_ok());
}

/// The key set this build embeds (empty unless the build was configured) always parses: a
/// release build with a malformed `VEZHA_UPDATE_KEYS` fails this test in the release job's own
/// `cargo test`, and fails closed at run time otherwise.
#[test]
fn the_embedded_key_set_parses() {
    assert!(KeySet::embedded().is_ok());
}

// ---- the transport rule ----

#[test]
fn only_an_https_url_with_a_host_is_a_download_url_of_an_enforcing_agent() {
    for ok in [
        "https://downloads.example.com/agent",
        "HTTPS://Downloads.Example.com/agent?x=1",
        "https://203.0.113.5:8443/a/b",
        "https://[2001:db8::1]/a",
    ] {
        assert_eq!(require_https(ok), Ok(()), "{ok}");
    }
    for bad in [
        "http://downloads.example.com/agent",
        "http://127.0.0.1:8080/agent",
        "HTTP://localhost/agent",
        "ftp://example.com/agent",
        "file:///etc/passwd",
        "data:text/plain,hi",
        "javascript:alert(1)",
        "//example.com/agent",
        "example.com/agent",
        "https://user:pw@example.com/agent",
        "https://user@example.com/agent",
        "",
        "https//example.com",
    ] {
        assert!(require_https(bad).is_err(), "{bad:?}");
    }
}

// ---- hostile input ----

#[test]
fn a_truncated_bundle_is_refused_at_every_length() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let full = spec.bundle(&key);
    for cut in 0..full.len() {
        assert!(
            verify(&keys, &full[..cut], &spec, NOW).is_err(),
            "accepted a bundle cut to {cut} bytes"
        );
    }
    assert!(verify(&keys, &full, &spec, NOW).is_ok());
    // trailing garbage after a complete object
    for tail in ["x", "}", " {}", "\0", "\n{\"v\":2}"] {
        assert!(
            verify(&keys, &format!("{full}{tail}"), &spec, NOW).is_err(),
            "{tail:?}"
        );
    }
}

#[test]
fn an_oversized_bundle_is_refused_before_it_is_parsed() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let full = spec.bundle(&key);
    // exactly the limit (padded with whitespace) is accepted; one byte more is not
    let at_limit = format!("{full}{}", " ".repeat(MAX_BUNDLE_BYTES - full.len()));
    assert_eq!(at_limit.len(), MAX_BUNDLE_BYTES);
    assert!(verify(&keys, &at_limit, &spec, NOW).is_ok());
    let over = format!("{at_limit} ");
    refused(
        verify(&keys, &over, &spec, NOW),
        "longer than",
        "one byte over",
    );
    refused(
        verify(&keys, &"x".repeat(1_000_000), &spec, NOW),
        "longer than",
        "a megabyte",
    );
    // a long field inside the limit
    let long_kid = Spec {
        kid: "k".repeat(2000),
        ..Spec::good()
    };
    assert!(verify(&keys, &long_kid.bundle(&key), &long_kid, NOW).is_err());
    let long_version = Spec {
        version: "1.".repeat(1500) + "1",
        ..Spec::good()
    };
    assert!(verify(&keys, &long_version.bundle(&key), &long_version, NOW).is_err());
}

#[test]
fn garbage_and_structurally_hostile_bundles_are_errors_never_panics() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let good = spec.bundle(&key);
    let deep_array = "[".repeat(4000);
    let deep_object = format!("{{\"v\":{}", "[".repeat(4000));
    let nested_scope = good.replace("\"scope\":{", "\"scope\":{\"scope\":{");
    let cases: Vec<String> = vec![
        "null".into(),
        "[]".into(),
        "{}".into(),
        "{\"v\":2}".into(),
        "\"string\"".into(),
        "{".into(),
        "}".into(),
        "{{{{{{".into(),
        "c2ln".into(),
        b64(&[7u8; 64]),
        format!("\u{feff}{good}"),
        format!("\0{good}"),
        good.replace("\"v\":2", "\"v\":3"),
        good.replace("\"v\":2", "\"v\":1"),
        good.replace("\"v\":2", "\"v\":-2"),
        good.replace("\"v\":2", "\"v\":2.0"),
        good.replace("\"v\":2", "\"v\":\"2\""),
        good.replace("\"v\":2", "\"v\":null"),
        good.replace("\"v\":2,", ""),
        good.replace("\"v\":2,", "\"v\":2,\"extra\":1,"),
        good.replace("\"v\":2,", "\"v\":2,\"v\":2,"),
        good.replace(&format!("\"expiry\":{}", spec.expiry), "\"expiry\":-1"),
        good.replace(&format!("\"expiry\":{}", spec.expiry), "\"expiry\":1.5"),
        good.replace(
            &format!("\"expiry\":{}", spec.expiry),
            "\"expiry\":18446744073709551616",
        ),
        good.replace(
            &format!("\"expiry\":{}", spec.expiry),
            "\"expiry\":\"1900000000\"",
        ),
        good.replace("\"kid\":\"k1\"", "\"kid\":\"k\\u0000\""),
        good.replace("\"kid\":\"k1\"", "\"kid\":\"k\\n1\""),
        good.replace("\"kid\":\"k1\"", "\"kid\":\"\""),
        good.replace("\"kid\":\"k1\"", "\"kid\":\"k\u{e9}\""),
        good.replace("\"os\":\"linux\"", "\"os\":\"Linux\""),
        good.replace("\"os\":\"linux\"", "\"os\":\"li nux\""),
        good.replace("\"os\":\"linux\"", "\"os\":\"\""),
        good.replace("\"version\":\"0.9.0\"", "\"version\":\"0.9.0\\n\""),
        good.replace("\"version\":\"0.9.0\"", "\"version\":\"\""),
        good.replace("\"version\":\"0.9.0\"", "\"version\":\"latest\""),
        good.replace(
            &format!("\"sha256\":\"{}\"", spec.sha_hex()),
            &format!("\"sha256\":\"{}\"", spec.sha_hex().to_uppercase()),
        ),
        good.replace(
            &format!("\"sha256\":\"{}\"", spec.sha_hex()),
            "\"sha256\":\"aa\"",
        ),
        good.replace(
            &format!("\"sha256\":\"{}\"", spec.sha_hex()),
            &format!("\"sha256\":\"{}\"", "g".repeat(64)),
        ),
        nested_scope,
        deep_array,
        deep_object,
        "\u{1f980}".repeat(500),
        "{\"a\":".repeat(500),
    ];
    for (i, text) in cases.iter().enumerate() {
        let r = verify(&keys, text, &spec, NOW);
        assert!(r.is_err(), "case {i} accepted: {text:.80}");
        assert!(parse_bundle(text).is_err() || r.is_err());
    }
}

/// A fuzz-ish table: a fixed pseudo-random generator mutates the honest bundle (byte flips,
/// deletions, insertions, duplicated chunks) and feeds random garbage; whatever comes in, the
/// answer is an `Err`, or (for a mutation that happens to change nothing that matters) exactly the
/// honest bundle's verification. No panic, no hang.
#[test]
fn mutated_and_random_input_never_panics_and_never_verifies_as_something_else() {
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let honest_text = spec.bundle(&key);
    let honest = verify(&keys, &honest_text, &spec, NOW).unwrap();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for round in 0..4000 {
        let mut bytes = honest_text.clone().into_bytes();
        for _ in 0..(1 + next() % 4) {
            let at = (next() as usize) % bytes.len().max(1);
            match next() % 5 {
                0 => bytes[at] = next() as u8,
                1 => bytes[at] ^= 1 << (next() % 8),
                2 => {
                    let end = (at + 1 + (next() as usize) % 8).min(bytes.len());
                    bytes.drain(at..end);
                }
                3 => {
                    let junk: Vec<u8> = (0..(1 + next() % 6)).map(|_| next() as u8).collect();
                    bytes.splice(at..at, junk);
                }
                _ => {
                    let end = (at + (next() as usize) % 16).min(bytes.len());
                    let chunk = bytes[at..end].to_vec();
                    bytes.splice(at..at, chunk);
                }
            }
            if bytes.is_empty() {
                bytes.push(b'{');
            }
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        match verify(&keys, &text, &spec, NOW) {
            Err(_) => {}
            Ok(v) => assert_eq!(
                v, honest,
                "round {round}: a mutation verified as another update: {text}"
            ),
        }
        // pure garbage of random length, some of it within the size limit, some over
        let len = (next() as usize) % (MAX_BUNDLE_BYTES + 200);
        let noise: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        assert!(verify(&keys, &String::from_utf8_lossy(&noise), &spec, NOW).is_err());
    }
}

#[test]
fn a_wrong_offer_cannot_panic_either() {
    // hostile command values against a genuine bundle: odd versions, shas and scopes
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let text = spec.bundle(&key);
    for version in [
        "",
        " ",
        "0.9.0 ",
        "\0",
        "9".repeat(10_000).as_str(),
        "\u{1f980}",
    ] {
        assert!(verify_as(
            &keys,
            &text,
            version,
            &spec.sha_hex(),
            &UpdateScope::default(),
            NOW
        )
        .is_err());
    }
    for sha in ["", "zz", "\u{1f980}", &"a".repeat(100_000)] {
        assert!(verify_as(&keys, &text, "0.9.0", sha, &UpdateScope::default(), NOW).is_err());
    }
    let weird = UpdateScope {
        os: Some("\0".into()),
        arch: Some(String::new()),
        expiry_unix: Some(u64::MAX),
    };
    assert!(verify_as(&keys, &text, "0.9.0", &spec.sha_hex(), &weird, NOW).is_err());
}
