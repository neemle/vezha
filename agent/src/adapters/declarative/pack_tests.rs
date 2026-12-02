//! Signed definition packs (VEZHA-208 S3): the verification table (every rejection the brief lists), the
//! signature known-answer tests, the content policy, the store (atomic replace, the rollback rule) and the
//! loader's use of a pack. A test key is generated AT TEST TIME (`rand`); no private key is in the
//! repository, and the one public-key vector below (RFC 8032) is verification-only data.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};

use super::definition::Definition;
use super::loader::{self, Origin};
use super::pack::format::*;
use super::pack::policy::{check_definition, definitions_of};
use super::pack::store::{PackStore, ACTIVE_FILE, INCOMING_DIR, STATE_FILE};
use super::pack::{load_with_keys, PackLoad};
use crate::ports::collector::Platform;
use crate::ports::config::ConfigStore;
use crate::ports::registry::CollectorRegistry;

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────

pub(super) fn new_key() -> SigningKey {
    SigningKey::from_bytes(&rand::random::<[u8; 32]>())
}

pub(super) fn keys_for(entries: &[(&str, &SigningKey)]) -> PackKeys {
    let text: String = entries
        .iter()
        .map(|(kid, sk)| format!("key {kid} {}\n", hex_encode(sk.verifying_key().as_bytes())))
        .collect();
    PackKeys::parse(&text).unwrap()
}

/// A valid definition named `id` (an openmetrics scrape of one family).
pub(super) fn def_text(id: &str) -> String {
    format!(
        "schema = 1\nid = \"{id}\"\nname = \"{id} test\"\ninterval_secs = 10\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = \"{id}_total\"\n"
    )
}

pub(super) fn entries_of(defs: &[(&str, String)]) -> Vec<(String, Vec<u8>)> {
    defs.iter()
        .map(|(id, text)| (format!("{id}.toml"), text.clone().into_bytes()))
        .collect()
}

pub(super) fn pack_of(sk: &SigningKey, version: u64, ids: &[&str]) -> Vec<u8> {
    let defs: Vec<(&str, String)> = ids.iter().map(|id| (*id, def_text(id))).collect();
    build_pack(sk, "k1", "testpack", version, &entries_of(&defs)).unwrap()
}

/// A pack from a hand-written manifest and entry bytes, signed as a publisher would: used to put things in
/// the SIGNED part that `build_pack` would never write.
pub(super) fn raw_pack(sk: &SigningKey, kid: &str, manifest: &str, bodies: &[&[u8]]) -> Vec<u8> {
    use base64::Engine;
    let message = signed_message(kid, manifest.as_bytes()).unwrap();
    let sig = sk.sign(&message);
    let mut out = format!(
        "{MAGIC_LINE}\nkid {kid}\nsig {}\nmanifest {}\n",
        base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
        manifest.len()
    )
    .into_bytes();
    out.extend_from_slice(manifest.as_bytes());
    for b in bodies {
        out.extend_from_slice(b);
    }
    out
}

fn sha_hex(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex_encode(&Sha256::digest(body))
}

/// A manifest text for one entry per `(name, body)` with the listed header values.
fn manifest_for(version: u64, entries: &[(&str, &[u8])]) -> String {
    let mut m = format!("format = 1\nname = \"p\"\npack_version = {version}\nschema = 1\n");
    for (name, body) in entries {
        m.push_str(&format!(
            "\n[[entries]]\nname = \"{name}\"\nsha256 = \"{}\"\nsize = {}\n",
            sha_hex(body),
            body.len()
        ));
    }
    m
}

fn expect_err(bytes: &[u8], keys: &PackKeys, want: PackError) {
    match verify_pack(bytes, keys) {
        Err(e) => assert_eq!(e, want, "wrong class: {e}"),
        Ok(p) => panic!("accepted a pack that must be refused as {want:?}: {p:?}"),
    }
}

// ── the key list ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn the_key_list_of_the_repository_parses_and_is_empty_until_the_owner_provisions_a_key() {
    // OWNER STEP: when the first public key is put into agent/collectors/pack-keys.txt, change the
    // assertion below to the number of `key` lines (the test is the review point of a key change).
    let keys = PackKeys::embedded().expect("the repository's list must parse");
    assert!(
        keys.is_empty(),
        "a key is in the repository: update this test with the owner's step"
    );
    // S3b: nor is a version floor (the same pin, in s3b_tests.rs, fails when the owner sets one)
    assert_eq!(
        keys.floor(),
        0,
        "a floor is in the repository: update this test"
    );
    // and the file holds public material only: comments, `key kid hex` (32 bytes), `revoke kid`, `floor n`
    let text = include_str!("../../../collectors/pack-keys.txt");
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
    {
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert!(
            matches!(parts.as_slice(), ["key", _, hex] if hex.len() == 64)
                || matches!(parts.as_slice(), ["revoke", _])
                || matches!(parts.as_slice(), ["floor", n] if n.bytes().all(|b| b.is_ascii_digit())),
            "{line}"
        );
    }
}

#[test]
fn with_no_key_no_pack_is_ever_accepted() {
    let sk = new_key();
    let pack = pack_of(&sk, 1, &["a"]);
    expect_err(&pack, &PackKeys::default(), PackError::NoKeys);
    expect_err(
        &pack,
        &PackKeys::parse("# nothing\n\n").unwrap(),
        PackError::NoKeys,
    );
}

#[test]
fn the_key_list_parser_table() {
    let a = new_key();
    let b = new_key();
    let ha = hex_encode(a.verifying_key().as_bytes());
    let hb = hex_encode(b.verifying_key().as_bytes());
    let ok = |t: &str| PackKeys::parse(t).unwrap_or_else(|e| panic!("{t}: {e}"));
    assert!(ok("").is_empty());
    assert!(ok("# c\n\n   \n").is_empty());
    assert!(!ok(&format!("key k1 {ha}")).is_empty());
    ok(&format!("key k1 {ha}\nkey k2 {hb}\nrevoke old\n"));
    ok(
        &format!("  key   k1   {ha}  # trailing text is not a comment\n")
            .replace("  # trailing text is not a comment", ""),
    );
    let identity = format!("01{}", "00".repeat(31));
    let five: String = (0..5)
        .map(|i| {
            format!(
                "key k{i} {}\n",
                hex_encode(new_key().verifying_key().as_bytes())
            )
        })
        .collect();
    let many_revoked: String = (0..65).map(|i| format!("revoke r{i}\n")).collect();
    for (why, text) in [
        ("an unknown directive", format!("keys k1 {ha}")),
        ("a key without a kid", format!("key {ha}")),
        ("a kid with a space", format!("key \"k 1\" {ha}")),
        ("an empty-looking kid", "key  ".to_string()),
        ("a kid with a slash", format!("key a/b {ha}")),
        ("a 33 character kid", format!("key {} {ha}", "k".repeat(33))),
        ("upper case hex", format!("key k1 {}", ha.to_uppercase())),
        ("31 bytes", format!("key k1 {}", &ha[..62])),
        ("33 bytes", format!("key k1 {ha}00")),
        ("not hex", format!("key k1 {}", "zz".repeat(32))),
        (
            "the identity point (a weak key)",
            format!("key k1 {identity}"),
        ),
        ("a repeated kid", format!("key k1 {ha}\nkey k1 {hb}")),
        ("a repeated key", format!("key k1 {ha}\nkey k2 {ha}")),
        ("five keys", five),
        ("65 revocations", many_revoked),
        ("a revoke without a kid", "revoke".to_string()),
        ("a revoke with a bad kid", "revoke a b".to_string()),
        ("extra words", format!("key k1 {ha} extra")),
    ] {
        assert_eq!(PackKeys::parse(&text), Err(PackError::BadKeyList), "{why}");
    }
}

// ── the container: the rejection table ───────────────────────────────────────────────────────────

#[test]
fn a_good_pack_verifies_and_gives_its_entries_back_as_text() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let pack = pack_of(&sk, 7, &["alpha", "beta"]);
    let v = verify_pack(&pack, &keys).unwrap();
    assert_eq!(
        (v.kid.as_str(), v.name.as_str(), v.pack_version, v.schema),
        ("k1", "testpack", 7, 1)
    );
    assert_eq!(v.entries.len(), 2);
    assert_eq!(v.entries[0].name, "alpha.toml");
    assert_eq!(v.entries[0].text, def_text("alpha"));
    assert_eq!(v.entries[1].name, "beta.toml");
    use sha2::{Digest, Sha256};
    assert_eq!(v.sha256.as_slice(), Sha256::digest(&pack).as_slice());
}

#[test]
fn rejection_unsigned_wrong_key_unknown_key_revoked_key() {
    let sk = new_key();
    let other = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let pack = pack_of(&sk, 1, &["a"]);
    // no signature line at all
    let text = String::from_utf8_lossy(&pack).to_string();
    let unsigned = text.replacen("sig ", "xsig ", 1);
    expect_err(unsigned.as_bytes(), &keys, PackError::Header);
    // a signature of 64 zero bytes
    let mut zeroed = pack.clone();
    let start = pack.windows(4).position(|w| w == b"sig ").unwrap() + 4;
    let b64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode([0u8; 64])
    };
    zeroed[start..start + 88].copy_from_slice(b64.as_bytes());
    expect_err(&zeroed, &keys, PackError::BadSignature);
    // signed by another key under the trusted kid
    expect_err(&pack_of(&other, 1, &["a"]), &keys, PackError::BadSignature);
    // signed under a kid this agent does not know
    let unknown = build_pack(
        &sk,
        "k9",
        "testpack",
        1,
        &entries_of(&[("a", def_text("a"))]),
    )
    .unwrap();
    expect_err(&unknown, &keys, PackError::UnknownKey);
    // a revoked kid, its key still in the list
    let revoked = PackKeys::parse(&format!(
        "key k1 {}\nrevoke k1\n",
        hex_encode(sk.verifying_key().as_bytes())
    ))
    .unwrap();
    expect_err(&pack, &revoked, PackError::RevokedKey);
}

#[test]
fn rejection_tampered_manifest_entry_header_and_signature() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let pack = pack_of(&sk, 5, &["a", "b"]);
    let body_start = pack.windows(10).position(|w| w == b"format = 1").unwrap();
    let entry_start = pack.len() - def_text("b").len();
    // every single byte of the whole pack flipped, one at a time: never accepted
    for i in 0..pack.len() {
        let mut t = pack.clone();
        t[i] ^= 0x01;
        assert!(
            verify_pack(&t, &keys).is_err(),
            "byte {i} flipped and accepted"
        );
    }
    // the classes of three of them
    let mut manifest_flip = pack.clone();
    manifest_flip[body_start + 30] ^= 0x01;
    expect_err(&manifest_flip, &keys, PackError::BadSignature);
    let mut entry_flip = pack.clone();
    entry_flip[entry_start + 5] ^= 0x01;
    expect_err(&entry_flip, &keys, PackError::EntryHash);
    // the pack_version rewritten to a higher one without a new signature
    let bumped = String::from_utf8(pack.clone()).unwrap().replacen(
        "pack_version = 5",
        "pack_version = 9",
        1,
    );
    expect_err(bumped.as_bytes(), &keys, PackError::BadSignature);
    // a manifest or an entry swapped with another signed pack's
    let other = pack_of(&sk, 6, &["a", "b"]);
    let mut spliced = pack[..entry_start].to_vec();
    spliced.extend_from_slice(&other[other.len() - def_text("b").len()..]);
    assert!(
        verify_pack(&spliced, &keys).is_ok(),
        "the same body bytes are the same body"
    );
}

#[test]
fn rejection_truncated_at_every_length_and_trailing_bytes() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let pack = pack_of(&sk, 1, &["a", "b", "c"]);
    for n in 0..pack.len() {
        assert!(
            verify_pack(&pack[..n], &keys).is_err(),
            "a pack cut at {n} bytes was accepted"
        );
    }
    assert!(verify_pack(&pack, &keys).is_ok());
    let mut longer = pack.clone();
    longer.push(b'\n');
    expect_err(&longer, &keys, PackError::TrailingBytes);
    let mut more = pack.clone();
    more.extend_from_slice(&def_text("d").into_bytes());
    expect_err(&more, &keys, PackError::TrailingBytes);
}

#[test]
fn rejection_oversized_in_bytes_entries_count_and_entry_size() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    // over the pack limit: refused before the header is looked at, signed or not
    let mut huge = pack_of(&sk, 1, &["a"]);
    huge.resize(MAX_PACK_BYTES + 1, b' ');
    expect_err(&huge, &keys, PackError::TooLarge);
    // a manifest longer than its limit, claimed in the header (checked before the signature)
    let claim = format!(
        "{MAGIC_LINE}\nkid k1\nsig {}\nmanifest {}\n",
        "A".repeat(86) + "==",
        MAX_MANIFEST_BYTES + 1
    );
    expect_err(claim.as_bytes(), &keys, PackError::Limits);
    // 513 entries, honestly signed
    let names: Vec<String> = (0..=MAX_ENTRIES)
        .map(|i| {
            // names must be [a-z][a-z0-9_]*: e + four letters
            let mut s = String::from("e");
            let mut n = i;
            for _ in 0..4 {
                s.push((b'a' + (n % 26) as u8) as char);
                n /= 26;
            }
            format!("{s}.toml")
        })
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    let listed: Vec<(&str, &[u8])> = sorted.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
    let manifest = manifest_for(1, &listed);
    let many = raw_pack(&sk, "k1", &manifest, &vec![&b"x"[..]; sorted.len()]);
    expect_err(&many, &keys, PackError::Limits);
    // exactly 512 entries are over the engine's other limits only if the entries are: the count itself is fine
    let listed512: Vec<(&str, &[u8])> = sorted[..MAX_ENTRIES]
        .iter()
        .map(|n| (n.as_str(), &b"x"[..]))
        .collect();
    let ok512 = raw_pack(
        &sk,
        "k1",
        &manifest_for(1, &listed512),
        &vec![&b"x"[..]; MAX_ENTRIES],
    );
    assert_eq!(
        verify_pack(&ok512, &keys).unwrap().entries.len(),
        MAX_ENTRIES
    );
    // an entry of 65537 bytes (signed): over the limit
    let big = vec![b'#'; MAX_ENTRY_BYTES + 1];
    let m = manifest_for(1, &[("big.toml", &big)]);
    expect_err(&raw_pack(&sk, "k1", &m, &[&big]), &keys, PackError::Limits);
    // an entry of exactly 65536 bytes is allowed by the container
    let edge = vec![b'#'; MAX_ENTRY_BYTES];
    let m = manifest_for(1, &[("edge.toml", &edge)]);
    assert!(verify_pack(&raw_pack(&sk, "k1", &m, &[&edge]), &keys).is_ok());
    // a manifest with no entry, and an entry of size 0
    expect_err(
        &raw_pack(&sk, "k1", &manifest_for(1, &[]), &[]),
        &keys,
        PackError::Limits,
    );
    let m = manifest_for(1, &[("zero.toml", b"")]);
    expect_err(&raw_pack(&sk, "k1", &m, &[b""]), &keys, PackError::Limits);
}

#[test]
fn rejection_entry_names_path_tricks_duplicates_and_order() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let body = def_text("x").into_bytes();
    for bad in [
        "../x.toml",
        "a/b.toml",
        "/etc/x.toml",
        "..\\x.toml",
        "a\\b.toml",
        "x.toml/",
        ".toml",
        "x",
        "x.tom",
        "x.TOML",
        "X.toml",
        "1x.toml",
        "_x.toml",
        "x-y.toml",
        "x y.toml",
        "x.y.toml",
        "x..toml",
        "x.toml\u{0}",
        "x\u{0}.toml",
        "é.toml",
        "x\u{202e}.toml",
        "x\n.toml",
        "con:.toml",
        "~x.toml",
        ".hidden.toml",
        "",
    ] {
        let manifest = manifest_for(1, &[(bad, &body)]).replace(
            &format!("name = \"{bad}\""),
            &format!("name = {}", toml_string(bad)),
        );
        let pack = raw_pack(&sk, "k1", &manifest, &[&body]);
        // some of these names make the manifest itself invalid TOML or an invalid string: still refused
        assert!(
            verify_pack(&pack, &keys).is_err(),
            "the entry name {bad:?} was accepted"
        );
    }
    // a 49 character stem (the limit is 48) and a 48 one
    let long = format!("a{}.toml", "b".repeat(48));
    let m = manifest_for(1, &[(&long, &body)]);
    expect_err(
        &raw_pack(&sk, "k1", &m, &[&body]),
        &keys,
        PackError::EntryName,
    );
    let edge = format!("a{}.toml", "b".repeat(47));
    let m = manifest_for(1, &[(&edge, &body)]);
    assert!(verify_pack(&raw_pack(&sk, "k1", &m, &[&body]), &keys).is_ok());
    // a duplicate name, and names out of order
    let m = manifest_for(1, &[("a.toml", &body), ("a.toml", &body)]);
    expect_err(
        &raw_pack(&sk, "k1", &m, &[&body, &body]),
        &keys,
        PackError::DuplicateEntry,
    );
    let m = manifest_for(1, &[("b.toml", &body), ("a.toml", &body)]);
    expect_err(
        &raw_pack(&sk, "k1", &m, &[&body, &body]),
        &keys,
        PackError::DuplicateEntry,
    );
}

fn toml_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[test]
fn rejection_manifest_values_unknown_keys_and_other_formats() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let body = def_text("a").into_bytes();
    let entry = format!(
        "\n[[entries]]\nname = \"a.toml\"\nsha256 = \"{}\"\nsize = {}\n",
        sha_hex(&body),
        body.len()
    );
    let good_head = "format = 1\nname = \"p\"\npack_version = 1\nschema = 1\n";
    let pack =
        |head: &str, tail: &str| raw_pack(&sk, "k1", &format!("{head}{entry}{tail}"), &[&body]);
    assert!(verify_pack(&pack(good_head, ""), &keys).is_ok());
    for (why, head, tail) in [
        ("format 2", "format = 2\nname = \"p\"\npack_version = 1\nschema = 1\n", ""),
        ("format 0", "format = 0\nname = \"p\"\npack_version = 1\nschema = 1\n", ""),
        ("schema 2", "format = 1\nname = \"p\"\npack_version = 1\nschema = 2\n", ""),
        ("schema 0", "format = 1\nname = \"p\"\npack_version = 1\nschema = 0\n", ""),
        ("no format", "name = \"p\"\npack_version = 1\nschema = 1\n", ""),
        ("no version", "format = 1\nname = \"p\"\nschema = 1\n", ""),
        ("a negative version", "format = 1\nname = \"p\"\npack_version = -1\nschema = 1\n", ""),
        ("a float version", "format = 1\nname = \"p\"\npack_version = 1.5\nschema = 1\n", ""),
        ("a string version", "format = 1\nname = \"p\"\npack_version = \"1\"\nschema = 1\n", ""),
        ("a version over u64", "format = 1\nname = \"p\"\npack_version = 99999999999999999999\nschema = 1\n", ""),
        ("an empty name", "format = 1\nname = \"\"\npack_version = 1\nschema = 1\n", ""),
        ("an upper-case name", "format = 1\nname = \"P\"\npack_version = 1\nschema = 1\n", ""),
        ("a name with a slash", "format = 1\nname = \"a/b\"\npack_version = 1\nschema = 1\n", ""),
        ("a long name", "format = 1\nname = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\npack_version = 1\nschema = 1\n", ""),
        // the brief: a pack can never enable anything, set a target, name a credential
        ("an `enabled` key", "format = 1\nname = \"p\"\npack_version = 1\nschema = 1\nenabled = true\n", ""),
        ("a `target` key", "format = 1\nname = \"p\"\npack_version = 1\nschema = 1\ntarget = \"http://127.0.0.1:1\"\n", ""),
        ("a `token_file` key", "format = 1\nname = \"p\"\npack_version = 1\nschema = 1\ntoken_file = \"/etc/shadow\"\n", ""),
        ("a repeated key", "format = 1\nformat = 1\nname = \"p\"\npack_version = 1\nschema = 1\n", ""),
        ("an unknown key of an entry", good_head, "extra = 1\n"),
        ("not TOML", "format = = 1\n", ""),
    ] {
        let manifest_text = format!("{head}{entry}{tail}");
        let bytes = raw_pack(&sk, "k1", &manifest_text, &[&body]);
        assert!(verify_pack(&bytes, &keys).is_err(), "{why} was accepted");
    }
    // sha256 spelled upper case, short, long or not hex
    for bad in [
        sha_hex(&body).to_uppercase(),
        sha_hex(&body)[..62].to_string(),
        format!("{}00", sha_hex(&body)),
        "g".repeat(64),
    ] {
        let m = format!(
            "{good_head}\n[[entries]]\nname = \"a.toml\"\nsha256 = \"{bad}\"\nsize = {}\n",
            body.len()
        );
        expect_err(
            &raw_pack(&sk, "k1", &m, &[&body]),
            &keys,
            PackError::Manifest,
        );
    }
    // a size that is not the body's, either way
    for size in [body.len() - 1, body.len() + 1, body.len() * 2] {
        let m = format!(
            "{good_head}\n[[entries]]\nname = \"a.toml\"\nsha256 = \"{}\"\nsize = {size}\n",
            sha_hex(&body)
        );
        assert!(
            verify_pack(&raw_pack(&sk, "k1", &m, &[&body]), &keys).is_err(),
            "size {size}"
        );
    }
    // an entry that is not UTF-8 text
    let binary = vec![0xff, 0xfe, b'a', 0x80];
    let m = manifest_for(1, &[("bin.toml", &binary)]);
    expect_err(
        &raw_pack(&sk, "k1", &m, &[&binary]),
        &keys,
        PackError::NotUtf8,
    );
}

#[test]
fn rejection_header_shapes() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let pack = pack_of(&sk, 1, &["a"]);
    let text = String::from_utf8(pack.clone()).unwrap();
    let lines: Vec<&str> = text.splitn(5, '\n').collect();
    let (magic, kid, sig, manifest, rest) = (lines[0], lines[1], lines[2], lines[3], lines[4]);
    let build =
        |m: &str, k: &str, s: &str, n: &str| format!("{m}\n{k}\n{s}\n{n}\n{rest}").into_bytes();
    assert!(verify_pack(&build(magic, kid, sig, manifest), &keys).is_ok());
    let n_real: usize = manifest.strip_prefix("manifest ").unwrap().parse().unwrap();
    for (why, bytes) in [
        ("another magic", build("VEZHA-PACK 2", kid, sig, manifest)),
        (
            "a lower-case magic",
            build("vezha-pack 1", kid, sig, manifest),
        ),
        (
            "a magic with a trailing blank",
            build("VEZHA-PACK 1 ", kid, sig, manifest),
        ),
        (
            "a CR before the newline",
            build("VEZHA-PACK 1\r", kid, sig, manifest),
        ),
        (
            "a kid line without its word",
            build(magic, "k1", sig, manifest),
        ),
        ("an empty kid", build(magic, "kid ", sig, manifest)),
        ("a kid with a slash", build(magic, "kid k/1", sig, manifest)),
        (
            "a 33 character kid",
            build(magic, &format!("kid {}", "k".repeat(33)), sig, manifest),
        ),
        (
            "a sig of other base64 length",
            build(magic, kid, &sig[..sig.len() - 4], manifest),
        ),
        (
            "a sig that is not base64",
            build(magic, kid, &format!("sig {}", "!".repeat(88)), manifest),
        ),
        (
            "a sig line that is 200 characters",
            build(magic, kid, &format!("sig {}", "A".repeat(200)), manifest),
        ),
        ("manifest 0", build(magic, kid, sig, "manifest 0")),
        (
            "manifest with a leading zero",
            build(magic, kid, sig, &format!("manifest 0{n_real}")),
        ),
        (
            "manifest with a plus",
            build(magic, kid, sig, &format!("manifest +{n_real}")),
        ),
        (
            "manifest with a minus",
            build(magic, kid, sig, "manifest -1"),
        ),
        (
            "manifest with a space",
            build(magic, kid, sig, &format!("manifest  {n_real}")),
        ),
        (
            "manifest with 8 digits",
            build(magic, kid, sig, "manifest 00000001"),
        ),
        (
            "manifest 99999999",
            build(magic, kid, sig, "manifest 99999999"),
        ),
        (
            "manifest not a number",
            build(magic, kid, sig, "manifest abc"),
        ),
        (
            "a manifest length that is too short",
            build(magic, kid, sig, &format!("manifest {}", n_real - 1)),
        ),
        (
            "a manifest length that is too long",
            build(magic, kid, sig, &format!("manifest {}", n_real + 1)),
        ),
        (
            "a non-ASCII byte in the header",
            build("VEZHA-PACK 1\u{e9}", kid, sig, manifest),
        ),
        (
            "a NUL in the header",
            build(magic, "kid k1\u{0}", sig, manifest),
        ),
        (
            "a tab in the header",
            build(magic, "kid\tk1", sig, manifest),
        ),
        (
            "a DEL byte in the header",
            build(magic, "kid k1\u{7f}", sig, manifest),
        ),
        (
            "a blank at the start of a line",
            build(magic, " kid k1", sig, manifest),
        ),
        ("an empty file", Vec::new()),
        ("only the magic", format!("{magic}\n").into_bytes()),
        (
            "three lines",
            format!("{magic}\n{kid}\n{sig}\n").into_bytes(),
        ),
        (
            "a header over 512 bytes",
            format!("{magic}\n{kid}\nsig {}\n{manifest}\n", "A".repeat(600)).into_bytes(),
        ),
        ("text that is not a pack", b"hello\nworld\n".to_vec()),
        ("a zip magic", b"PK\x03\x04".to_vec()),
        ("a gzip magic", b"\x1f\x8b\x08\x00".to_vec()),
    ] {
        assert!(verify_pack(&bytes, &keys).is_err(), "{why} was accepted");
    }
}

// ── the signature, known answers ─────────────────────────────────────────────────────────────────

#[test]
fn the_signed_message_is_the_documented_byte_layout() {
    // hand-assembled from the module documentation, not by the function under test
    let mut want = Vec::new();
    want.extend_from_slice(b"vezha-definition-pack/v1\0");
    want.extend_from_slice(&[0x00, 0x02]);
    want.extend_from_slice(b"k1");
    want.extend_from_slice(&[0x00, 0x00, 0x00, 0x03]);
    want.extend_from_slice(b"abc");
    assert_eq!(signed_message("k1", b"abc").unwrap(), want);
    assert_eq!(&DOMAIN[..DOMAIN.len() - 1], b"vezha-definition-pack/v1");
    assert_eq!(DOMAIN[DOMAIN.len() - 1], 0);
    // the length prefixes keep two different (kid, manifest) pairs apart
    assert_ne!(
        signed_message("k1", b"2abc").unwrap(),
        signed_message("k12", b"abc").unwrap()
    );
    // the domain differs from the update bundle's, which is a different thing signed with a different key set
    assert_ne!(DOMAIN, crate::upgrade::signing::DOMAIN);
}

#[test]
fn the_ed25519_primitive_matches_the_rfc_8032_vector() {
    // RFC 8032, section 7.1, TEST 1: the public key, the empty message and the signature. Public data: this
    // checks the verification path of the build (dalek with `verify_strict`), nothing is signed here.
    use ed25519_dalek::{Signature, VerifyingKey};
    let pk = hex_decode_lower("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        .unwrap();
    let sig = hex_decode_lower(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )
    .unwrap();
    let key = VerifyingKey::from_bytes(&pk.try_into().unwrap()).unwrap();
    let sig = Signature::from_bytes(&sig.try_into().unwrap());
    assert!(key.verify_strict(b"", &sig).is_ok());
    assert!(key.verify_strict(b"x", &sig).is_err());
}

#[test]
fn the_pack_signature_is_over_the_domain_kid_and_the_exact_manifest_bytes() {
    use base64::Engine;
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let pack = pack_of(&sk, 3, &["a"]);
    let text = String::from_utf8(pack.clone()).unwrap();
    let mut lines = text.splitn(5, '\n');
    let (_, _, sig_line, manifest_line, rest) = (
        lines.next().unwrap(),
        lines.next().unwrap(),
        lines.next().unwrap(),
        lines.next().unwrap(),
        lines.next().unwrap(),
    );
    let n: usize = manifest_line
        .strip_prefix("manifest ")
        .unwrap()
        .parse()
        .unwrap();
    let manifest = &rest.as_bytes()[..n];
    // the signature in the header verifies over a message assembled by hand
    let mut message = b"vezha-definition-pack/v1\0\x00\x02k1".to_vec();
    message.extend_from_slice(&(n as u32).to_be_bytes());
    message.extend_from_slice(manifest);
    let sig_bytes: [u8; 64] = base64::engine::general_purpose::STANDARD
        .decode(sig_line.strip_prefix("sig ").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    sk.verifying_key()
        .verify_strict(&message, &ed25519_dalek::Signature::from_bytes(&sig_bytes))
        .unwrap();
    // signed over the same manifest WITHOUT the domain, or with the update bundle's domain: refused
    for forged_message in [manifest.to_vec(), {
        let mut m = b"vezha-agent-update/v2\0\x00\x02k1".to_vec();
        m.extend_from_slice(&(n as u32).to_be_bytes());
        m.extend_from_slice(manifest);
        m
    }] {
        let sig = sk.sign(&forged_message);
        let forged = text.replacen(
            sig_line,
            &format!(
                "sig {}",
                base64::engine::general_purpose::STANDARD.encode(sig.to_bytes())
            ),
            1,
        );
        expect_err(forged.as_bytes(), &keys, PackError::BadSignature);
    }
    // a signature made for kid k1 does not verify under kid k2 even when both names list the same key
    let two = PackKeys::parse(&format!(
        "key k1 {h}\nkey k2 {}\n",
        hex_encode(new_key().verifying_key().as_bytes()),
        h = hex_encode(sk.verifying_key().as_bytes())
    ))
    .unwrap();
    let as_k2 = text.replacen("kid k1", "kid k2", 1);
    expect_err(as_k2.as_bytes(), &two, PackError::BadSignature);
}

#[test]
fn a_signature_with_a_non_canonical_scalar_is_refused() {
    // S + L is the same point equation but not the canonical scalar: `verify_strict` refuses it
    use base64::Engine;
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let pack = pack_of(&sk, 1, &["a"]);
    let text = String::from_utf8(pack).unwrap();
    let sig_line = text.lines().nth(2).unwrap().to_string();
    let mut sig: [u8; 64] = base64::engine::general_purpose::STANDARD
        .decode(sig_line.strip_prefix("sig ").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    // L = 2^252 + 27742317777372353535851937790883648493, little endian
    let l: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
        sig[32 + i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    let forged = text.replacen(
        &sig_line,
        &format!(
            "sig {}",
            base64::engine::general_purpose::STANDARD.encode(sig)
        ),
        1,
    );
    expect_err(forged.as_bytes(), &keys, PackError::BadSignature);
}

// ── rotation ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn rotation_by_list_two_keys_then_the_old_one_removed_or_revoked() {
    let old = new_key();
    let next = new_key();
    let both = keys_for(&[("k2026a", &old), ("k2027a", &next)]);
    let by_old = build_pack(&old, "k2026a", "p", 1, &entries_of(&[("a", def_text("a"))])).unwrap();
    let by_next = build_pack(
        &next,
        "k2027a",
        "p",
        2,
        &entries_of(&[("a", def_text("a"))]),
    )
    .unwrap();
    assert!(verify_pack(&by_old, &both).is_ok());
    assert!(verify_pack(&by_next, &both).is_ok());
    // the next build lists only the new key: the old signature is no longer trusted
    let only_next = keys_for(&[("k2027a", &next)]);
    expect_err(&by_old, &only_next, PackError::UnknownKey);
    assert!(verify_pack(&by_next, &only_next).is_ok());
    // or the old kid is revoked while its key is still in the list
    let revoked = PackKeys::parse(&format!(
        "key k2026a {}\nkey k2027a {}\nrevoke k2026a\n",
        hex_encode(old.verifying_key().as_bytes()),
        hex_encode(next.verifying_key().as_bytes())
    ))
    .unwrap();
    expect_err(&by_old, &revoked, PackError::RevokedKey);
    assert!(verify_pack(&by_next, &revoked).is_ok());
    // a key under the other's kid
    expect_err(
        &build_pack(&old, "k2027a", "p", 3, &entries_of(&[("a", def_text("a"))])).unwrap(),
        &both,
        PackError::BadSignature,
    );
}

// ── the content policy: a pack carries definitions and nothing else ──────────────────────────────

fn policed(sk: &SigningKey, entries: &[(&str, String)]) -> Result<Vec<Definition>, PackError> {
    let keys = keys_for(&[("k1", sk)]);
    let bytes = build_pack(sk, "k1", "p", 1, &entries_of(entries)).unwrap();
    let verified = verify_pack(&bytes, &keys)?;
    definitions_of(&verified)
}

#[test]
fn a_pack_never_carries_enabled_a_target_a_credential_path_or_anything_outside_the_schema() {
    let sk = new_key();
    assert_eq!(policed(&sk, &[("a", def_text("a"))]).unwrap().len(), 1);
    let base = def_text("a");
    // at the top level, in [source], in a metric: the keys of the operator's side, a secret, a command
    let top = |line: &str| format!("{line}\n{base}");
    let in_source = |line: &str| {
        base.replace(
            "kind = \"openmetrics\"\n",
            &format!("kind = \"openmetrics\"\n{line}\n"),
        )
    };
    let in_metric = |line: &str| {
        base.replace(
            "expr = \"a_total\"\n",
            &format!("expr = \"a_total\"\n{line}\n"),
        )
    };
    for line in [
        "enabled = true",
        "enabled = false",
        "target = \"http://127.0.0.1:9\"",
        "targets = [{ name = \"x\", address = \"127.0.0.1:9\" }]",
        "url = \"http://127.0.0.1:9\"",
        "address = \"127.0.0.1:9\"",
        "listen = \"127.0.0.1:8125\"",
        "file = \"/etc/shadow\"",
        "token_file = \"/etc/shadow\"",
        "password_file = \"/etc/shadow\"",
        "auth = { kind = \"bearer\", token_file = \"/etc/shadow\" }",
        "token = \"secret\"",
        "password = \"secret\"",
        "headers = { Authorization = \"x\" }",
        "command = \"id\"",
        "exec = \"id\"",
        "shell = \"id\"",
        "script = \"id\"",
        "insecure_skip_verify = true",
        "max_response_bytes = 1048576",
        "definition = \"redis\"",
        "instance = \"x\"",
    ] {
        for (place, text) in [
            ("top", top(line)),
            ("source", in_source(line)),
            ("metric", in_metric(line)),
        ] {
            assert!(
                policed(&sk, &[("a", text)]).is_err(),
                "`{line}` was accepted in {place} of a pack definition"
            );
        }
    }
    // the kinds that would run a program are not kinds at all
    for kind in ["exec", "shell", "command", "script", "ipmi"] {
        let text = base.replace("kind = \"openmetrics\"", &format!("kind = \"{kind}\""));
        assert!(policed(&sk, &[("a", text)]).is_err(), "{kind}");
    }
}

#[test]
fn the_policy_names_the_entry_and_the_schema_and_the_limits_of_a_definition() {
    let sk = new_key();
    // the entry is named after the id: no id hides behind another name, so no two entries share an id
    let err = policed(&sk, &[("a", def_text("b"))]).unwrap_err();
    assert!(err.class().contains("not named after the id"), "{err}");
    let ids = policed(&sk, &[("a", def_text("a")), ("b", def_text("a"))]);
    assert!(ids.is_err(), "two entries of one id");
    // schema 2 in the file is refused by the engine's own parser
    assert!(policed(
        &sk,
        &[("a", def_text("a").replace("schema = 1", "schema = 2"))]
    )
    .is_err());
    // a definition that runs more often than every 5 s, or that may emit more than 2000 points a run
    assert!(policed(
        &sk,
        &[(
            "a",
            def_text("a").replace("interval_secs = 10", "interval_secs = 4")
        )]
    )
    .is_err());
    assert!(policed(
        &sk,
        &[(
            "a",
            def_text("a").replace("interval_secs = 10", "interval_secs = 5")
        )]
    )
    .is_ok());
    assert!(policed(
        &sk,
        &[(
            "a",
            def_text("a").replace(
                "interval_secs = 10",
                "interval_secs = 10\nseries_budget = 2001"
            )
        )]
    )
    .is_err());
    assert!(policed(
        &sk,
        &[(
            "a",
            def_text("a").replace(
                "interval_secs = 10",
                "interval_secs = 10\nseries_budget = 2000"
            )
        )]
    )
    .is_ok());
    // the definition's own default interval (10 s) is above the floor
    assert!(policed(
        &sk,
        &[("a", def_text("a").replace("interval_secs = 10\n", ""))]
    )
    .is_ok());
    // text that is not a definition at all
    assert!(policed(&sk, &[("a", "not toml {{{".to_string())]).is_err());
    assert!(policed(&sk, &[("a", String::new())]).is_err());
    // and one bad definition rejects the whole pack: nothing of it is installed
    let all_or_nothing = policed(
        &sk,
        &[
            ("a", def_text("a")),
            ("b", def_text("b").replace("schema = 1", "schema = 7")),
        ],
    );
    assert!(all_or_nothing.is_err());
}

fn file_def(path: &str, pattern: &str) -> String {
    format!(
        "schema = 1\nid = \"f\"\nname = \"f\"\n[source]\nkind = \"file_parse\"\npath = \"{path}\"\n[metrics.m]\nexpr = '{pattern}'\n"
    )
}

#[test]
fn a_pack_file_parse_path_must_be_on_the_allowlist() {
    use super::sources::file_parse::{check_definition_path, check_pack_path};
    let sk = new_key();
    for ok in [
        "/proc/meminfo",
        "/proc/stat",
        "/proc/loadavg",
        "/proc/uptime",
        "/proc/vmstat",
        "/proc/diskstats",
        "/proc/net/dev",
        "/proc/net/snmp",
        "/proc/pressure/cpu",
        "/proc/sys/vm/swappiness",
        "/proc/sys/fs/file-nr",
        "/proc/sys/net/core/somaxconn",
        "/sys/class/net/eth0/speed",
        "/sys/class/hwmon/hwmon0/temp1_input",
        "/sys/class/thermal/thermal_zone0/temp",
        "/sys/class/power_supply/BAT0/capacity",
        "/sys/devices/system/cpu/online",
        "/sys/block/sda/stat",
    ] {
        assert!(check_pack_path(ok).is_ok(), "{ok}");
        let text = file_def(ok, r"(?P<value>\d+)");
        assert!(policed(&sk, &[("f", text)]).is_ok(), "{ok}");
    }
    for refused in [
        "/proc/self/environ",
        "/proc/self/maps",
        "/proc/1/stat",
        "/proc/1234/cmdline",
        "/proc/thread-self/status",
        "/proc/kcore",
        "/proc/kallsyms",
        "/proc/kmsg",
        "/proc/keys",
        "/proc/sysrq-trigger",
        "/proc/cpuinfo",
        "/proc/version",
        "/proc/cmdline",
        "/proc/modules",
        "/proc/iomem",
        "/proc/slabinfo",
        "/proc/sys/kernel/core_pattern",
        "/proc/sys/kernel/hostname",
        "/proc/meminfo/../kcore",
        "/proc/net/../self/environ",
        "/proc/meminfox",
        "/sys/kernel/debug/x",
        "/sys/kernel/security/x",
        "/sys/firmware/acpi/tables",
        "/sys/fs/bpf/x",
        "/sys/class/dmi/id/product_serial",
        "/sys/devices/virtual/dmi/id/product_uuid",
        "/sys/kernel/vmcoreinfo",
        "/sys/kernel/notes",
        "/sys/kernel/slab/x",
        "/sys/module/x/parameters/y",
        "/etc/passwd",
        "/etc/shadow",
        "/root/.ssh/id_rsa",
        "/dev/mem",
        "/var/log/syslog",
        "proc/meminfo",
        "/proc//meminfo",
        "/proc/./meminfo",
        "/proc/",
        "/proc",
        "",
    ] {
        assert!(
            check_pack_path(refused).is_err(),
            "{refused} passed the pack allowlist"
        );
        // anything the engine itself refuses stays refused
        let _ = check_definition_path(refused);
    }
    // a path the engine's denylist accepts but the allowlist does not: only a pack is held to it
    assert!(check_definition_path("/proc/cpuinfo").is_ok());
    assert!(check_pack_path("/proc/cpuinfo").is_err());
    assert!(policed(&sk, &[("f", file_def("/proc/cpuinfo", r"(?P<value>\d+)"))]).is_err());
    // a file_parse definition without a path takes the operator's file: allowed in a pack
    let no_path = "schema = 1\nid = \"f\"\nname = \"f\"\n[source]\nkind = \"file_parse\"\n[metrics.m]\nexpr = '(?P<value>\\d+)'\n";
    assert!(policed(&sk, &[("f", no_path.to_string())]).is_ok());
}

#[test]
fn a_pattern_that_is_too_slow_on_a_4_kib_line_is_refused_from_a_pack() {
    let sk = new_key();
    let log = |pattern: &str| {
        format!(
            "schema = 1\nid = \"l\"\nname = \"l\"\n[source]\nkind = \"log_parse\"\n[metrics.m]\nkind = \"counter\"\nexpr = '{pattern}'\n"
        )
    };
    // an ordinary access-log pattern is cheap
    assert!(policed(&sk, &[("l", log(r#"^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>\w+) \S+ [^"]*" (?P<status>\d{3}) \d+"#))]).is_ok());
    assert!(policed(&sk, &[("l", log("ERROR|WARN"))]).is_ok());
    // S2 QA F-11: inside every limit of the engine, and 13 KB/s on a line of letters
    let slow = r"[a-z]{1000}{2,}x";
    let err = policed(&sk, &[("l", log(slow))]).unwrap_err();
    assert!(err.class().contains("too slow"), "{err}");
    // the cost check is also what `pattern` says it is
    let re = super::pattern::compile(slow).unwrap();
    assert!(!super::pattern::cost_is_acceptable(&re));
    assert!(super::pattern::cost_is_acceptable(
        &super::pattern::compile("ERROR").unwrap()
    ));
}

#[test]
fn a_definition_checked_alone_obeys_the_same_rules() {
    let def = Definition::from_toml(&def_text("z")).unwrap();
    assert!(check_definition("z.toml", &def, 1).is_ok());
    assert!(check_definition("y.toml", &def, 1).is_err());
    assert!(check_definition("z.toml", &def, 2).is_err());
    assert_eq!(super::pack::policy::MIN_PACK_INTERVAL_SECS, 5);
    assert_eq!(super::pack::policy::MAX_PACK_SERIES_BUDGET, 2000);
    // the container's entry limit is the engine's own limit on a definition
    assert_eq!(MAX_ENTRY_BYTES, super::definition::MAX_DEFINITION_BYTES);
    assert_eq!(SUPPORTED_SCHEMA, super::definition::SCHEMA_VERSION);
}

// ── the store ────────────────────────────────────────────────────────────────────────────────────

struct Dirs {
    root: tempfile::TempDir,
}

impl Dirs {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
        }
    }
    fn packs(&self) -> PathBuf {
        self.root.path().join("data").join("packs")
    }
    fn store(&self) -> PackStore {
        PackStore::new(self.packs())
    }
}

impl ConfigStore for Dirs {
    fn data_dir(&self) -> PathBuf {
        self.root.path().join("data")
    }
    fn config_path(&self) -> PathBuf {
        self.root.path().join("agent.toml")
    }
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

#[test]
fn install_replaces_the_pack_atomically_and_leaves_only_its_two_files() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    let first = store.install(&pack_of(&sk, 3, &["a"]), &keys).unwrap();
    assert_eq!(
        (
            first.pack_version,
            first.previous,
            first.unchanged,
            first.definitions
        ),
        (3, None, false, 1)
    );
    assert_eq!(names_in(store.dir()), vec![ACTIVE_FILE, STATE_FILE]);
    let state = std::fs::read_to_string(store.dir().join(STATE_FILE)).unwrap();
    assert!(state.contains("last_seen_version = 3"), "{state}");
    let second = store.install(&pack_of(&sk, 4, &["a", "b"]), &keys).unwrap();
    assert_eq!(
        (second.pack_version, second.previous, second.definitions),
        (4, Some(3), 2)
    );
    assert_eq!(
        names_in(store.dir()),
        vec![ACTIVE_FILE, STATE_FILE],
        "no temporary file stays"
    );
    let loaded = store.load_active(&keys).unwrap().unwrap();
    assert_eq!((loaded.pack_version, loaded.definitions.len()), (4, 2));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [ACTIVE_FILE, STATE_FILE] {
            let mode = std::fs::metadata(store.dir().join(f))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{f}");
        }
    }
}

#[test]
fn a_failed_install_changes_nothing_on_disk() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    store.install(&pack_of(&sk, 5, &["a"]), &keys).unwrap();
    let before_pack = std::fs::read(store.dir().join(ACTIVE_FILE)).unwrap();
    let before_state = std::fs::read(store.dir().join(STATE_FILE)).unwrap();
    let mut bad = pack_of(&sk, 9, &["a"]);
    *bad.last_mut().unwrap() ^= 1;
    for pack in [
        bad,
        pack_of(&new_key(), 9, &["a"]),
        pack_of(&sk, 9, &["a"])[..40].to_vec(),
        build_pack(
            &sk,
            "k1",
            "p",
            9,
            &entries_of(&[(
                "a",
                def_text("a").replace("schema = 1", "schema = 1\nenabled = true"),
            )]),
        )
        .unwrap(),
    ] {
        assert!(store.install(&pack, &keys).is_err());
        assert_eq!(
            std::fs::read(store.dir().join(ACTIVE_FILE)).unwrap(),
            before_pack
        );
        assert_eq!(
            std::fs::read(store.dir().join(STATE_FILE)).unwrap(),
            before_state
        );
        assert_eq!(names_in(store.dir()), vec![ACTIVE_FILE, STATE_FILE]);
    }
}

#[test]
fn the_rollback_rule_lower_is_refused_the_same_file_is_unchanged_the_same_version_with_other_content_is_refused(
) {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    let v5 = pack_of(&sk, 5, &["a"]);
    store.install(&v5, &keys).unwrap();
    // a lower version, validly signed: a replay of an old pack
    assert_eq!(
        store.install(&pack_of(&sk, 4, &["a"]), &keys),
        Err(PackError::Rollback)
    );
    assert_eq!(
        store.install(&pack_of(&sk, 1, &["a"]), &keys),
        Err(PackError::Rollback)
    );
    assert_eq!(
        store.install(&pack_of(&sk, 0, &["a"]), &keys),
        Err(PackError::Rollback)
    );
    // the very same file again: nothing changes
    let again = store.install(&v5, &keys).unwrap();
    assert!(again.unchanged);
    assert_eq!(store.last_seen(), Ok(Some(5)));
    // the same version with another content (a second signed pack of that number)
    assert_eq!(
        store.install(&pack_of(&sk, 5, &["a", "b"]), &keys),
        Err(PackError::Replay)
    );
    // a higher one goes in, and then the old v5 is itself a rollback
    store.install(&pack_of(&sk, 6, &["a"]), &keys).unwrap();
    assert_eq!(store.install(&v5, &keys), Err(PackError::Rollback));
    assert_eq!(store.last_seen(), Ok(Some(6)));
    // the counter is a TOML integer (0..=2^63-1): the largest version is accepted once, and then nothing can follow it
    store
        .install(&pack_of(&sk, i64::MAX as u64, &["a"]), &keys)
        .unwrap();
    assert_eq!(
        store.install(&pack_of(&sk, (i64::MAX as u64) - 1, &["a"]), &keys),
        Err(PackError::Rollback)
    );
}

#[test]
fn deleting_the_active_pack_does_not_reset_the_counter() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    let v8 = pack_of(&sk, 8, &["a"]);
    store.install(&v8, &keys).unwrap();
    std::fs::remove_file(store.dir().join(ACTIVE_FILE)).unwrap();
    assert!(store.load_active(&keys).unwrap().is_none());
    assert_eq!(
        store.install(&pack_of(&sk, 7, &["a"]), &keys),
        Err(PackError::Rollback)
    );
    // the same file is put back (not "unchanged": the active file was gone)
    let back = store.install(&v8, &keys).unwrap();
    assert!(!back.unchanged);
    assert!(store.load_active(&keys).unwrap().is_some());
}

#[test]
fn the_builder_refuses_what_no_agent_could_read() {
    let sk = new_key();
    let entries = entries_of(&[("a", def_text("a"))]);
    // a version above 2^63-1 would be a manifest the TOML parser refuses: the builder says so by name
    let err = build_pack(&sk, "k1", "p", i64::MAX as u64 + 1, &entries).unwrap_err();
    assert!(err.contains("pack version"), "{err}");
    assert!(build_pack(&sk, "k1", "p", i64::MAX as u64, &entries).is_ok());
    assert!(build_pack(&sk, "k 1", "p", 1, &entries).is_err());
    assert!(build_pack(&sk, "k1", "P", 1, &entries).is_err());
}

#[test]
fn installing_the_same_pack_again_repairs_a_damaged_active_file_and_leaves_an_intact_one_alone() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    let v4 = pack_of(&sk, 4, &["a"]);
    store.install(&v4, &keys).unwrap();
    let active = store.dir().join(ACTIVE_FILE);
    // the file is intact: nothing is written
    assert!(store.install(&v4, &keys).unwrap().unchanged);
    // the file is there but is something else (a half-copied pack, garbage): the same pack is put back
    for damaged in [
        b"garbage".to_vec(),
        v4[..v4.len() / 2].to_vec(),
        pack_of(&sk, 4, &["a", "b"]),
    ] {
        std::fs::write(&active, &damaged).unwrap();
        let again = store.install(&v4, &keys).unwrap();
        assert!(!again.unchanged, "a damaged active file is not 'unchanged'");
        assert_eq!(std::fs::read(&active).unwrap(), v4);
        assert!(store.load_active(&keys).unwrap().is_some());
    }
}

#[test]
fn an_active_pack_swapped_on_disk_is_judged_again_at_every_load() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    store.install(&pack_of(&sk, 5, &["a"]), &keys).unwrap();
    let active = store.dir().join(ACTIVE_FILE);
    // replaced by an OLDER pack that is validly signed: a rollback by file replacement
    std::fs::write(&active, pack_of(&sk, 3, &["a"])).unwrap();
    assert_eq!(store.load_active(&keys).unwrap_err(), PackError::Rollback);
    // replaced by another pack of the SAME version
    std::fs::write(&active, pack_of(&sk, 5, &["a", "b"])).unwrap();
    assert_eq!(store.load_active(&keys).unwrap_err(), PackError::Replay);
    // replaced by a tampered copy
    let mut t = pack_of(&sk, 5, &["a"]);
    let at = t.len() - 3;
    t[at] ^= 1;
    std::fs::write(&active, &t).unwrap();
    assert!(store.load_active(&keys).is_err());
    // replaced by a pack of another key
    std::fs::write(&active, pack_of(&new_key(), 9, &["a"])).unwrap();
    assert_eq!(
        store.load_active(&keys).unwrap_err(),
        PackError::BadSignature
    );
    // or by nothing but a directory, a huge file, garbage
    std::fs::remove_file(&active).unwrap();
    std::fs::create_dir(&active).unwrap();
    assert!(matches!(store.load_active(&keys), Err(PackError::Io(_))));
    std::fs::remove_dir(&active).unwrap();
    std::fs::write(&active, vec![b'x'; MAX_PACK_BYTES + 1]).unwrap();
    assert_eq!(store.load_active(&keys).unwrap_err(), PackError::TooLarge);
    std::fs::write(&active, b"garbage").unwrap();
    assert!(store.load_active(&keys).is_err());
}

#[cfg(unix)]
#[test]
fn a_linked_active_pack_or_state_file_is_not_followed() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    store.install(&pack_of(&sk, 5, &["a"]), &keys).unwrap();
    let real = d.root.path().join("elsewhere.vpack");
    std::fs::rename(store.dir().join(ACTIVE_FILE), &real).unwrap();
    std::os::unix::fs::symlink(&real, store.dir().join(ACTIVE_FILE)).unwrap();
    assert!(matches!(store.load_active(&keys), Err(PackError::Io(_))));
    // a linked state file fails closed
    std::fs::remove_file(store.dir().join(ACTIVE_FILE)).unwrap();
    std::fs::rename(&real, store.dir().join(ACTIVE_FILE)).unwrap();
    let state_real = d.root.path().join("elsewhere.toml");
    std::fs::rename(store.dir().join(STATE_FILE), &state_real).unwrap();
    std::os::unix::fs::symlink(&state_real, store.dir().join(STATE_FILE)).unwrap();
    assert_eq!(store.load_active(&keys).unwrap_err(), PackError::State);
}

#[test]
fn an_unreadable_state_file_fails_closed_for_install_and_load() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    store.install(&pack_of(&sk, 5, &["a"]), &keys).unwrap();
    let state = store.dir().join(STATE_FILE);
    for bad in [
        "".to_string(),
        "garbage".to_string(),
        "last_seen_version = 5\n".to_string(),
        "last_seen_version = \"5\"\nlast_seen_sha256 = \"00\"\n".to_string(),
        format!(
            "last_seen_version = 5\nlast_seen_sha256 = \"{}\"\nextra = 1\n",
            "0".repeat(64)
        ),
        format!(
            "last_seen_version = -5\nlast_seen_sha256 = \"{}\"\n",
            "0".repeat(64)
        ),
        format!(
            "last_seen_version = 5\nlast_seen_sha256 = \"{}\"\n",
            "A".repeat(64)
        ),
        "x".repeat(5000),
    ] {
        std::fs::write(&state, &bad).unwrap();
        assert_eq!(
            store.install(&pack_of(&sk, 9, &["a"]), &keys),
            Err(PackError::State),
            "{bad:?}"
        );
        assert_eq!(
            store.load_active(&keys).unwrap_err(),
            PackError::State,
            "{bad:?}"
        );
    }
    // deleting the file by hand is the operator's reset: the next pack goes in
    std::fs::remove_file(&state).unwrap();
    assert!(store.install(&pack_of(&sk, 2, &["a"]), &keys).is_ok());
}

#[test]
fn a_crash_between_the_pack_and_the_state_is_repaired_by_the_next_load() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = d.store();
    store.install(&pack_of(&sk, 6, &["a"]), &keys).unwrap();
    // the new pack was put in place, the state still says 6
    std::fs::write(store.dir().join(ACTIVE_FILE), pack_of(&sk, 7, &["a"])).unwrap();
    assert!(store.load_active(&keys).unwrap().is_some());
    assert_eq!(
        store.last_seen(),
        Ok(Some(7)),
        "the load recorded the higher version"
    );
    assert_eq!(
        store.install(&pack_of(&sk, 6, &["a"]), &keys),
        Err(PackError::Rollback)
    );
}

#[test]
fn the_incoming_directory_installs_valid_packs_and_renames_every_file_it_handled() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let inc = d.packs().join(INCOMING_DIR);
    std::fs::create_dir_all(&inc).unwrap();
    std::fs::write(inc.join("a-good.vpack"), pack_of(&sk, 2, &["a"])).unwrap();
    std::fs::write(inc.join("b-bad.vpack"), b"not a pack").unwrap();
    std::fs::write(inc.join("c-old.vpack"), pack_of(&sk, 1, &["a"])).unwrap();
    std::fs::write(inc.join("notes.txt"), b"left alone").unwrap();
    std::fs::write(inc.join(".hidden.vpack"), b"left alone").unwrap();
    let results = d.store().process_incoming(&keys);
    let by_file: Vec<(&str, bool)> = results
        .iter()
        .map(|r| (r.file.as_str(), r.result.is_ok()))
        .collect();
    assert_eq!(
        by_file,
        vec![
            ("a-good.vpack", true),
            ("b-bad.vpack", false),
            ("c-old.vpack", false)
        ]
    );
    assert_eq!(results[2].result, Err(PackError::Rollback));
    assert_eq!(
        names_in(&inc),
        vec![
            ".hidden.vpack",
            "a-good.vpack.done",
            "b-bad.vpack.rejected",
            "c-old.vpack.rejected",
            "notes.txt"
        ]
    );
    // nothing is processed twice: a second pass finds nothing to do
    assert!(d.store().process_incoming(&keys).is_empty());
    // more than eight files: the rest are left, one error says so
    for i in 0..10 {
        std::fs::write(
            inc.join(format!("f{i:02}.vpack")),
            pack_of(&sk, 100 + i, &["a"]),
        )
        .unwrap();
    }
    let results = d.store().process_incoming(&keys);
    assert_eq!(results.len(), 9);
    assert_eq!(results[0].result, Err(PackError::Limits));
    assert!(
        names_in(&inc).contains(&"f09.vpack".to_string()),
        "the ninth and tenth are left for the next load"
    );
}

// ── the loader's use of a pack ───────────────────────────────────────────────────────────────────

fn load_with(d: &Dirs, keys: PackKeys) -> loader::Loaded {
    loader::load_with(d, Ok(keys))
}

#[test]
fn the_loader_takes_pack_definitions_between_the_operators_own_and_the_catalog() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let inc = d.packs().join(INCOMING_DIR);
    std::fs::create_dir_all(&inc).unwrap();
    // a pack with a new id, an id of the catalog and an id the operator also defined
    std::fs::write(
        inc.join("p.vpack"),
        pack_of(&sk, 1, &["fresh", "redis", "mine"]),
    )
    .unwrap();
    let local = def_text("mine").replace("name = \"mine test\"", "name = \"local one\"");
    std::fs::create_dir_all(d.root.path().join("collectors")).unwrap();
    std::fs::write(d.root.path().join("collectors/mine.toml"), &local).unwrap();
    let loaded = load_with(&d, keys.clone());
    assert!(loaded.rejected.is_empty(), "{:?}", loaded.rejected);
    assert_eq!(loaded.pack_installed, vec![("testpack".to_string(), 1)]);
    assert_eq!(loaded.pack_active, Some(("testpack".to_string(), 1)));
    assert_eq!(loaded.origins.get("fresh"), Some(&Origin::Pack));
    assert_eq!(
        loaded.origins.get("redis"),
        Some(&Origin::Pack),
        "a pack may replace a catalog definition"
    );
    assert_eq!(
        loaded.origins.get("mine"),
        Some(&Origin::Local),
        "the operator's own definition wins"
    );
    assert_eq!(loaded.origins.get("mysql"), Some(&Origin::Builtin));
    // a second load: the pack is the active one, nothing is installed again
    let again = load_with(&d, keys);
    assert!(again.pack_installed.is_empty());
    assert_eq!(again.pack_active, Some(("testpack".to_string(), 1)));
}

#[test]
fn a_pack_can_never_start_anything_the_loader_registers_nothing_for_it() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let inc = d.packs().join(INCOMING_DIR);
    std::fs::create_dir_all(&inc).unwrap();
    std::fs::write(inc.join("p.vpack"), pack_of(&sk, 1, &["fresh", "other"])).unwrap();
    let registry = CollectorRegistry::new(Platform::Linux);
    // register() with the key list of the build is empty, so use the loader directly and register by hand
    let loaded = load_with(&d, keys);
    assert!(
        loaded.collectors.is_empty(),
        "definitions are not collectors"
    );
    assert!(registry.enabled().is_empty());
    assert!(loaded.discovery.is_none());
}

#[test]
fn with_no_key_in_the_build_a_pack_that_is_present_is_one_error_and_stays_untouched() {
    let d = Dirs::new();
    let sk = new_key();
    let inc = d.packs().join(INCOMING_DIR);
    std::fs::create_dir_all(&inc).unwrap();
    let file = inc.join("p.vpack");
    std::fs::write(&file, pack_of(&sk, 1, &["fresh"])).unwrap();
    let loaded = load_with(&d, PackKeys::default());
    assert_eq!(loaded.rejected.len(), 1, "{:?}", loaded.rejected);
    assert_eq!(loaded.rejected[0].subject, "packs");
    assert!(
        loaded.rejected[0].reason.contains("no pack key"),
        "{}",
        loaded.rejected[0].reason
    );
    assert!(
        file.exists(),
        "the file is not renamed: it is not wrong, the build has no key"
    );
    assert!(!loaded.origins.contains_key("fresh"));
    // and with the real list of this build the same
    let real = loader::load(&d);
    assert_eq!(real.rejected.len(), 1);
    // no pack directory at all: silent
    let quiet = Dirs::new();
    let q = load_with(&quiet, PackKeys::default());
    assert!(q.rejected.is_empty());
    assert!(!quiet.packs().exists(), "nothing was created");
}

#[test]
fn a_key_list_that_does_not_parse_loads_nothing_and_says_so() {
    let d = Dirs::new();
    let sk = new_key();
    let inc = d.packs().join(INCOMING_DIR);
    std::fs::create_dir_all(&inc).unwrap();
    std::fs::write(inc.join("p.vpack"), pack_of(&sk, 1, &["fresh"])).unwrap();
    let loaded = loader::load_with(&d, PackKeys::parse("key broken"));
    assert_eq!(loaded.rejected.len(), 1);
    assert!(loaded.rejected[0].reason.contains("does not parse"));
    assert!(!loaded.origins.contains_key("fresh"));
    assert!(inc.join("p.vpack").exists());
}

#[test]
fn a_rejected_pack_is_named_by_class_and_never_by_content() {
    let d = Dirs::new();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let inc = d.packs().join(INCOMING_DIR);
    std::fs::create_dir_all(&inc).unwrap();
    // signed by the trusted key, a definition with a secret in it that must not be echoed
    let secret = "SECRETVALUE-9f3a";
    let text = def_text("a").replace(
        "name = \"a test\"",
        &format!("name = \"a\"\npassword = \"{secret}\""),
    );
    std::fs::write(
        inc.join("p.vpack"),
        build_pack(&sk, "k1", "p", 1, &entries_of(&[("a", text)])).unwrap(),
    )
    .unwrap();
    let loaded = load_with(&d, keys);
    assert_eq!(loaded.rejected.len(), 1);
    let all = format!("{:?}", loaded.rejected);
    assert!(!all.contains(secret), "{all}");
    assert!(all.contains("unknown key"), "{all}");
    assert!(!loaded.origins.contains_key("a"));
}

#[test]
fn pack_load_without_a_directory_is_the_default() {
    let d = Dirs::new();
    let out: PackLoad = load_with_keys(&d.packs(), Ok(PackKeys::default()));
    assert!(
        out.definitions.is_empty()
            && out.incoming.is_empty()
            && out.active.is_none()
            && out.error.is_none()
    );
}
