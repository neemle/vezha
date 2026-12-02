//! Fuzzing the pack reader (VEZHA-208 S3): seeded generators (a failure repeats), thousands of inputs per
//! run (`PACK_FUZZ_CASES=20000` raises every generator to 20 000). The properties:
//!
//! 1. nothing panics, whatever the bytes;
//! 2. NOTHING IS ACCEPTED UNSIGNED: a pack that verifies is byte for byte one the trusted key signed (a
//!    mutation of a signed pack, a pack of another key, random bytes, a pack with a hash list that was not
//!    signed, are all refused);
//! 3. what the reader does accept satisfies its own contract (entry names valid, sorted and unique, sizes
//!    within the limits, the entries exactly fill the file);
//! 4. a definition that comes out of a signed pack never carries a key outside the definition schema, so
//!    never `enabled`, a target or a credential path.

use super::definition::Definition;
use super::pack::format::*;
use super::pack::policy::definitions_of;
use super::pack_tests::{def_text, entries_of, keys_for, new_key, pack_of, raw_pack};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn cases(default: usize) -> usize {
    std::env::var("PACK_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// What the reader promises about a pack it accepted.
fn assert_contract(p: &VerifiedPack, file_len: usize) {
    assert!(!p.entries.is_empty() && p.entries.len() <= MAX_ENTRIES);
    assert!(
        p.entries.windows(2).all(|w| w[0].name < w[1].name),
        "sorted and unique"
    );
    let mut total = 0usize;
    for e in &p.entries {
        assert!(entry_name_ok(&e.name), "{:?}", e.name);
        assert!(!e.text.is_empty() && e.text.len() <= MAX_ENTRY_BYTES);
        total += e.text.len();
    }
    assert!(total < file_len);
    assert_eq!(p.schema, SUPPORTED_SCHEMA);
    assert!(kid_ok(&p.kid));
}

#[test]
fn random_bytes_and_random_headers_are_never_accepted_and_never_panic() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let mut rng = Rng(0x5eed_0001);
    let template = pack_of(&sk, 1, &["a"]);
    let mut shapes = 0usize;
    for i in 0..cases(3000) {
        let bytes: Vec<u8> = match i % 6 {
            // pure noise of every length
            0 => {
                let n = rng.below(2000);
                rng.bytes(n)
            }
            // a plausible header and noise behind it
            1 => {
                let mut v = format!(
                    "{MAGIC_LINE}\nkid k1\nsig {}\nmanifest {}\n",
                    "A".repeat(86) + "==",
                    rng.below(200_000)
                )
                .into_bytes();
                let n = rng.below(500);
                v.extend(rng.bytes(n));
                v
            }
            // the template with a random header line replaced by noise
            2 => {
                let text = String::from_utf8(template.clone()).unwrap();
                let mut lines: Vec<String> = text.splitn(5, '\n').map(str::to_string).collect();
                let k = rng.below(4);
                let n = rng.below(120);
                lines[k] = String::from_utf8_lossy(&rng.bytes(n)).to_string();
                lines.join("\n").into_bytes()
            }
            // header numbers at their edges
            3 => {
                let n = *rng.pick(&[
                    "0",
                    "1",
                    "7",
                    "128",
                    "131072",
                    "131073",
                    "4294967295",
                    "4294967296",
                    "-1",
                    "+1",
                    "1e3",
                    "0x10",
                    "٣",
                    " 5",
                    "5 ",
                    "",
                    "99999999999999999999",
                ]);
                format!(
                    "{MAGIC_LINE}\nkid k1\nsig {}\nmanifest {n}\n{}",
                    "A".repeat(86) + "==",
                    "x".repeat(rng.below(300))
                )
                .into_bytes()
            }
            // kids and signatures at their edges
            4 => {
                let long_kid = "k".repeat(33);
                let kid = *rng.pick(&[
                    "k1",
                    "",
                    " ",
                    "k 1",
                    "k/1",
                    "k1\r",
                    "K1",
                    "k1\u{0}",
                    "\u{e9}",
                    "k2",
                    long_kid.as_str(),
                ]);
                let sigs: Vec<String> = [0usize, 1, 88, 86, 87, 89]
                    .iter()
                    .map(|n| "A".repeat(*n))
                    .chain(["!".repeat(88)])
                    .collect();
                let sig = rng.pick(&sigs).clone();
                format!("{MAGIC_LINE}\nkid {kid}\nsig {sig}\nmanifest 10\n0123456789").into_bytes()
            }
            // the template extended or cut at random
            _ => {
                let mut v = template.clone();
                if rng.below(2) == 0 {
                    v.truncate(rng.below(template.len() + 1));
                } else {
                    let n = rng.below(64);
                    v.extend(rng.bytes(n));
                }
                v
            }
        };
        let result = verify_pack(&bytes, &keys);
        if let Ok(p) = &result {
            // the only inputs that may pass are the untouched template (shape 5 with a no-op)
            assert_eq!(
                bytes, template,
                "an input that is not the signed pack was accepted"
            );
            assert_contract(p, bytes.len());
            shapes += 1;
        }
    }
    assert!(shapes <= cases(3000));
}

#[test]
fn every_mutation_of_a_signed_pack_is_refused() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let originals = [
        pack_of(&sk, 1, &["a"]),
        pack_of(&sk, 9, &["a", "bb", "ccc"]),
        pack_of(&sk, 3, &["x_y"]),
    ];
    let mut rng = Rng(0x5eed_0002);
    for i in 0..cases(2000) {
        let original = rng.pick(&originals).clone();
        let mut v = original.clone();
        match rng.below(7) {
            0 => {
                let at = rng.below(v.len());
                v[at] ^= 1 << rng.below(8);
            }
            1 => {
                let at = rng.below(v.len());
                v[at] = rng.next() as u8;
            }
            2 => {
                let at = rng.below(v.len());
                v.remove(at);
            }
            3 => {
                let at = rng.below(v.len() + 1);
                v.insert(at, rng.next() as u8);
            }
            4 => {
                let a = rng.below(v.len());
                let b = a + rng.below(v.len() - a);
                let chunk = v[a..b].to_vec();
                let at = rng.below(v.len() + 1);
                for (k, byte) in chunk.into_iter().enumerate() {
                    v.insert(at + k, byte);
                }
            }
            5 => {
                let a = rng.below(v.len());
                let b = a + rng.below(v.len() - a);
                v.drain(a..b);
            }
            _ => {
                // swap two bytes
                let a = rng.below(v.len());
                let b = rng.below(v.len());
                v.swap(a, b);
            }
        }
        match verify_pack(&v, &keys) {
            Ok(p) => {
                // a mutation that changed nothing (a swap of equal bytes, a no-op drain)
                assert_eq!(v, original, "case {i}: a changed pack was accepted");
                assert_contract(&p, v.len());
            }
            Err(_) => assert_ne!(v, original, "case {i}: the signed pack was refused"),
        }
    }
}

#[test]
fn a_pack_of_another_key_is_never_accepted_whatever_it_holds() {
    let trusted = new_key();
    let keys = keys_for(&[("k1", &trusted)]);
    let mut rng = Rng(0x5eed_0003);
    let impostors: Vec<_> = (0..4).map(|_| new_key()).collect();
    for _ in 0..cases(1000) {
        let sk = rng.pick(&impostors);
        let n = 1 + rng.below(5);
        let ids: Vec<String> = (0..n).map(|i| format!("d{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let pack = pack_of(sk, rng.next() >> 1, &refs);
        assert_eq!(verify_pack(&pack, &keys), Err(PackError::BadSignature));
    }
}

/// A random manifest, SIGNED by the trusted key, so that the signature passes and the manifest parser, the
/// limits and the entry cutting are what is exercised.
#[test]
fn random_signed_manifests_never_panic_and_what_passes_keeps_the_contract() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let mut rng = Rng(0x5eed_0004);
    let names = [
        "a.toml",
        "b.toml",
        "z9.toml",
        "a.toml",
        "x y.toml",
        "../a.toml",
        "A.toml",
        ".toml",
        "é.toml",
        "m_1.toml",
        "a/b.toml",
        "aa.toml",
    ];
    let mut accepted = 0usize;
    for _ in 0..cases(1500) {
        let count = rng.below(6);
        let mut manifest = String::new();
        if rng.below(10) > 0 {
            manifest.push_str(&format!(
                "format = {}\nname = \"p\"\npack_version = {}\nschema = {}\n",
                if rng.below(8) == 0 { 2 } else { 1 },
                rng.next() >> 2,
                if rng.below(8) == 0 { 3 } else { 1 }
            ));
        } else {
            manifest.push_str(String::from_utf8_lossy(&rng.bytes(40)).as_ref());
        }
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        for _ in 0..count {
            let name = *rng.pick(&names);
            let noise_len = 1 + rng.below(30);
            let body = if rng.below(4) == 0 {
                rng.bytes(noise_len)
            } else {
                def_text("q").into_bytes()
            };
            let hash = if rng.below(6) == 0 {
                "0".repeat(64)
            } else {
                use sha2::{Digest, Sha256};
                hex_encode(&Sha256::digest(&body))
            };
            let size = if rng.below(6) == 0 {
                body.len() + rng.below(3)
            } else {
                body.len()
            };
            manifest.push_str(&format!(
                "\n[[entries]]\nname = \"{name}\"\nsha256 = \"{hash}\"\nsize = {size}\n"
            ));
            bodies.push(body);
        }
        let refs: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
        let mut pack = raw_pack(&sk, "k1", &manifest, &refs);
        if rng.below(5) == 0 {
            let extra = rng.below(8);
            pack.extend(rng.bytes(extra));
        }
        if let Ok(p) = verify_pack(&pack, &keys) {
            assert_contract(&p, pack.len());
            accepted += 1;
        }
    }
    // the generator is not so hostile that nothing is ever valid (it would test nothing past the header)
    assert!(
        accepted > 0,
        "no generated pack was ever valid: the generator is broken"
    );
}

#[test]
fn the_key_list_and_header_parsers_survive_noise() {
    let mut rng = Rng(0x5eed_0005);
    let (a64, z64, f64s) = ("a".repeat(64), "0".repeat(64), "f".repeat(64));
    let words = [
        "key",
        "revoke",
        "k1",
        "k2",
        "#",
        "\n",
        "  ",
        "\t",
        "0",
        "f",
        "zz",
        "\u{0}",
        "\u{e9}",
        "key k1",
        a64.as_str(),
        z64.as_str(),
        f64s.as_str(),
    ];
    for _ in 0..cases(3000) {
        let n = rng.below(12);
        let text: String = (0..n)
            .map(|_| format!("{} ", rng.pick(&words)))
            .collect::<Vec<_>>()
            .join(if rng.below(2) == 0 { "\n" } else { " " });
        // never panics; if it parses, every key in it is a real curve point and non-weak (parse's own contract)
        let _ = PackKeys::parse(&text);
    }
    // raw noise of every length as a key list
    for _ in 0..cases(1000) {
        let n = rng.below(300);
        let text = String::from_utf8_lossy(&rng.bytes(n)).to_string();
        let _ = PackKeys::parse(&text);
    }
}

/// The set of keys a definition of the schema may have at its top level.
const TOP_KEYS: [&str; 12] = [
    "schema",
    "id",
    "name",
    "category",
    "platforms",
    "interval_secs",
    "timeout_secs",
    "series_budget",
    "source",
    "metrics",
    "hints",
    "discovery",
];

#[test]
fn mutated_definitions_in_a_signed_pack_never_carry_a_key_outside_the_schema() {
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let mut rng = Rng(0x5eed_0006);
    let seeds: Vec<String> = super::catalog::BUILTIN
        .iter()
        .map(|(_, t)| (*t).to_string())
        .collect();
    let tokens = [
        "enabled = true\n",
        "target = \"http://127.0.0.1:1\"\n",
        "token_file = \"/etc/shadow\"\n",
        "exec = \"id\"\n",
        "\n[auth]\nx = 1\n",
        "kind = \"exec\"",
        "\"/proc/self/environ\"",
        "command",
        "enabled",
    ];
    let mut accepted = 0usize;
    for _ in 0..cases(1500) {
        let seed_text = rng.pick(&seeds).clone();
        let id = seed_text
            .lines()
            .find_map(|l| l.strip_prefix("id = \"").and_then(|r| r.split('"').next()))
            .unwrap()
            .to_string();
        let mut bytes = seed_text.into_bytes();
        for _ in 0..1 + rng.below(3) {
            // (found by the 20 000-case run: a truncation to one byte and a removal leave nothing to mutate)
            if bytes.is_empty() {
                break;
            }
            match rng.below(5) {
                0 => {
                    let at = rng.below(bytes.len());
                    bytes[at] ^= 1 << rng.below(8);
                }
                1 => {
                    let at = rng.below(bytes.len() + 1);
                    let t = rng.pick(&tokens).as_bytes().to_vec();
                    for (k, b) in t.into_iter().enumerate() {
                        bytes.insert(at + k, b);
                    }
                }
                2 => {
                    let at = rng.below(bytes.len());
                    bytes.remove(at);
                }
                3 => {
                    let a = rng.below(bytes.len());
                    let b = (a + rng.below(40)).min(bytes.len());
                    bytes.drain(a..b);
                }
                _ => {
                    let n = rng.below(bytes.len());
                    bytes.truncate(n.max(1));
                }
            }
        }
        if bytes.is_empty() || bytes.len() > MAX_ENTRY_BYTES {
            continue;
        }
        let entries = vec![(format!("{id}.toml"), bytes)];
        let Ok(pack) = build_pack(&sk, "k1", "p", 1, &entries) else {
            continue;
        };
        let Ok(verified) = verify_pack(&pack, &keys) else {
            continue; // not UTF-8 text after the mutation
        };
        let Ok(defs) = definitions_of(&verified) else {
            continue;
        };
        accepted += 1;
        for (def, entry) in defs.iter().zip(&verified.entries) {
            // it re-validates through the engine's own parser
            Definition::from_toml(&entry.text).unwrap();
            assert_eq!(format!("{}.toml", def.id), entry.name);
            let table: toml::Table = entry.text.parse().unwrap();
            for key in table.keys() {
                assert!(
                    TOP_KEYS.contains(&key.as_str()),
                    "a key outside the schema survived: {key}"
                );
            }
            // and no key of the operator's side or of a credential anywhere in the parsed tree
            fn walk(value: &toml::Value, found: &mut Vec<String>) {
                const BAD: [&str; 10] = [
                    "enabled",
                    "target",
                    "targets",
                    "url",
                    "address",
                    "listen",
                    "file",
                    "token_file",
                    "password_file",
                    "auth",
                ];
                match value {
                    toml::Value::Table(t) => {
                        for (k, v) in t {
                            if BAD.contains(&k.as_str()) {
                                found.push(k.clone());
                            }
                            walk(v, found);
                        }
                    }
                    toml::Value::Array(a) => a.iter().for_each(|v| walk(v, found)),
                    _ => {}
                }
            }
            let mut found = Vec::new();
            walk(&toml::Value::Table(table.clone()), &mut found);
            assert!(found.is_empty(), "{found:?}");
            assert!(def.interval_secs() >= 5 && def.series_budget() <= 2000);
        }
    }
    assert!(accepted > 0);
    let _ = entries_of(&[]);
}
