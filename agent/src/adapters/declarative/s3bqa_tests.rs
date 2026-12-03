//! VEZHA-208 S3b QA (independent review of the S3b round): the version floor against a reference model and
//! a seeded fuzz of the key-list parser, the pack directory modes, and the discovery's engine client under
//! hostile sockets and descriptor accounting. The author's own tests are in `s3b_tests.rs`; nothing here
//! reuses their oracle: the models below are written from the specification, not from the code.
//! No key is in this file: every test makes its own with `rand` at test time.

use std::path::{Path, PathBuf};

use super::pack::format::*;
use super::pack::load_with_keys;
use super::pack::store::{PackStore, ACTIVE_FILE, INCOMING_DIR, STATE_FILE};
use super::pack_tests::{def_text, entries_of, new_key};

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn cases(var: &str, default: usize) -> usize {
    std::env::var(var)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn signed(sk: &ed25519_dalek::SigningKey, kid: &str, version: u64) -> Vec<u8> {
    build_pack(
        sk,
        kid,
        "qapack",
        version,
        &entries_of(&[("a", def_text("a"))]),
    )
    .unwrap()
}

fn key_line(kid: &str, sk: &ed25519_dalek::SigningKey) -> String {
    format!("key {kid} {}\n", hex_encode(sk.verifying_key().as_bytes()))
}

#[cfg(unix)]
fn chmod(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn private_dir(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
    #[cfg(unix)]
    chmod(p, 0o700);
}

fn write_private(p: &Path, bytes: &[u8]) {
    std::fs::write(p, bytes).unwrap();
    #[cfg(unix)]
    chmod(p, 0o600);
}

// ── 1. the floor-line parser against an independent model ────────────────────────────────────────

/// The specification of one `floor` operand: a plain decimal number `0..=2^63-1`, no sign, no leading
/// zero, no padding, nothing else.
fn model_operand(n: &str) -> Option<u64> {
    if n.is_empty() || !n.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if n.len() > 1 && n.starts_with('0') {
        return None;
    }
    // compare as decimal text against 9223372036854775807, so the model never leans on a parser
    const MAX: &str = "9223372036854775807";
    if n.len() > MAX.len() || (n.len() == MAX.len() && n > MAX) {
        return None;
    }
    let mut v: u128 = 0;
    for c in n.chars() {
        v = v * 10 + u128::from(c.to_digit(10).unwrap());
    }
    Some(v as u64)
}

const ASCII_WS: [char; 5] = [' ', '\t', '\x0B', '\x0C', '\r'];

/// The model of a single-line list over the alphabet used by the mutation fuzz (no Unicode white space,
/// no newline): `Ok(None)` a comment or empty line, `Ok(Some(v))` a valid floor, `Err(())` invalid,
/// `Ok(None)` also for `revoke`/`key` lines that the fuzz never produces from a floor mutation.
fn model_line(line: &str) -> Result<Option<u64>, ()> {
    let t = line.trim_matches(&ASCII_WS[..]);
    if t.is_empty() || t.starts_with('#') {
        return Ok(None);
    }
    let tokens: Vec<&str> = t
        .split(|c| ASCII_WS.contains(&c))
        .filter(|s| !s.is_empty())
        .collect();
    match tokens.as_slice() {
        ["floor", n] => model_operand(n).map(Some).ok_or(()),
        ["revoke", _] | ["key", _, _] => Ok(None),
        _ => Err(()),
    }
}

fn valid_number(r: &mut Rng) -> String {
    match r.below(8) {
        0 => "0".to_string(),
        1 => i64::MAX.to_string(),
        2 => "1".to_string(),
        _ => ((r.next() >> (r.next() % 64)) & (i64::MAX as u64)).to_string(),
    }
}

/// An operand that the specification refuses, of the classes the brief lists and a few more.
fn invalid_number(r: &mut Rng) -> String {
    const POOL: [&str; 34] = [
        "",
        "00",
        "01",
        "007",
        "+5",
        "-5",
        "-0",
        "+0",
        "9223372036854775808",
        "18446744073709551615",
        "18446744073709551616",
        "99999999999999999999999",
        "1.5",
        "1e3",
        "0x10",
        "1_000",
        "\u{ff15}",
        "\u{663}",
        "5a",
        "a5",
        "\u{ff15}\u{ff15}",
        "5\u{200b}",
        "\u{200b}5",
        "NaN",
        "inf",
        "\u{ff10}",
        "5,",
        "5;",
        "5#",
        "0b1",
        "\u{660}",
        "0o7",
        "5.",
        ".5",
    ];
    match r.below(6) {
        0..=2 => (*r.pick(&POOL)).to_string(),
        3 => format!("0{}", valid_number(r)),
        4 => format!(
            "{}{}",
            valid_number(r),
            r.pick(&["x", "e", "+", "-", ".", "\u{0}", "\u{b2}"])
        ),
        _ => {
            // above 2^63-1: 19 digits starting 92233720368547758 + 08..99, or 20..30 digits
            if r.below(2) == 0 {
                format!("92233720368547758{:02}", 8 + r.below(92))
            } else {
                let len = 20 + r.below(11);
                let mut s = String::new();
                s.push(char::from(b'1' + r.below(9) as u8));
                for _ in 1..len {
                    s.push(char::from(b'0' + r.below(10) as u8));
                }
                s
            }
        }
    }
}

struct Built {
    text: String,
    /// `Some(v)`: the whole list is valid with floor `v` (0 when there is no floor line); `None`: invalid.
    expect: Option<u64>,
}

fn build_list(r: &mut Rng) -> Built {
    let mut text = String::new();
    let mut floors = 0usize;
    let mut value = 0u64;
    let mut ok = true;
    let mut revokes = 0usize;
    let lines = 1 + r.below(6);
    for _ in 0..lines {
        let eol = if r.below(3) == 0 { "\r\n" } else { "\n" };
        let indent = *r.pick(&["", " ", "\t", "  \t"]);
        let trail = *r.pick(&["", " ", "\t", "   "]);
        match r.below(7) {
            0 => text.push_str(eol),
            1 => text.push_str(&format!(
                "{indent}{}{eol}",
                r.pick(&[
                    "# floor 99",
                    "#floor 0",
                    "# floor",
                    "#\tfloor abc",
                    "# floor 5 5"
                ])
            )),
            2 if revokes < 3 => {
                revokes += 1;
                text.push_str(&format!("{indent}revoke r{revokes}{trail}{eol}"));
            }
            3 => {
                // a keyword that is not `floor`: invalid whatever follows
                let kw = *r.pick(&[
                    "Floor",
                    "FLOOR",
                    "floor:",
                    "floor=",
                    "flor",
                    "floors",
                    "floo r",
                    "\u{ff46}loor",
                ]);
                let n = valid_number(r);
                text.push_str(&format!("{indent}{kw} {n}{trail}{eol}"));
                ok = false;
            }
            4 => {
                // a malformed floor line: a bad operand, or the wrong number of tokens
                floors += 1;
                ok = false;
                match r.below(4) {
                    0 => text.push_str(&format!("{indent}floor{trail}{eol}")),
                    1 => text.push_str(&format!(
                        "{indent}floor {} {}{trail}{eol}",
                        valid_number(r),
                        valid_number(r)
                    )),
                    2 => text.push_str(&format!(
                        "{indent}floor {} {}{eol}",
                        valid_number(r),
                        r.pick(&["# c", "#c", "x"])
                    )),
                    _ => text.push_str(&format!(
                        "{indent}floor{}{}{trail}{eol}",
                        r.pick(&[" ", "\t", "  "]),
                        invalid_number(r)
                    )),
                }
            }
            _ => {
                floors += 1;
                let sep = *r.pick(&[" ", "\t", "  ", " \t "]);
                let n = valid_number(r);
                value = model_operand(&n).unwrap();
                text.push_str(&format!("{indent}floor{sep}{n}{trail}{eol}"));
            }
        }
    }
    if r.below(5) == 0 {
        // no final newline is fine; a stray comment tail too
        while text.ends_with('\n') || text.ends_with('\r') {
            text.pop();
        }
    }
    Built {
        text,
        expect: if ok && floors <= 1 { Some(value) } else { None },
    }
}

#[test]
fn the_floor_parser_agrees_with_an_independent_model_on_seeded_random_lists() {
    let n = cases("S3BQA_CASES", 200_000);
    let mut r = Rng(0x5eed_0001);
    let (mut accepted, mut refused) = (0usize, 0usize);
    for i in 0..n {
        let b = build_list(&mut r);
        match (PackKeys::parse(&b.text), b.expect) {
            (Ok(keys), Some(v)) => {
                accepted += 1;
                assert_eq!(keys.floor(), v, "case {i}: {:?}", b.text);
            }
            (Err(PackError::BadKeyList), None) => refused += 1,
            (got, want) => panic!("case {i}: {:?}: parser {got:?}, model {want:?}", b.text),
        }
    }
    // the generator really exercised both sides
    assert!(
        accepted > n / 20 && refused > n / 20,
        "{accepted} / {refused}"
    );
}

#[test]
fn single_character_edits_of_a_floor_line_follow_the_model() {
    let n = cases("S3BQA_CASES", 200_000);
    let mut r = Rng(0x5eed_0002);
    let alphabet: Vec<char> = "0123456789abcxyzFLOORfloor +-._#:=,;\t\r\x0B\x0C\u{e9}\u{ff15}\u{663}\u{200b}\u{feff}\u{0}\u{b2}"
        .chars()
        .collect();
    let (mut accepted, mut refused) = (0usize, 0usize);
    for i in 0..n {
        let mut line: Vec<char> = "floor 12345".chars().collect();
        for _ in 0..1 + r.below(3) {
            let at = r.below(line.len() + 1);
            match r.below(3) {
                0 => line.insert(at, *r.pick(&alphabet)),
                1 if at < line.len() => {
                    line.remove(at);
                }
                _ if at < line.len() => line[at] = *r.pick(&alphabet),
                _ => {}
            }
        }
        let s: String = line.iter().collect();
        let text = format!("{s}\n");
        match (PackKeys::parse(&text), model_line(&s)) {
            (Ok(k), Ok(m)) => {
                accepted += 1;
                assert_eq!(k.floor(), m.unwrap_or(0), "case {i}: {s:?}");
            }
            (Err(PackError::BadKeyList), Err(())) => refused += 1,
            (got, want) => panic!("case {i}: {s:?}: parser {got:?}, model {want:?}"),
        }
    }
    assert!(accepted > 100 && refused > n / 4, "{accepted} / {refused}");
}

#[test]
fn bom_nul_and_comment_tricks_never_set_or_hide_a_floor() {
    // a BOM anywhere that is not inside a comment makes the list invalid (it is not white space)
    for text in [
        "\u{feff}floor 5\n",
        "\u{feff}# c\nfloor 5\n",
        "floor 5\n\u{feff}",
        "floor\u{feff}5\n",
        "floor 5\u{feff}\n",
        "floor 5\0\n",
        "floor\u{0}5\n",
        "\0floor 5\n",
    ] {
        assert!(
            matches!(PackKeys::parse(text), Err(PackError::BadKeyList)),
            "{text:?}"
        );
    }
    // comments are whole-line: a floor in a comment is not a floor, a comment after a floor is invalid
    assert_eq!(PackKeys::parse("# floor 9\n").unwrap().floor(), 0);
    assert_eq!(PackKeys::parse("   # floor 9\n").unwrap().floor(), 0);
    assert!(PackKeys::parse("floor 9 # c\n").is_err());
    // a key line cannot carry a floor in its tail, in its comment or in its kid
    let sk = new_key();
    let k = hex_encode(sk.verifying_key().as_bytes());
    for tail in [" floor 5", " # floor 5", " floor", "\tfloor\t5"] {
        assert!(
            PackKeys::parse(&format!("key k1 {k}{tail}\n")).is_err(),
            "{tail:?}"
        );
    }
    assert!(
        PackKeys::parse(&format!("key floor {k}\n")).is_ok(),
        "kid `floor` is a kid"
    );
    assert_eq!(
        PackKeys::parse(&format!("key floor {k}\n"))
            .unwrap()
            .floor(),
        0
    );
    assert!(PackKeys::parse("revoke floor 5\n").is_err());
    // Pinned observation (S3b QA): the separator between the words of a line is any Unicode white space, as
    // for the key lines before S3b, so a no-break space reads as a space. It cannot lower a floor (the
    // number is what counts, and the list is the owner's compiled-in file); a zero-width space or a BOM,
    // which are NOT white space, are refused above. A review of the file shows `floor 5` either way.
    assert_eq!(PackKeys::parse("floor\u{a0}5\n").unwrap().floor(), 5);
    assert_eq!(
        PackKeys::parse("\u{2003}floor\u{3000}5\u{a0}\n")
            .unwrap()
            .floor(),
        5
    );
    // CRLF and a missing final newline
    assert_eq!(PackKeys::parse("floor 7\r\n").unwrap().floor(), 7);
    assert_eq!(PackKeys::parse("floor 7").unwrap().floor(), 7);
    assert_eq!(PackKeys::parse("floor 7\r").unwrap().floor(), 7);
    // two floors with different spacing or a second one after a valid key is still a repeat
    assert!(PackKeys::parse("floor 7\nfloor  7\n").is_err());
    assert!(PackKeys::parse("floor 7\n\tfloor\t8\n").is_err());
    assert!(PackKeys::parse("floor 0\nfloor 0\n").is_err());
}

#[test]
fn nothing_loads_on_any_malformed_or_repeated_floor() {
    let n = cases("S3BQA_LOAD_CASES", 1500);
    let sk = new_key();
    let dir = tempfile::tempdir().unwrap();
    let packs = dir.path().join("packs");
    let store = PackStore::new(packs.clone());
    // a really installed, valid pack of version 9 under a good list
    let good = PackKeys::parse(&key_line("k1", &sk)).unwrap();
    store.install(&signed(&sk, "k1", 9), &good).unwrap();
    // the good list loads it
    let ok = load_with_keys(&packs, Ok(good));
    assert_eq!(ok.active, Some(("qapack".to_string(), 9)));
    assert!(ok.error.is_none() && !ok.definitions.is_empty());
    let mut r = Rng(0x5eed_0003);
    let mut tried = 0;
    while tried < n {
        let b = build_list(&mut r);
        if b.expect.is_some() {
            continue;
        }
        tried += 1;
        let list = format!("{}{}", key_line("k1", &sk), b.text);
        let out = load_with_keys(&packs, PackKeys::parse(&list));
        assert!(out.active.is_none(), "loaded under {list:?}");
        assert!(out.definitions.is_empty(), "definitions under {list:?}");
        assert!(out.incoming.is_empty());
        assert!(matches!(out.error, Some(PackError::BadKeyList)), "{list:?}");
    }
    // nothing was renamed or removed on the way
    assert!(packs.join(ACTIVE_FILE).exists() && packs.join(STATE_FILE).exists());
}

// ── 2. the floor and the counter: a reference model over every combination ───────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
enum St {
    Missing,
    Corrupt,
    /// `last_seen_version` and whether the recorded hash is the pack's own
    Seen(u64, bool),
}

/// What the specification says an install or a load of a signed pack of `version` must answer.
fn model(floor: u64, version: u64, st: St) -> Result<(), PackError> {
    if version < floor {
        return Err(PackError::BelowFloor);
    }
    match st {
        St::Missing => Ok(()),
        St::Corrupt => Err(PackError::State),
        St::Seen(last, same) => {
            if version < last {
                Err(PackError::Rollback)
            } else if version == last && !same {
                Err(PackError::Replay)
            } else {
                Ok(())
            }
        }
    }
}

fn put_state(packs: &Path, st: St, pack: &[u8]) {
    use sha2::{Digest, Sha256};
    match st {
        St::Missing => {}
        St::Corrupt => write_private(&packs.join(STATE_FILE), b"last_seen_version = \"x\"\n"),
        St::Seen(last, same) => {
            let mut sha: [u8; 32] = Sha256::digest(pack).into();
            if !same {
                sha[0] ^= 0xff;
            }
            write_private(
                &packs.join(STATE_FILE),
                format!(
                    "last_seen_version = {last}\nlast_seen_sha256 = \"{}\"\n",
                    hex_encode(&sha)
                )
                .as_bytes(),
            );
        }
    }
}

#[test]
fn install_and_load_follow_the_floor_and_counter_model_in_every_combination() {
    let sk = new_key();
    let floors: [Option<u64>; 4] = [None, Some(0), Some(5), Some(1)];
    let versions = [0u64, 1, 3, 4, 5, 6, 9];
    let mut states = vec![St::Missing, St::Corrupt];
    for last in [0u64, 3, 5, 9] {
        states.push(St::Seen(last, false));
        states.push(St::Seen(last, true));
    }
    let mut combos = 0;
    for floor in floors {
        let list = format!(
            "{}{}",
            key_line("k1", &sk),
            floor.map(|f| format!("floor {f}\n")).unwrap_or_default()
        );
        let keys = PackKeys::parse(&list).unwrap();
        let f = floor.unwrap_or(0);
        for &v in &versions {
            let pack = signed(&sk, "k1", v);
            for &st0 in &states {
                // a recorded hash can only be "the pack's own" for the pack's own version
                let st = match st0 {
                    St::Seen(l, true) if l != v => continue,
                    s => s,
                };
                combos += 1;
                let want = model(f, v, st);
                // install
                {
                    let dir = tempfile::tempdir().unwrap();
                    let packs = dir.path().join("packs");
                    private_dir(&packs);
                    put_state(&packs, st, &pack);
                    let got = PackStore::new(packs.clone())
                        .install(&pack, &keys)
                        .map(|_| ());
                    assert_eq!(
                        got, want,
                        "install: floor {floor:?} version {v} state {st:?}"
                    );
                    if want.is_err() {
                        assert!(
                            !packs.join(ACTIVE_FILE).exists(),
                            "install refused but wrote the pack: floor {floor:?} version {v} state {st:?}"
                        );
                    }
                }
                // load of an active pack that is already on disk
                {
                    let dir = tempfile::tempdir().unwrap();
                    let packs = dir.path().join("packs");
                    private_dir(&packs);
                    write_private(&packs.join(ACTIVE_FILE), &pack);
                    put_state(&packs, st, &pack);
                    let got = PackStore::new(packs.clone())
                        .load_active(&keys)
                        .map(|p| p.map(|_| ()));
                    match (&want, got) {
                        (Ok(()), Ok(Some(()))) => {}
                        (Err(w), Err(g)) => {
                            assert_eq!(*w, g, "load: floor {floor:?} version {v} state {st:?}")
                        }
                        (w, g) => {
                            panic!("load: floor {floor:?} v {v} st {st:?}: model {w:?}, code {g:?}")
                        }
                    }
                    // the whole loader: a refusal leaves no definition and no active pack
                    let out = load_with_keys(&packs, Ok(keys_clone(&list)));
                    if want.is_err() {
                        assert!(out.active.is_none() && out.definitions.is_empty());
                        assert_eq!(out.error.clone(), want.clone().err());
                    } else {
                        assert!(out.active.is_some() && out.error.is_none());
                    }
                }
            }
        }
    }
    assert_eq!(
        combos, 184,
        "the matrix has 4 floors x 7 versions x its states"
    );
}

fn keys_clone(list: &str) -> PackKeys {
    PackKeys::parse(list).unwrap()
}

#[test]
fn a_wiped_data_directory_and_a_fresh_install_hold_the_floor_through_the_drop_box_too() {
    let sk = new_key();
    let keys = PackKeys::parse(&format!("{}floor 5\n", key_line("k1", &sk))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let packs = dir.path().join("packs");
    let incoming = packs.join(INCOMING_DIR);
    private_dir(&incoming);
    for v in [0u64, 4] {
        write_private(
            &incoming.join(format!("old{v}.vpack")),
            &signed(&sk, "k1", v),
        );
    }
    write_private(&incoming.join("new.vpack"), &signed(&sk, "k1", 5));
    let out = load_with_keys(&packs, Ok(keys));
    let by: std::collections::BTreeMap<_, _> = out
        .incoming
        .iter()
        .map(|i| (i.file.clone(), i.result.clone().map(|x| x.pack_version)))
        .collect();
    assert_eq!(by["old0.vpack"], Err(PackError::BelowFloor));
    assert_eq!(by["old4.vpack"], Err(PackError::BelowFloor));
    assert_eq!(by["new.vpack"], Ok(5));
    assert_eq!(out.active, Some(("qapack".to_string(), 5)));
    // the refused files were renamed, nothing deleted
    assert!(incoming.join("old0.vpack.rejected").exists());
    assert!(incoming.join("old4.vpack.rejected").exists());
    assert!(incoming.join("new.vpack.done").exists());
}

#[test]
fn an_installed_pack_below_a_newer_floor_is_not_loaded_and_a_lower_floor_brings_it_back() {
    let sk = new_key();
    let old_build = PackKeys::parse(&format!("{}floor 2\n", key_line("k1", &sk))).unwrap();
    let new_build = PackKeys::parse(&format!("{}floor 3\n", key_line("k1", &sk))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let packs = dir.path().join("packs");
    let store = PackStore::new(packs.clone());
    store.install(&signed(&sk, "k1", 2), &old_build).unwrap();
    assert!(load_with_keys(&packs, Ok(old_build)).active.is_some());
    // the new build: refused, loud, no definitions, the bytes stay on disk (nothing is deleted)
    let out = load_with_keys(&packs, Ok(new_build));
    assert!(out.active.is_none() && out.definitions.is_empty());
    assert_eq!(out.error, Some(PackError::BelowFloor));
    assert!(packs.join(ACTIVE_FILE).exists());
    // an operator who goes back to the old build gets the pack again (the floor is the BUILD's, not state)
    let back = PackKeys::parse(&format!("{}floor 2\n", key_line("k1", &sk))).unwrap();
    assert!(load_with_keys(&packs, Ok(back)).active.is_some());
}

#[test]
fn the_floor_is_global_to_every_key_and_a_revoked_or_unknown_kid_is_judged_first() {
    let (a, b) = (new_key(), new_key());
    let list = format!(
        "{}{}floor 5\nrevoke k3\n",
        key_line("k1", &a),
        key_line("k2", &b)
    );
    let keys = PackKeys::parse(&list).unwrap();
    // both keys: at and above the floor accepted, below refused, whichever key signed
    for (sk, kid) in [(&a, "k1"), (&b, "k2")] {
        assert!(verify_pack(&signed(sk, kid, 5), &keys).is_ok());
        assert_eq!(
            verify_pack(&signed(sk, kid, 4), &keys),
            Err(PackError::BelowFloor)
        );
    }
    // a kid that is revoked or unknown is refused as such, before the floor is ever read
    let c = new_key();
    assert_eq!(
        verify_pack(&signed(&c, "k3", 9), &keys),
        Err(PackError::RevokedKey)
    );
    assert_eq!(
        verify_pack(&signed(&c, "k3", 1), &keys),
        Err(PackError::RevokedKey)
    );
    assert_eq!(
        verify_pack(&signed(&c, "k9", 1), &keys),
        Err(PackError::UnknownKey)
    );
    // the right kid with the wrong key and a version under the floor: a signature error, no floor oracle
    assert_eq!(
        verify_pack(&signed(&c, "k1", 1), &keys),
        Err(PackError::BadSignature)
    );
}

#[test]
fn the_signed_manifest_cannot_name_a_floor_or_change_the_one_judged() {
    // a pack is signed by the publisher, but the floor is the build's: a manifest that carries a `floor`
    // field (or any other) is refused as a manifest, and a version in the manifest is the only input.
    let sk = new_key();
    let keys = PackKeys::parse(&format!("{}floor 5\n", key_line("k1", &sk))).unwrap();
    let body = def_text("a");
    let sha = {
        use sha2::{Digest, Sha256};
        hex_encode(&Sha256::digest(body.as_bytes()))
    };
    for extra in ["floor = 0\n", "min_version = 0\n", "[floor]\nv = 0\n"] {
        let manifest = format!(
            "format = 1\nname = \"p\"\npack_version = 9\nschema = 1\n{extra}\n[[entries]]\nname = \"a.toml\"\nsha256 = \"{sha}\"\nsize = {}\n",
            body.len()
        );
        // `[floor]` must come after the top-level keys, so build the text by hand
        let pack = super::pack_tests::raw_pack(&sk, "k1", &manifest, &[body.as_bytes()]);
        let got = verify_pack(&pack, &keys);
        assert_eq!(
            got.map(|p| p.pack_version),
            Err(PackError::Manifest),
            "{extra:?}"
        );
    }
    // a negative or huge version in the manifest is no version at all
    for v in [
        "-1",
        "9223372036854775808",
        "18446744073709551615",
        "1.5",
        "\"7\"",
        "true",
    ] {
        let manifest = format!(
            "format = 1\nname = \"p\"\npack_version = {v}\nschema = 1\n\n[[entries]]\nname = \"a.toml\"\nsha256 = \"{sha}\"\nsize = {}\n",
            body.len()
        );
        let pack = super::pack_tests::raw_pack(&sk, "k1", &manifest, &[body.as_bytes()]);
        assert_eq!(
            verify_pack(&pack, &keys).map(|p| p.pack_version),
            Err(PackError::Manifest),
            "{v}"
        );
    }
    // a duplicated `pack_version` key (first one high, second one low) is not a way around
    let manifest = format!(
        "format = 1\nname = \"p\"\npack_version = 9\npack_version = 1\nschema = 1\n\n[[entries]]\nname = \"a.toml\"\nsha256 = \"{sha}\"\nsize = {}\n",
        body.len()
    );
    let pack = super::pack_tests::raw_pack(&sk, "k1", &manifest, &[body.as_bytes()]);
    assert_eq!(
        verify_pack(&pack, &keys).map(|p| p.pack_version),
        Err(PackError::Manifest)
    );
    // TOML spells integers in several ways; the floor is judged on the parsed number, whatever the spelling
    for (lit, value) in [
        ("0x3", 3u64),
        ("0o3", 3),
        ("0b11", 3),
        ("+3", 3),
        ("3", 3),
        ("0_3", 3),
    ] {
        let manifest = format!(
            "format = 1\nname = \"p\"\npack_version = {lit}\nschema = 1\n\n[[entries]]\nname = \"a.toml\"\nsha256 = \"{sha}\"\nsize = {}\n",
            body.len()
        );
        let pack = super::pack_tests::raw_pack(&sk, "k1", &manifest, &[body.as_bytes()]);
        let got = verify_pack(&pack, &keys).map(|p| p.pack_version);
        // "0_3" is not valid TOML (leading zero): a manifest error; the rest are 3 and under the floor of 5
        let want = if lit == "0_3" {
            Err(PackError::Manifest)
        } else {
            Err(PackError::BelowFloor)
        };
        assert_eq!(got, want, "{lit} = {value}");
    }
    for (lit, value) in [("0x9", 9u64), ("1_0", 10), ("+5", 5)] {
        let manifest = format!(
            "format = 1\nname = \"p\"\npack_version = {lit}\nschema = 1\n\n[[entries]]\nname = \"a.toml\"\nsha256 = \"{sha}\"\nsize = {}\n",
            body.len()
        );
        let pack = super::pack_tests::raw_pack(&sk, "k1", &manifest, &[body.as_bytes()]);
        assert_eq!(
            verify_pack(&pack, &keys).map(|p| p.pack_version),
            Ok(value),
            "{lit}"
        );
    }
}

// ── 3. mode and owner of the pack directory ──────────────────────────────────────────────────────

#[cfg(unix)]
mod modes {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};

    fn is_root() -> bool {
        nix::unistd::geteuid().is_root()
    }

    #[test]
    fn a_link_to_a_world_writable_directory_is_judged_by_its_target() {
        let sk = new_key();
        let keys = PackKeys::parse(&key_line("k1", &sk)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        private_dir(&real);
        write_private(&real.join(ACTIVE_FILE), &signed(&sk, "k1", 3));
        let link = dir.path().join("packs");
        symlink(&real, &link).unwrap();
        // the target is private: loads
        let ok = load_with_keys(&link, Ok(PackKeys::parse(&key_line("k1", &sk)).unwrap()));
        assert_eq!(ok.active.map(|a| a.1), Some(3));
        // the target is world writable (sticky or not): refused, nothing installed
        for mode in [0o777, 0o1777, 0o707, 0o702] {
            chmod(&real, mode);
            let out = load_with_keys(&link, Ok(PackKeys::parse(&key_line("k1", &sk)).unwrap()));
            assert!(out.active.is_none(), "mode {mode:o}");
            assert!(
                matches!(out.error, Some(PackError::Unsafe(_))),
                "mode {mode:o}"
            );
            assert!(PackStore::new(link.clone())
                .install(&signed(&sk, "k1", 4), &keys)
                .is_err());
        }
        chmod(&real, 0o700);
    }

    #[test]
    fn a_group_writer_can_roll_back_above_the_floor_but_never_below_it_the_residual_risk_of_the_decision(
    ) {
        // The author's decision: group-writable is accepted. This pins what that costs: a member of the
        // group can delete state.toml and put an OLDER validly signed pack back, down to the floor and no
        // further; it cannot forge a pack, and it cannot go below the floor.
        let sk = new_key();
        let keys = || PackKeys::parse(&format!("{}floor 3\n", key_line("k1", &sk))).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let packs = dir.path().join("packs");
        let store = PackStore::new(packs.clone());
        store.install(&signed(&sk, "k1", 7), &keys()).unwrap();
        chmod(&packs, 0o770); // group-writable: accepted
        assert!(load_with_keys(&packs, Ok(keys())).active.is_some());
        // the group writer: remove the counter, put version 3 back
        std::fs::remove_file(packs.join(STATE_FILE)).unwrap();
        write_private(&packs.join(ACTIVE_FILE), &signed(&sk, "k1", 3));
        assert_eq!(
            load_with_keys(&packs, Ok(keys())).active.map(|a| a.1),
            Some(3),
            "a group writer rolls back to the floor"
        );
        // below the floor: refused whatever the writer does
        std::fs::remove_file(packs.join(STATE_FILE)).unwrap();
        write_private(&packs.join(ACTIVE_FILE), &signed(&sk, "k1", 2));
        let out = load_with_keys(&packs, Ok(keys()));
        assert!(out.active.is_none());
        assert_eq!(out.error, Some(PackError::BelowFloor));
    }

    #[test]
    fn the_agent_creates_packs_private_and_never_loosens_an_existing_directory() {
        let sk = new_key();
        let keys = PackKeys::parse(&key_line("k1", &sk)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        // a permissive umask in the process does not matter: the directory is made 0700 (mode 0700 & !umask)
        let packs = dir.path().join("a").join("b").join("packs");
        PackStore::new(packs.clone())
            .install(&signed(&sk, "k1", 1), &keys)
            .unwrap();
        assert_eq!(std::fs::metadata(&packs).unwrap().mode() & 0o7777, 0o700);
        // the files in it are private as well (the atomic writer makes them 0600)
        for f in [ACTIVE_FILE, STATE_FILE] {
            let m = std::fs::metadata(packs.join(f)).unwrap().mode() & 0o7777;
            assert_eq!(m & 0o022, 0, "{f}: {m:o}");
        }
        // an existing 0755 directory (root's, or the agent's) is left as it is
        let other = dir.path().join("p2");
        std::fs::create_dir(&other).unwrap();
        chmod(&other, 0o755);
        PackStore::new(other.clone())
            .install(&signed(&sk, "k1", 1), &keys)
            .unwrap();
        assert_eq!(std::fs::metadata(&other).unwrap().mode() & 0o7777, 0o755);
    }

    #[test]
    fn the_size_bound_of_a_pack_file_is_exact_and_a_path_that_cannot_be_judged_is_not_fine() {
        use crate::adapters::declarative::pack::store::{read_regular, Trust};
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f");
        // exactly `max` bytes is read, one more is TooLarge (a plant `>=` survived the S3b tests)
        write_private(&f, &[b'x'; 10]);
        assert_eq!(read_regular(&f, 10, Trust::current()).unwrap().len(), 10);
        write_private(&f, &[b'x'; 11]);
        assert_eq!(
            read_regular(&f, 10, Trust::current()),
            Err(PackError::TooLarge)
        );
        write_private(&f, &[]);
        assert_eq!(read_regular(&f, 10, Trust::current()).unwrap().len(), 0);
        // a pack directory whose parent is a FILE cannot be judged (ENOTDIR is not "not there"): an error, not
        // "fine" (a plant that read every error as fine survived the S3b tests)
        let under_file = f.join("packs");
        assert!(matches!(
            PackStore::new(under_file.clone()).check_dir(),
            Err(PackError::Io(_))
        ));
        // and installing there is the same error, nothing written
        let sk = new_key();
        let keys = PackKeys::parse(&key_line("k1", &sk)).unwrap();
        assert!(matches!(
            PackStore::new(under_file).install(&signed(&sk, "k1", 1), &keys),
            Err(PackError::Io(_))
        ));
        // a directory that is not there and cannot be made (a read-only parent: only a non-root run can
        // have one) is "cannot be made", and no pack file is written
        if !is_root() {
            let ro = dir.path().join("ro");
            std::fs::create_dir(&ro).unwrap();
            chmod(&ro, 0o500);
            let got = PackStore::new(ro.join("packs")).install(&signed(&sk, "k1", 1), &keys);
            chmod(&ro, 0o700);
            assert_eq!(
                got.map(|_| ()),
                Err(PackError::Io("the pack directory cannot be made"))
            );
        }
    }

    #[test]
    fn a_pack_directory_owned_by_another_user_is_refused_by_a_real_chown_as_root() {
        if !is_root() {
            eprintln!("not root: the real chown cannot run; the as-another-user case is the author's Trust::of_user");
            return;
        }
        let sk = new_key();
        let dir = tempfile::tempdir().unwrap();
        let packs = dir.path().join("packs");
        private_dir(&packs);
        write_private(&packs.join(ACTIVE_FILE), &signed(&sk, "k1", 1));
        std::os::unix::fs::chown(&packs, Some(4242), Some(4242)).unwrap();
        let out = load_with_keys(&packs, Ok(PackKeys::parse(&key_line("k1", &sk)).unwrap()));
        assert!(out.active.is_none());
        assert!(
            matches!(out.error, Some(PackError::Unsafe(_))),
            "{:?}",
            out.error
        );
        // the active file owned by 4242 inside a root directory is refused too
        std::os::unix::fs::chown(&packs, Some(0), Some(0)).unwrap();
        std::os::unix::fs::chown(packs.join(ACTIVE_FILE), Some(4242), Some(4242)).unwrap();
        let out = load_with_keys(&packs, Ok(PackKeys::parse(&key_line("k1", &sk)).unwrap()));
        assert!(out.active.is_none());
        assert!(
            matches!(out.error, Some(PackError::Unsafe(_))),
            "{:?}",
            out.error
        );
        // a state.toml of another user is an unsafe file, never read as a counter
        std::os::unix::fs::chown(packs.join(ACTIVE_FILE), Some(0), Some(0)).unwrap();
        write_private(
            &packs.join(STATE_FILE),
            b"last_seen_version = 0\nlast_seen_sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n",
        );
        std::os::unix::fs::chown(packs.join(STATE_FILE), Some(4242), Some(4242)).unwrap();
        let out = load_with_keys(&packs, Ok(PackKeys::parse(&key_line("k1", &sk)).unwrap()));
        assert!(out.active.is_none());
        assert!(
            matches!(out.error, Some(PackError::Unsafe(_))),
            "{:?}",
            out.error
        );
    }

    #[test]
    fn a_file_in_the_drop_box_that_is_a_link_a_fifo_or_a_directory_is_rejected_not_followed() {
        let sk = new_key();
        let keys = PackKeys::parse(&key_line("k1", &sk)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let packs = dir.path().join("packs");
        let incoming = packs.join(INCOMING_DIR);
        private_dir(&incoming);
        // a valid pack elsewhere, linked into the drop-box: not followed
        let elsewhere = dir.path().join("elsewhere.vpack");
        write_private(&elsewhere, &signed(&sk, "k1", 1));
        symlink(&elsewhere, incoming.join("link.vpack")).unwrap();
        // a FIFO (must not block the loader), a directory, a hard link to a valid pack
        let fifo = std::ffi::CString::new(incoming.join("fifo.vpack").to_str().unwrap()).unwrap();
        // SAFETY: a plain system call with a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        std::fs::create_dir(incoming.join("dir.vpack")).unwrap();
        std::fs::hard_link(&elsewhere, incoming.join("hard.vpack")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let p = packs.clone();
        std::thread::spawn(move || {
            let _ = tx.send(load_with_keys(&p, Ok(keys)));
        });
        let out = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the loader blocked on a drop-box entry");
        let by: std::collections::BTreeMap<_, _> = out
            .incoming
            .iter()
            .map(|i| (i.file.clone(), i.result.is_ok()))
            .collect();
        assert!(!by["link.vpack"]);
        assert!(!by["fifo.vpack"]);
        assert!(!by["dir.vpack"]);
        // a hard link is an ordinary regular file of the same owner: it is a valid pack and installs
        assert!(by["hard.vpack"]);
        // the target of the link was not touched, the link itself was renamed
        assert!(elsewhere.exists());
        assert!(incoming.join("link.vpack.rejected").exists());
    }
}

// ── 4. the engine client under hostile sockets and descriptor accounting ─────────────────────────

#[cfg(unix)]
mod engine {
    use super::*;
    use crate::adapters::declarative::discovery::docker::{self, Limits};
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const ONE: &str = r#"[{"Image":"redis:7","Ports":[{"PublicPort":6379}]}]"#;

    fn quick() -> Limits {
        Limits {
            step: Duration::from_millis(150),
            total: Duration::from_millis(400),
            ..Limits::default()
        }
    }

    fn serve<F>(handler: F) -> (PathBuf, tempfile::TempDir)
    where
        F: Fn(UnixStream) + Send + Sync + 'static,
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("e.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let h = Arc::clone(&handler);
                std::thread::spawn(move || h(stream));
            }
        });
        (path, dir)
    }

    fn timed(
        path: &Path,
        limits: Limits,
        wait: Duration,
    ) -> (Vec<docker::ContainerHint>, Duration) {
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.to_path_buf();
        std::thread::spawn(move || {
            let t = Instant::now();
            let got = docker::containers_within(&p, limits);
            let _ = tx.send((got, t.elapsed()));
        });
        rx.recv_timeout(wait).expect("the client did not return")
    }

    fn fds() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    fn threads() -> usize {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("Threads:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn a_fifo_a_regular_file_a_directory_and_a_link_loop_fail_at_once_and_a_link_to_a_socket_works()
    {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a plain system call with a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x").unwrap();
        let loop_a = dir.path().join("a");
        let loop_b = dir.path().join("b");
        std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
        std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
        for p in [
            &fifo,
            &file,
            &dir.path().to_path_buf(),
            &loop_a,
            &dir.path().join("none"),
        ] {
            let t = Instant::now();
            let (got, took) = timed(p, quick(), Duration::from_secs(5));
            assert!(got.is_empty(), "{p:?}");
            assert!(
                took < Duration::from_millis(100) && t.elapsed() < Duration::from_secs(5),
                "{p:?}: {took:?}"
            );
        }
        // a link to a live engine socket is followed by `connect` as the kernel does
        let (sock, _keep) = serve(|mut s| {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            let _ = s.write_all(format!("HTTP/1.0 200 OK\r\n\r\n{ONE}").as_bytes());
        });
        let via = dir.path().join("via.sock");
        std::os::unix::fs::symlink(&sock, &via).unwrap();
        let (got, _) = timed(&via, quick(), Duration::from_secs(5));
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn socket_paths_of_107_bytes_work_108_and_a_nul_are_refused_and_an_abstract_name_is_never_used()
    {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().to_str().unwrap().len();
        // pad to exactly 107 bytes with nested directory names
        let mut p = dir.path().to_path_buf();
        // what is left after the base: each directory costs 1 + 40, the socket name needs 1 + at least 1
        let mut remaining = 107 - base;
        while remaining > 43 {
            p.push("d".repeat(40));
            remaining -= 41;
        }
        std::fs::create_dir_all(&p).unwrap();
        let sock = p.join("s".repeat(remaining - 1));
        assert_eq!(sock.as_os_str().len(), 107);
        let listener = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(mut s) = s else { break };
                let mut b = [0u8; 512];
                let _ = s.read(&mut b);
                let _ = s.write_all(format!("HTTP/1.0 200 OK\r\n\r\n{ONE}").as_bytes());
            }
        });
        let (got, _) = timed(&sock, quick(), Duration::from_secs(5));
        assert_eq!(got.len(), 1, "107 bytes must connect");
        // 108 bytes: refused before any system call (a kernel would have cut it)
        let too_long = PathBuf::from(format!("{}x", sock.display()));
        assert_eq!(too_long.as_os_str().len(), 108);
        let e = docker::connect_bounded(&too_long, Instant::now() + Duration::from_millis(100))
            .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        // a leading NUL is the Linux abstract namespace: refused, even for a name that exists there
        let abs = std::ffi::OsStr::from_bytes(b"\0vezha-qa-abstract");
        let e =
            docker::connect_bounded(Path::new(abs), Instant::now() + Duration::from_millis(100))
                .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_valid_answer_in_single_bytes_is_read_and_one_that_outlasts_the_total_is_not() {
        // 1 byte per write, 1 ms apart: ~100 bytes ~ 150 ms < the 400 ms total
        let (path, _k) = serve(|mut s| {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            for byte in format!("HTTP/1.0 200 OK\r\n\r\n{ONE}").bytes() {
                if s.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let (got, took) = timed(&path, quick(), Duration::from_secs(5));
        assert_eq!(got.len(), 1, "{took:?}");
        // the same, 8 ms apart: far over the total, so the question ends at the total with nothing
        let (path, _k) = serve(|mut s| {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            for byte in format!("HTTP/1.0 200 OK\r\n\r\n{ONE}").bytes() {
                if s.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(8));
            }
        });
        let (got, took) = timed(&path, quick(), Duration::from_secs(5));
        assert!(got.is_empty());
        assert!(
            took >= Duration::from_millis(350) && took < Duration::from_millis(900),
            "{took:?}"
        );
    }

    #[test]
    fn a_queue_that_drains_is_noticed_in_milliseconds_not_at_the_deadline() {
        // a plant that slept the whole remainder between attempts survived the S3b tests
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // SAFETY: `listen` on the descriptor of a bound listening socket that is alive here.
        assert_eq!(
            unsafe { libc::listen(std::os::fd::AsRawFd::as_raw_fd(&listener), 0) },
            0
        );
        let mut held = Vec::new();
        loop {
            match docker::connect_bounded(&path, Instant::now() + Duration::from_millis(60)) {
                Ok(s) => held.push(s),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                Err(e) => panic!("{e}"),
            }
            assert!(held.len() < 2000);
        }
        listener.set_nonblocking(true).unwrap();
        let drain = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let mut accepted = Vec::new();
            while let Ok((s, _)) = listener.accept() {
                accepted.push(s);
            }
            // keep the listener and what it took alive until the client is done
            std::thread::sleep(Duration::from_secs(2));
            drop(accepted);
            drop(listener);
        });
        let t = Instant::now();
        let got = docker::connect_bounded(&path, Instant::now() + Duration::from_secs(3));
        let took = t.elapsed();
        assert!(
            got.is_ok(),
            "the queue drained and the connect still failed: {got:?}"
        );
        assert!(took >= Duration::from_millis(150), "{took:?}");
        assert!(
            took < Duration::from_millis(1000),
            "noticed only after {took:?}"
        );
        drop(held);
        drain.join().unwrap();
    }

    #[test]
    fn an_answer_of_exactly_the_cap_is_read_and_one_byte_more_is_not() {
        let cap = 600usize;
        let head = "HTTP/1.0 200 OK\r\n\r\n";
        for (total, want) in [(cap - 1, 1usize), (cap, 1), (cap + 1, 0), (cap + 50, 0)] {
            let payload = format!("{head}{ONE}{}", " ".repeat(total - head.len() - ONE.len()));
            assert_eq!(payload.len(), total);
            let (path, _k) = serve(move |mut s| {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b);
                let _ = s.write_all(payload.as_bytes());
            });
            let limits = Limits {
                max_response: cap,
                ..quick()
            };
            let (got, _) = timed(&path, limits, Duration::from_secs(5));
            assert_eq!(
                got.len(),
                want,
                "an answer of {total} bytes under a cap of {cap}"
            );
        }
    }

    #[test]
    fn peers_that_hang_up_in_the_middle_of_a_chunk_or_the_head_give_no_containers() {
        for script in 0..5 {
            let (path, _k) = serve(move |mut s| {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b);
                let body = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{ONE}\r\n0\r\n\r\n", ONE.len());
                let cut = match script {
                    0 => 10,              // in the status line
                    1 => 40,              // in the head
                    2 => body.len() - 12, // in the middle of the chunk
                    3 => body.len() - 4,  // before the last chunk's end
                    _ => 0,               // nothing at all
                };
                let _ = s.write_all(&body.as_bytes()[..cut]);
                // the socket closes here (EOF), not a reset
            });
            let (got, took) = timed(&path, quick(), Duration::from_secs(5));
            assert!(got.is_empty(), "script {script}");
            assert!(
                took < Duration::from_millis(300),
                "script {script}: {took:?}"
            );
        }
    }

    /// The documented bounds themselves (2 s a step, 4 s in all), not shortened ones: a peer that never
    /// answers costs one step, a trickle costs the total, a full queue costs the connect step.
    #[test]
    fn the_default_bounds_hold_in_real_time_for_silence_a_trickle_and_a_full_queue() {
        let (silent, _a) = serve(|s| {
            std::thread::sleep(Duration::from_secs(8));
            drop(s);
        });
        let (trickle, _b) = serve(|mut s| {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            // one byte every 1.5 s: each read is inside its own step, only the total can stop it
            for byte in format!("HTTP/1.0 200 OK\r\n\r\n{ONE}").bytes() {
                if s.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1500));
            }
        });
        let full_dir = tempfile::tempdir().unwrap();
        let full = full_dir.path().join("full.sock");
        let listener = UnixListener::bind(&full).unwrap();
        // SAFETY: `listen` on the descriptor of a bound listening socket that is alive here.
        assert_eq!(
            unsafe { libc::listen(std::os::fd::AsRawFd::as_raw_fd(&listener), 0) },
            0
        );
        let mut held = Vec::new();
        loop {
            let t = Instant::now();
            match docker::connect_bounded(&full, Instant::now() + Duration::from_millis(100)) {
                Ok(s) => held.push(s),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                Err(e) => panic!("{e}"),
            }
            assert!(held.len() < 2000 && t.elapsed() < Duration::from_secs(1));
        }
        let (a, b, c) = (
            std::thread::spawn(move || timed(&silent, Limits::default(), Duration::from_secs(10))),
            std::thread::spawn(move || timed(&trickle, Limits::default(), Duration::from_secs(10))),
            std::thread::spawn(move || timed(&full, Limits::default(), Duration::from_secs(10))),
        );
        let (ga, ta) = a.join().unwrap();
        let (gb, tb) = b.join().unwrap();
        let (gc, tc) = c.join().unwrap();
        assert!(ga.is_empty() && gb.is_empty() && gc.is_empty());
        // the upper bounds leave a second for a loaded machine; the lower ones are the bounds themselves
        assert!(
            ta >= Duration::from_millis(1900) && ta < Duration::from_millis(3200),
            "silence: {ta:?}"
        );
        assert!(
            tb >= Duration::from_millis(3900) && tb < Duration::from_millis(5200),
            "trickle: {tb:?}"
        );
        assert!(
            tc >= Duration::from_millis(1900) && tc < Duration::from_millis(3200),
            "full queue: {tc:?}"
        );
        drop(held);
    }

    /// Descriptor and thread accounting over 10 000 questions of every kind. It counts a process-wide
    /// resource, so it runs alone: `--ignored --test-threads=1 engine_does_not_leak`.
    #[test]
    #[ignore = "counts the descriptors of the whole process: run it alone, see the module comment"]
    fn engine_does_not_leak_descriptors_or_threads_over_ten_thousand_questions() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"x").unwrap();
        let fifo = dir.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a plain system call with a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let refused = dir.path().join("refused.sock");
        drop(UnixListener::bind(&refused).unwrap()); // the file stays, nobody listens: ECONNREFUSED
        let tiny = Limits {
            step: Duration::from_millis(30),
            total: Duration::from_millis(60),
            ..Limits::default()
        };
        let roomy = Limits {
            step: Duration::from_millis(1000),
            total: Duration::from_millis(2000),
            ..Limits::default()
        };
        // servers: a good one, one that hangs up at once, one that never answers
        let (good, _g) = serve(|mut s| {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            let _ = s.write_all(format!("HTTP/1.0 200 OK\r\n\r\n{ONE}").as_bytes());
        });
        let (hangup, _h) = serve(std::mem::drop);
        let (silent, _s) = serve(|s| {
            std::thread::sleep(Duration::from_millis(150));
            drop(s);
        });
        // warm up (lazy statics, the first thread of each server)
        for p in [&missing, &plain, &fifo, &refused, &good, &hangup, &silent] {
            let _ = docker::containers_within(p, tiny);
        }
        std::thread::sleep(Duration::from_millis(400));
        let (fd0, th0) = (fds(), threads());
        let mut asked = 0usize;
        let mut got_one = 0usize;
        for round in 0..1000 {
            for (p, l) in [
                (&missing, Limits::default()),
                (&plain, Limits::default()),
                (&fifo, Limits::default()),
                (&refused, Limits::default()),
                (&good, roomy),
                (&hangup, tiny),
                (&silent, tiny),
                (&missing, tiny),
                (&good, roomy),
                (&refused, tiny),
            ] {
                let r = docker::containers_within(p, l);
                asked += 1;
                if r.len() == 1 {
                    got_one += 1;
                }
            }
            if round % 100 == 99 {
                std::thread::sleep(Duration::from_millis(200)); // the servers' threads end
            }
        }
        std::thread::sleep(Duration::from_millis(600));
        let (fd1, th1) = (fds(), threads());
        eprintln!("asked {asked}, answered {got_one}; fds {fd0} -> {fd1}; threads {th0} -> {th1}");
        assert_eq!(asked, 10_000);
        assert!(got_one >= 1900, "the good engine must answer: {got_one}");
        assert!(fd1 <= fd0 + 2, "descriptors leaked: {fd0} -> {fd1}");
        assert!(th1 <= th0 + 3, "threads leaked: {th0} -> {th1}");
    }
}
