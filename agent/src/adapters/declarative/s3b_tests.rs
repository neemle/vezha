//! VEZHA-208 S3b: the open items of the S3 QA. F-1 the version floor of the build, F-10 the bounded engine
//! client of the discovery (a hostile socket), F-12 the mode and owner of the pack directory and files at load.
//! (F-11, the signer, is tested with the real binary in `agent/tests/pack_sign.rs`; F-13, the catalog notes,
//! in `catalog_tests.rs`.) No key is in this file: every test makes its own with `rand` at test time.

use std::path::{Path, PathBuf};

use super::loader;
use super::pack::format::*;
use super::pack::store::{PackStore, ACTIVE_FILE, INCOMING_DIR, STATE_FILE};
use super::pack_tests::{keys_for, new_key, pack_of};
use crate::ports::config::ConfigStore;

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────

/// The key list of one key under the kid `k1` and a `floor` line (`None` = no floor line).
fn keys_with_floor(sk: &ed25519_dalek::SigningKey, floor: Option<u64>) -> PackKeys {
    let mut text = format!("key k1 {}\n", hex_encode(sk.verifying_key().as_bytes()));
    if let Some(f) = floor {
        text.push_str(&format!("floor {f}\n"));
    }
    PackKeys::parse(&text).unwrap()
}

/// A data directory in a temporary directory: `data/packs` is where the packs live.
struct Root {
    root: tempfile::TempDir,
}

impl Root {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
        }
    }
    fn packs(&self) -> PathBuf {
        self.root.path().join("data").join("packs")
    }
    fn incoming(&self) -> PathBuf {
        self.packs().join(INCOMING_DIR)
    }
    fn store(&self) -> PackStore {
        PackStore::new(self.packs())
    }
}

impl ConfigStore for Root {
    fn data_dir(&self) -> PathBuf {
        self.root.path().join("data")
    }
    fn config_path(&self) -> PathBuf {
        self.root.path().join("agent.toml")
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn cases(default: usize) -> usize {
    std::env::var("S3B_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ── F-1: the version floor ───────────────────────────────────────────────────────────────────────

#[test]
fn no_floor_line_is_a_floor_of_zero_and_version_zero_is_accepted() {
    let sk = new_key();
    let keys = keys_with_floor(&sk, None);
    assert_eq!(keys.floor(), 0);
    assert_eq!(PackKeys::default().floor(), 0);
    assert_eq!(keys_with_floor(&sk, Some(0)).floor(), 0);
    let v = verify_pack(&pack_of(&sk, 0, &["a"]), &keys).expect("version 0 under no floor");
    assert_eq!(v.pack_version, 0);
}

#[test]
fn a_floor_line_sets_the_floor_wherever_it_stands_in_the_list() {
    let a = new_key();
    let b = new_key();
    let (ha, hb) = (
        hex_encode(a.verifying_key().as_bytes()),
        hex_encode(b.verifying_key().as_bytes()),
    );
    for text in [
        format!("floor 12\nkey k1 {ha}\n"),
        format!("key k1 {ha}\nfloor 12\n"),
        format!("key k1 {ha}\nrevoke old\n# a comment\n\n   floor    12   \nkey k2 {hb}\n"),
        format!("# the floor\nfloor 12\n# the keys\nkey k1 {ha}\nkey k2 {hb}\n"),
    ] {
        let keys = PackKeys::parse(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(keys.floor(), 12, "{text}");
    }
    assert_eq!(
        PackKeys::parse("floor 9223372036854775807\n")
            .unwrap()
            .floor(),
        i64::MAX as u64
    );
}

#[test]
fn a_pack_at_the_floor_is_accepted_and_one_below_is_refused() {
    let sk = new_key();
    for floor in [1u64, 5, 1000, i64::MAX as u64] {
        let keys = keys_with_floor(&sk, Some(floor));
        let at = verify_pack(&pack_of(&sk, floor, &["a"]), &keys)
            .unwrap_or_else(|e| panic!("floor {floor}: the pack at the floor: {e}"));
        assert_eq!(at.pack_version, floor);
        let below = pack_of(&sk, floor - 1, &["a"]);
        assert_eq!(
            verify_pack(&below, &keys),
            Err(PackError::BelowFloor),
            "floor {floor}: one below"
        );
        if floor < i64::MAX as u64 {
            assert!(
                verify_pack(&pack_of(&sk, floor + 1, &["a"]), &keys).is_ok(),
                "floor {floor}: one above"
            );
        }
    }
    // version 0 under a floor of 1, and the largest version under any floor
    assert_eq!(
        verify_pack(&pack_of(&sk, 0, &["a"]), &keys_with_floor(&sk, Some(1))),
        Err(PackError::BelowFloor)
    );
    assert!(verify_pack(
        &pack_of(&sk, i64::MAX as u64, &["a"]),
        &keys_with_floor(&sk, Some(i64::MAX as u64 - 1))
    )
    .is_ok());
}

#[test]
fn the_floor_is_a_property_of_the_version_for_random_floors_and_versions() {
    let sk = new_key();
    let mut rng = Rng(0xF100_0000_0000_0001);
    for _ in 0..cases(400) {
        // the interesting region is near the floor, but the whole range is used too
        let floor = match rng.next() % 3 {
            0 => rng.next() % 50,
            1 => rng.next() % (i64::MAX as u64),
            _ => (i64::MAX as u64) - rng.next() % 50,
        };
        let version = match rng.next() % 4 {
            0 => floor,
            1 => floor.saturating_sub(1 + rng.next() % 3),
            2 => floor.saturating_add(rng.next() % 3).min(i64::MAX as u64),
            _ => rng.next() % (i64::MAX as u64),
        };
        let keys = keys_with_floor(&sk, Some(floor));
        let got = verify_pack(&pack_of(&sk, version, &["a"]), &keys);
        if version >= floor {
            assert!(got.is_ok(), "floor {floor} version {version}: {got:?}");
        } else {
            assert_eq!(
                got,
                Err(PackError::BelowFloor),
                "floor {floor} version {version}"
            );
        }
    }
}

#[test]
fn a_floor_higher_than_every_pack_refuses_them_all_and_installs_nothing() {
    let r = Root::new();
    let sk = new_key();
    let keys = keys_with_floor(&sk, Some(1000));
    let store = r.store();
    for v in [0u64, 1, 2, 10, 500, 999] {
        assert_eq!(
            store.install(&pack_of(&sk, v, &["a"]), &keys),
            Err(PackError::BelowFloor),
            "version {v}"
        );
    }
    assert!(
        !r.packs().exists(),
        "a refused install writes nothing, not even the directory"
    );
    // the same through the drop-box: every file is `.rejected`, the active slot stays empty
    std::fs::create_dir_all(r.incoming()).unwrap();
    std::fs::write(r.incoming().join("a.vpack"), pack_of(&sk, 999, &["a"])).unwrap();
    let results = store.process_incoming(&keys);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].result, Err(PackError::BelowFloor));
    assert!(r.incoming().join("a.vpack.rejected").exists());
    assert!(!r.packs().join(ACTIVE_FILE).exists());
    assert!(!r.packs().join(STATE_FILE).exists());
    assert_eq!(
        store.load_active(&keys).unwrap().map(|p| p.pack_version),
        None
    );
}

#[test]
fn the_floor_holds_on_a_fresh_install_and_after_state_toml_is_deleted() {
    let sk = new_key();
    // CONTROL: with no floor the S3 behaviour stands: a deleted state file lets an older pack back in
    {
        let r = Root::new();
        let keys = keys_with_floor(&sk, None);
        r.store().install(&pack_of(&sk, 7, &["a"]), &keys).unwrap();
        std::fs::remove_file(r.packs().join(STATE_FILE)).unwrap();
        assert!(
            r.store().install(&pack_of(&sk, 3, &["a"]), &keys).is_ok(),
            "without a floor the counter alone is all there is"
        );
    }
    let r = Root::new();
    let keys = keys_with_floor(&sk, Some(5));
    let store = r.store();
    // a fresh install: nothing is on disk, and a vulnerable old pack is still refused
    assert_eq!(
        store.install(&pack_of(&sk, 3, &["a"]), &keys),
        Err(PackError::BelowFloor)
    );
    store.install(&pack_of(&sk, 7, &["a"]), &keys).unwrap();
    // the state file is deleted (a local writer, a wiped directory): the floor is what still holds
    std::fs::remove_file(r.packs().join(STATE_FILE)).unwrap();
    assert_eq!(
        store.install(&pack_of(&sk, 4, &["a"]), &keys),
        Err(PackError::BelowFloor)
    );
    assert_eq!(
        store.install(&pack_of(&sk, 3, &["a"]), &keys),
        Err(PackError::BelowFloor)
    );
    // at and above the floor the deleted counter reads as no counter, as it always did
    assert!(store.install(&pack_of(&sk, 5, &["a"]), &keys).is_ok());
    // and a wiped data directory: the whole `packs/` removed, the same refusal
    let wiped = Root::new();
    assert_eq!(
        wiped.store().install(&pack_of(&sk, 1, &["a"]), &keys),
        Err(PackError::BelowFloor)
    );
}

#[test]
fn the_counter_still_protects_above_the_floor() {
    let r = Root::new();
    let sk = new_key();
    let keys = keys_with_floor(&sk, Some(5));
    let store = r.store();
    store.install(&pack_of(&sk, 9, &["a"]), &keys).unwrap();
    assert_eq!(
        store.install(&pack_of(&sk, 7, &["a"]), &keys),
        Err(PackError::Rollback),
        "above the floor, below the counter: the counter's refusal"
    );
    assert_eq!(
        store.install(&pack_of(&sk, 4, &["a"]), &keys),
        Err(PackError::BelowFloor),
        "below the floor: the floor's refusal, whatever the counter says"
    );
    let same = store.install(&pack_of(&sk, 9, &["a"]), &keys).unwrap();
    assert!(same.unchanged);
    assert_eq!(store.last_seen(), Ok(Some(9)));
}

#[test]
fn a_missing_or_corrupt_state_file_with_a_floor() {
    let r = Root::new();
    let sk = new_key();
    let keys = keys_with_floor(&sk, Some(5));
    let store = r.store();
    store.install(&pack_of(&sk, 8, &["a"]), &keys).unwrap();
    let state = r.packs().join(STATE_FILE);
    // missing: the load repairs the counter from the active pack and the floor is untouched
    std::fs::remove_file(&state).unwrap();
    assert_eq!(store.load_active(&keys).unwrap().unwrap().pack_version, 8);
    assert_eq!(store.last_seen(), Ok(Some(8)));
    // corrupt: nothing is installed or loaded at or above the floor (the counter fails closed) ...
    std::fs::write(&state, "garbage").unwrap();
    assert_eq!(
        store.install(&pack_of(&sk, 9, &["a"]), &keys),
        Err(PackError::State)
    );
    assert_eq!(store.load_active(&keys).unwrap_err(), PackError::State);
    // ... and a pack below the floor is refused as such: the floor is judged first and needs no file
    assert_eq!(
        store.install(&pack_of(&sk, 2, &["a"]), &keys),
        Err(PackError::BelowFloor)
    );
    // an empty state file, and one of the wrong shape, fail closed the same way
    for bad in ["", "last_seen_version = 1\n"] {
        std::fs::write(&state, bad).unwrap();
        assert_eq!(
            store.install(&pack_of(&sk, 9, &["a"]), &keys),
            Err(PackError::State),
            "{bad:?}"
        );
    }
}

#[test]
fn an_active_pack_below_the_floor_of_a_newer_build_is_not_loaded() {
    let r = Root::new();
    let sk = new_key();
    // the pack was installed by a build with no floor
    r.store()
        .install(&pack_of(&sk, 3, &["fresh"]), &keys_with_floor(&sk, None))
        .unwrap();
    // the next build raises the floor above it (the fix that supersedes the pack)
    let newer = keys_with_floor(&sk, Some(4));
    assert_eq!(
        r.store().load_active(&newer).unwrap_err(),
        PackError::BelowFloor
    );
    let loaded = loader::load_with(&r, Ok(newer));
    assert_eq!(
        loaded.pack_active, None,
        "nothing of the old pack is loaded"
    );
    assert!(!loaded.origins.contains_key("fresh"));
    assert_eq!(loaded.rejected.len(), 1, "{:?}", loaded.rejected);
    assert_eq!(loaded.rejected[0].subject, "packs");
    assert!(
        loaded.rejected[0].reason.contains("minimum version"),
        "{}",
        loaded.rejected[0].reason
    );
    // the catalog still stands: the refusal costs the pack only
    assert!(loaded.origins.contains_key("redis"));
    // a pack that meets the floor then replaces it
    r.store()
        .install(&pack_of(&sk, 4, &["fresh"]), &keys_with_floor(&sk, Some(4)))
        .unwrap();
    let again = loader::load_with(&r, Ok(keys_with_floor(&sk, Some(4))));
    assert_eq!(again.pack_active, Some(("testpack".to_string(), 4)));
}

#[test]
fn a_pack_below_the_floor_in_the_drop_box_is_one_named_rejection_and_the_file_is_renamed() {
    let r = Root::new();
    let sk = new_key();
    std::fs::create_dir_all(r.incoming()).unwrap();
    std::fs::write(r.incoming().join("old.vpack"), pack_of(&sk, 2, &["fresh"])).unwrap();
    let loaded = loader::load_with(&r, Ok(keys_with_floor(&sk, Some(3))));
    assert_eq!(loaded.rejected.len(), 1, "{:?}", loaded.rejected);
    assert_eq!(loaded.rejected[0].subject, "packs/incoming/old.vpack");
    assert!(loaded.rejected[0].reason.contains("version floor"));
    assert!(loaded.pack_installed.is_empty());
    assert!(r.incoming().join("old.vpack.rejected").exists());
    assert!(!loaded.origins.contains_key("fresh"));
}

#[test]
fn the_floor_is_judged_after_the_signature_never_before() {
    // a pack that is not signed by a trusted key must never learn the floor from the refusal, and the order
    // of the verification (size, header, key, SIGNATURE, manifest) is the contract
    let trusted = new_key();
    let attacker = new_key();
    let keys = keys_with_floor(&trusted, Some(100));
    assert_eq!(
        verify_pack(&pack_of(&attacker, 1, &["a"]), &keys),
        Err(PackError::BadSignature)
    );
    let mut unknown_kid = pack_of(&trusted, 1, &["a"]);
    unknown_kid.splice(15..17, *b"zz");
    assert!(
        !matches!(verify_pack(&unknown_kid, &keys), Err(PackError::BelowFloor)),
        "an altered pack is refused for its own reason, not for its version"
    );
    assert_eq!(verify_pack(b"not a pack", &keys), Err(PackError::Truncated));
    // the same pack, signed, is refused as below the floor
    assert_eq!(
        verify_pack(&pack_of(&trusted, 1, &["a"]), &keys),
        Err(PackError::BelowFloor)
    );
    // a revoked key stays a revoked key under a floor
    let revoked = PackKeys::parse(&format!(
        "key k1 {}\nrevoke k1\nfloor 100\n",
        hex_encode(trusted.verifying_key().as_bytes())
    ))
    .unwrap();
    assert_eq!(
        verify_pack(&pack_of(&trusted, 200, &["a"]), &revoked),
        Err(PackError::RevokedKey)
    );
}

#[test]
fn a_floor_changes_nothing_else_about_a_pack_that_meets_it() {
    let sk = new_key();
    let keys = keys_with_floor(&sk, Some(2));
    let mut pack = pack_of(&sk, 5, &["a", "b"]);
    assert_eq!(verify_pack(&pack, &keys).unwrap().entries.len(), 2);
    *pack.last_mut().unwrap() ^= 1;
    assert_eq!(verify_pack(&pack, &keys), Err(PackError::EntryHash));
    let mut trailing = pack_of(&sk, 5, &["a"]);
    trailing.push(b'\n');
    assert_eq!(verify_pack(&trailing, &keys), Err(PackError::TrailingBytes));
}

#[test]
fn a_malformed_floor_line_makes_the_whole_list_invalid() {
    let sk = new_key();
    let key = format!("key k1 {}\n", hex_encode(sk.verifying_key().as_bytes()));
    for (why, line) in [
        ("no number", "floor"),
        ("a trailing blank word", "floor 5 6"),
        ("a word", "floor five"),
        ("a sign", "floor +5"),
        ("a negative number", "floor -1"),
        ("a leading zero", "floor 05"),
        ("two zeros", "floor 00"),
        ("a decimal point", "floor 1.5"),
        ("an exponent", "floor 1e3"),
        ("hex", "floor 0x10"),
        ("an underscore", "floor 1_000"),
        ("a comma", "floor 1,000"),
        ("a trailing percent", "floor 5%"),
        ("an empty-looking number", "floor ''"),
        (
            "above the largest TOML integer",
            "floor 9223372036854775808",
        ),
        ("above u64", "floor 18446744073709551616"),
        ("twenty digits", "floor 00000000000000000001"),
        ("an Arabic-Indic digit", "floor \u{0665}"),
        ("a full-width digit", "floor \u{FF15}"),
        ("upper case", "FLOOR 5"),
        ("a capital first letter", "Floor 5"),
        ("a colon", "floor: 5"),
        ("an equals sign", "floor = 5"),
        ("the word with a digit", "floor5"),
        ("a comment after the number", "floor 5 # raised"),
        ("another directive's shape", "floor k1 5"),
        ("a revoke shaped line", "revoke floor 5"),
    ] {
        assert_eq!(
            PackKeys::parse(&format!("{key}{line}\n")),
            Err(PackError::BadKeyList),
            "{why}: {line:?}"
        );
        // and with no key at all: still an invalid list, never "no keys"
        assert_eq!(
            PackKeys::parse(&format!("{line}\n")),
            Err(PackError::BadKeyList),
            "{why} (no key)"
        );
    }
}

#[test]
fn more_than_one_floor_line_makes_the_whole_list_invalid() {
    let sk = new_key();
    let key = format!("key k1 {}\n", hex_encode(sk.verifying_key().as_bytes()));
    for text in [
        format!("{key}floor 1\nfloor 2\n"),
        format!("{key}floor 5\nfloor 5\n"),
        format!("floor 5\n{key}floor 5\n"),
        format!("floor 0\n{key}floor 0\n"),
        format!("floor 9\nrevoke x\nfloor 2\n{key}"),
        format!("{key}floor 7\n# not a second floor\nfloor 8\n"),
    ] {
        assert_eq!(PackKeys::parse(&text), Err(PackError::BadKeyList), "{text}");
    }
    // a comment that mentions a floor is only a comment
    assert_eq!(
        PackKeys::parse(&format!("{key}# floor 7\nfloor 3\n"))
            .unwrap()
            .floor(),
        3
    );
}

#[test]
fn a_malformed_or_repeated_floor_loads_nothing_and_says_so_loudly() {
    let sk = new_key();
    let key = hex_encode(sk.verifying_key().as_bytes());
    for text in [
        format!("key k1 {key}\nfloor nine\n"),
        format!("key k1 {key}\nfloor 1\nfloor 1\n"),
        format!("key k1 {key}\nfloor -3\n"),
    ] {
        let r = Root::new();
        std::fs::create_dir_all(r.incoming()).unwrap();
        let file = r.incoming().join("p.vpack");
        std::fs::write(&file, pack_of(&sk, 50, &["fresh"])).unwrap();
        // the pack is validly signed and far above any floor: it is refused because the LIST is invalid
        let loaded = loader::load_with(&r, PackKeys::parse(&text));
        assert_eq!(loaded.rejected.len(), 1, "{text}: {:?}", loaded.rejected);
        assert_eq!(loaded.rejected[0].subject, "packs");
        assert!(
            loaded.rejected[0].reason.contains("does not parse")
                && loaded.rejected[0].reason.contains("version floor"),
            "{}",
            loaded.rejected[0].reason
        );
        assert!(loaded.pack_installed.is_empty());
        assert!(!loaded.origins.contains_key("fresh"));
        assert!(file.exists(), "nothing is renamed, nothing is installed");
        assert!(!r.packs().join(ACTIVE_FILE).exists());
        assert!(!r.packs().join(STATE_FILE).exists());
    }
}

#[test]
fn a_floor_with_no_key_is_no_key_and_nothing_loads() {
    let sk = new_key();
    let floor_only = PackKeys::parse("floor 3\n").unwrap();
    assert!(floor_only.is_empty());
    assert_eq!(floor_only.floor(), 3);
    assert_eq!(
        verify_pack(&pack_of(&sk, 9, &["a"]), &floor_only),
        Err(PackError::NoKeys)
    );
    let r = Root::new();
    std::fs::create_dir_all(r.incoming()).unwrap();
    std::fs::write(r.incoming().join("p.vpack"), pack_of(&sk, 9, &["a"])).unwrap();
    let loaded = loader::load_with(&r, Ok(floor_only));
    assert_eq!(loaded.rejected.len(), 1);
    assert!(loaded.rejected[0].reason.contains("no pack key"));
}

#[test]
fn the_key_list_of_the_repository_has_no_floor_until_the_owner_sets_one() {
    // OWNER STEP: when a `floor <n>` line is put into agent/collectors/pack-keys.txt (in the same reviewed
    // commit as the fix that supersedes a pack), change the expectation below to that number. The test fails
    // on purpose, like the key pin of pack_tests.rs: it is the review point of a floor change.
    let keys = PackKeys::embedded().expect("the repository's list must parse");
    assert_eq!(
        keys.floor(),
        0,
        "a floor is in the repository: update this test with the owner's step"
    );
    let text = include_str!("../../../collectors/pack-keys.txt");
    let floors = text
        .lines()
        .filter(|l| l.trim_start().starts_with("floor"))
        .count();
    assert_eq!(
        floors, 0,
        "a `floor` line is in the repository: update this test"
    );
    // the explanation of the lever is in the file the owner edits
    assert!(
        text.contains("floor <n>"),
        "pack-keys.txt must explain the floor line to the owner who edits it"
    );
    // one `keys_for` list has the same floor (none) as the parsed repository list
    assert_eq!(keys_for(&[("k1", &new_key())]).floor(), 0);
}

// ── F-12: who may write to the pack directory, who may own a pack ────────────────────────────────

#[cfg(unix)]
mod modes {
    use super::*;
    use crate::adapters::declarative::pack::load_from;
    use crate::adapters::declarative::pack::store::{
        owner_is_trusted, read_regular, writable_by_everyone, Trust,
    };
    use crate::adapters::declarative::pack::{load_with_keys, PackLoad};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    /// The user of this process, as the files of a temporary directory show it.
    fn me(r: &Root) -> u32 {
        std::fs::metadata(r.root.path()).unwrap().uid()
    }

    /// A trust that does not know the owner of `paths`, and, when this process is root (which a trust always
    /// knows), the paths given to another user first so that there is somebody to refuse.
    fn foreign_trust(r: &Root, paths: &[&Path]) -> Trust {
        if me(r) == 0 {
            for p in paths {
                std::os::unix::fs::chown(p, Some(4242), Some(4242)).unwrap();
            }
            Trust::of_user(4243)
        } else {
            Trust::of_user(me(r) + 1)
        }
    }

    fn private_packs(r: &Root) {
        std::fs::create_dir_all(r.packs()).unwrap();
        chmod(&r.packs(), 0o700);
    }

    #[test]
    fn the_owner_and_mode_rules_are_a_table() {
        for (owner, euid, ok) in [
            (0u32, 0u32, true),
            (0, 1000, true),
            (1000, 1000, true),
            (1001, 1000, false),
            (1, 0, false),
            (65534, 1000, false),
            (u32::MAX, 0, false),
            (u32::MAX, u32::MAX, true),
        ] {
            assert_eq!(
                owner_is_trusted(owner, Trust::of_user(euid)),
                ok,
                "owner {owner} euid {euid}"
            );
        }
        for (mode, all) in [
            (0o600u32, false),
            (0o644, false),
            (0o664, false),
            (0o660, false),
            (0o700, false),
            (0o750, false),
            (0o666, true),
            (0o662, true),
            (0o602, true),
            (0o777, true),
            (0o1777, true),
            (0o2755, false),
            (0o100_644, false),
            (0o100_666, true),
            (0o40_700, false),
            (0o40_777, true),
            (0o000, false),
        ] {
            assert_eq!(writable_by_everyone(mode), all, "{mode:o}");
        }
    }

    #[test]
    fn a_world_writable_pack_directory_is_refused_and_nothing_is_read_or_written() {
        let sk = new_key();
        let keys = keys_for(&[("k1", &sk)]);
        for mode in [0o777u32, 0o757, 0o702, 0o1777, 0o772] {
            let r = Root::new();
            private_packs(&r);
            std::fs::create_dir_all(r.incoming()).unwrap();
            let file = r.incoming().join("p.vpack");
            std::fs::write(&file, pack_of(&sk, 1, &["fresh"])).unwrap();
            let before = std::fs::read(&file).unwrap();
            chmod(&r.packs(), mode);
            // the loader's seam: one error with the fixed sentence, nothing installed, nothing renamed
            let out: PackLoad = load_with_keys(&r.packs(), Ok(keys.clone()));
            assert_eq!(
                out.error,
                Some(PackError::Unsafe(
                    "the pack directory is writable by everyone: no pack is read, installed or loaded"
                )),
                "mode {mode:o}"
            );
            assert!(out.definitions.is_empty() && out.incoming.is_empty() && out.active.is_none());
            assert_eq!(std::fs::read(&file).unwrap(), before, "{mode:o}: untouched");
            assert!(!r.incoming().join("p.vpack.done").exists());
            assert!(!r.packs().join(ACTIVE_FILE).exists());
            // the whole loader names it: one loud rejection
            let loaded = loader::load_with(&r, Ok(keys.clone()));
            assert_eq!(loaded.rejected.len(), 1, "{mode:o}: {:?}", loaded.rejected);
            assert_eq!(loaded.rejected[0].subject, "packs");
            assert!(loaded.rejected[0].reason.contains("writable by everyone"));
            assert!(!loaded.origins.contains_key("fresh"));
            // and an install by hand is refused the same way, writing nothing
            assert!(matches!(
                r.store().install(&pack_of(&sk, 1, &["fresh"]), &keys),
                Err(PackError::Unsafe(_))
            ));
            assert!(!r.packs().join(STATE_FILE).exists());
        }
    }

    #[test]
    fn the_store_refuses_a_world_writable_directory_on_every_entry_point() {
        // the loader's seam checks first, but install, load and the drop-box are public too and a later
        // command of the backend (S4) will call them without the seam: each refuses by itself
        let sk = new_key();
        let keys = keys_for(&[("k1", &sk)]);
        let r = Root::new();
        private_packs(&r);
        r.store().install(&pack_of(&sk, 1, &["a"]), &keys).unwrap();
        std::fs::create_dir_all(r.incoming()).unwrap();
        chmod(&r.incoming(), 0o700);
        std::fs::write(r.incoming().join("p.vpack"), pack_of(&sk, 2, &["a"])).unwrap();
        chmod(&r.packs(), 0o777);
        let dir = PackError::Unsafe(
            "the pack directory is writable by everyone: no pack is read, installed or loaded",
        );
        assert_eq!(r.store().load_active(&keys).unwrap_err(), dir);
        assert_eq!(
            r.store().install(&pack_of(&sk, 3, &["a"]), &keys),
            Err(dir.clone())
        );
        let results = r.store().process_incoming(&keys);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].result, Err(dir));
        assert!(
            r.incoming().join("p.vpack").exists(),
            "nothing was renamed or installed"
        );
        assert_eq!(
            r.store().check_dir().unwrap_err(),
            results[0].result.clone().unwrap_err()
        );
    }

    #[test]
    fn a_group_writable_directory_and_the_usual_modes_are_fine() {
        let sk = new_key();
        let keys = keys_for(&[("k1", &sk)]);
        for mode in [0o700u32, 0o750, 0o755, 0o775, 0o770, 0o500, 0o2775] {
            let r = Root::new();
            private_packs(&r);
            std::fs::create_dir_all(r.incoming()).unwrap();
            std::fs::write(r.incoming().join("p.vpack"), pack_of(&sk, 1, &["fresh"])).unwrap();
            chmod(&r.incoming(), 0o700);
            chmod(&r.packs(), mode);
            if mode == 0o500 {
                // not writable even by us: the install would fail to write, the check is what is asked
                assert!(r.store().check_dir().is_ok(), "{mode:o}");
                continue;
            }
            let out = load_with_keys(&r.packs(), Ok(keys.clone()));
            assert_eq!(out.error, None, "mode {mode:o}");
            assert_eq!(
                out.active,
                Some(("testpack".to_string(), 1)),
                "mode {mode:o}"
            );
        }
    }

    #[test]
    fn a_world_writable_drop_box_is_refused_while_the_active_pack_still_loads() {
        let sk = new_key();
        let keys = keys_for(&[("k1", &sk)]);
        let r = Root::new();
        private_packs(&r);
        r.store()
            .install(&pack_of(&sk, 2, &["fresh"]), &keys)
            .unwrap();
        std::fs::create_dir_all(r.incoming()).unwrap();
        let file = r.incoming().join("newer.vpack");
        std::fs::write(&file, pack_of(&sk, 3, &["fresh"])).unwrap();
        chmod(&r.incoming(), 0o777);
        let out = load_with_keys(&r.packs(), Ok(keys.clone()));
        assert_eq!(out.incoming.len(), 1);
        assert_eq!(out.incoming[0].file, INCOMING_DIR);
        assert_eq!(
            out.incoming[0].result,
            Err(PackError::Unsafe(
                "the pack drop-box (incoming/) is writable by everyone: nothing is installed from it"
            ))
        );
        assert!(file.exists(), "the dropped file is left where it was");
        assert!(!r.incoming().join("newer.vpack.done").exists());
        assert_eq!(
            out.active,
            Some(("testpack".to_string(), 2)),
            "the installed pack is unaffected"
        );
        // the loader reports it by the name of the drop-box
        let loaded = loader::load_with(&r, Ok(keys.clone()));
        assert!(loaded
            .rejected
            .iter()
            .any(|x| x.subject == "packs/incoming/incoming"
                && x.reason.contains("writable by everyone")));
        // private again: the file installs
        chmod(&r.incoming(), 0o700);
        let out = load_with_keys(&r.packs(), Ok(keys));
        assert_eq!(out.active, Some(("testpack".to_string(), 3)));
    }

    #[test]
    fn a_pack_file_that_everyone_can_write_is_refused() {
        let sk = new_key();
        let keys = keys_for(&[("k1", &sk)]);
        // the active pack
        let r = Root::new();
        private_packs(&r);
        r.store()
            .install(&pack_of(&sk, 2, &["fresh"]), &keys)
            .unwrap();
        let active = r.packs().join(ACTIVE_FILE);
        chmod(&active, 0o666);
        assert_eq!(
            r.store().load_active(&keys).unwrap_err(),
            PackError::Unsafe("a pack file is writable by everyone and is refused")
        );
        let loaded = loader::load_with(&r, Ok(keys.clone()));
        assert_eq!(loaded.pack_active, None);
        assert!(loaded
            .rejected
            .iter()
            .any(|x| x.reason.contains("writable by everyone")));
        for ok in [0o600u32, 0o644, 0o640, 0o664, 0o660, 0o400] {
            chmod(&active, ok);
            assert!(r.store().load_active(&keys).unwrap().is_some(), "{ok:o}");
        }
        // the state file: refused as unsafe (not as unreadable), for the install and for the load
        let state = r.packs().join(STATE_FILE);
        chmod(&state, 0o666);
        let unsafe_file = PackError::Unsafe("a pack file is writable by everyone and is refused");
        assert_eq!(
            r.store().install(&pack_of(&sk, 9, &["fresh"]), &keys),
            Err(unsafe_file.clone())
        );
        assert_eq!(r.store().load_active(&keys).unwrap_err(), unsafe_file);
        chmod(&state, 0o600);
        assert!(r
            .store()
            .install(&pack_of(&sk, 9, &["fresh"]), &keys)
            .is_ok());
        // a file of the drop-box: refused, named, renamed `.rejected`
        std::fs::create_dir_all(r.incoming()).unwrap();
        chmod(&r.incoming(), 0o700);
        let drop = r.incoming().join("p.vpack");
        std::fs::write(&drop, pack_of(&sk, 10, &["fresh"])).unwrap();
        chmod(&drop, 0o666);
        let results = r.store().process_incoming(&keys);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].result, Err(unsafe_file));
        assert!(r.incoming().join("p.vpack.rejected").exists());
    }

    #[test]
    fn a_pack_file_or_directory_that_belongs_to_somebody_else_is_refused() {
        let sk = new_key();
        let keys = keys_for(&[("k1", &sk)]);
        let r = Root::new();
        private_packs(&r);
        r.store()
            .install(&pack_of(&sk, 2, &["fresh"]), &keys)
            .unwrap();
        std::fs::create_dir_all(r.incoming()).unwrap();
        chmod(&r.incoming(), 0o700);
        let drop = r.incoming().join("p.vpack");
        std::fs::write(&drop, pack_of(&sk, 3, &["fresh"])).unwrap();
        let active = r.packs().join(ACTIVE_FILE);
        let state = r.packs().join(STATE_FILE);
        let own = r.store();
        // the files belong to a user that is not root and is not the one the store trusts
        let trust = foreign_trust(&r, &[&active, &state, &drop]);
        let theirs = PackStore::with_trust(r.packs(), trust);
        let not_owned = PackError::Unsafe(
            "a pack file belongs to neither root nor the agent's user and is refused",
        );
        // the file check itself, on the open file, for every file the store reads
        for file in [&active, &state, &drop] {
            assert_eq!(
                read_regular(file, 1 << 20, trust),
                Err(not_owned.clone()),
                "{}",
                file.display()
            );
        }
        // through the store: as root the directory is root's (trusted) and the FILE is what is refused; as
        // another user the directory is the same user's and is refused first. Either way: refused, as unsafe.
        let refusal = |e: PackError| {
            let PackError::Unsafe(what) = &e else {
                panic!("not an Unsafe refusal: {e:?}")
            };
            assert!(
                what.contains("belongs to neither root nor the agent's user"),
                "{what}"
            );
            if me(&r) == 0 {
                assert_eq!(e, not_owned, "as root it is the file that is refused");
            }
        };
        refusal(theirs.load_active(&keys).unwrap_err());
        refusal(
            theirs
                .install(&pack_of(&sk, 9, &["fresh"]), &keys)
                .unwrap_err(),
        );
        let results = theirs.process_incoming(&keys);
        refusal(results[0].result.clone().unwrap_err());
        // the same files under the trust of their owner (the user the agent would run as) load
        if me(&r) == 0 {
            let owner = PackStore::with_trust(r.packs(), Trust::of_user(4242));
            assert!(owner.load_active(&keys).unwrap().is_some());
        } else {
            assert!(own.load_active(&keys).unwrap().is_some());
        }
        // the directory and the drop-box themselves
        let r2 = Root::new();
        private_packs(&r2);
        std::fs::create_dir_all(r2.incoming()).unwrap();
        chmod(&r2.incoming(), 0o700);
        let trust2 = foreign_trust(&r2, &[&r2.packs()]);
        let dir_store = PackStore::with_trust(r2.packs(), trust2);
        assert_eq!(
            dir_store.check_dir(),
            Err(PackError::Unsafe(
                "the pack directory belongs to neither root nor the agent's user: no pack is read, installed or loaded"
            ))
        );
        assert!(load_from(&dir_store, &keys, PackLoad::default())
            .error
            .is_some());
        let r3 = Root::new();
        private_packs(&r3);
        std::fs::create_dir_all(r3.incoming()).unwrap();
        chmod(&r3.incoming(), 0o700);
        let trust3 = foreign_trust(&r3, &[&r3.incoming()]);
        let box_store = PackStore::with_trust(r3.packs(), trust3);
        // as root only the drop-box was given away (the pack directory is still root's, which a trust always
        // knows) and it is the drop-box that is refused; as another user the pack directory is the same
        // user's and is refused first
        let results = box_store.process_incoming(&keys);
        assert_eq!(results.len(), 1, "{results:?}");
        let Err(PackError::Unsafe(what)) = &results[0].result else {
            panic!("{results:?}")
        };
        if me(&r3) == 0 {
            assert_eq!(
                *what,
                "the pack drop-box (incoming/) belongs to neither root nor the agent's user: nothing is installed from it"
            );
        } else {
            assert!(what.contains("pack directory belongs to neither"), "{what}");
        }
    }

    #[test]
    fn the_agent_makes_the_pack_directory_private() {
        let sk = new_key();
        let keys = keys_for(&[("k1", &sk)]);
        let r = Root::new();
        r.store().install(&pack_of(&sk, 1, &["a"]), &keys).unwrap();
        assert_eq!(
            mode_of(&r.packs()),
            0o700,
            "made by the agent: no umask can widen it"
        );
        // an existing directory is not changed by the agent
        let r2 = Root::new();
        std::fs::create_dir_all(r2.packs()).unwrap();
        chmod(&r2.packs(), 0o755);
        r2.store().install(&pack_of(&sk, 1, &["a"]), &keys).unwrap();
        assert_eq!(mode_of(&r2.packs()), 0o755);
        // the data directory above it keeps the ordinary way of being made
        assert_ne!(mode_of(r.packs().parent().unwrap()), 0o777);
    }

    #[test]
    fn a_directory_that_is_not_there_is_not_judged_and_a_link_is_judged_by_its_target() {
        let r = Root::new();
        assert_eq!(r.store().check_dir(), Ok(()));
        assert!(r
            .store()
            .process_incoming(&keys_for(&[("k1", &new_key())]))
            .is_empty());
        let target = r.root.path().join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::create_dir_all(r.packs().parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, r.packs()).unwrap();
        chmod(&target, 0o777);
        assert!(matches!(r.store().check_dir(), Err(PackError::Unsafe(_))));
        chmod(&target, 0o700);
        assert_eq!(r.store().check_dir(), Ok(()));
    }

    #[test]
    fn the_real_trust_is_this_process_and_root() {
        // a store made the ordinary way trusts the files this process makes (and root's)
        let sk = new_key();
        let keys = keys_for(&[("k1", &sk)]);
        let r = Root::new();
        r.store().install(&pack_of(&sk, 1, &["a"]), &keys).unwrap();
        assert!(r.store().load_active(&keys).unwrap().is_some());
        assert!(owner_is_trusted(me(&r), Trust::current()));
    }
}

// ── F-10: the engine client under a hostile socket ───────────────────────────────────────────────

#[cfg(unix)]
mod engine {
    use super::*;
    use crate::adapters::declarative::discovery::docker::{self, Limits};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// Short bounds, so that every hostile case costs a fraction of a second.
    fn quick() -> Limits {
        Limits {
            step: Duration::from_millis(150),
            total: Duration::from_millis(400),
            ..Limits::default()
        }
    }

    const ONE: &str = r#"[{"Image":"redis:7","Ports":[{"PublicPort":6379}]}]"#;

    fn http(body: &str) -> Vec<u8> {
        format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{body}").into_bytes()
    }

    /// An engine whose behaviour on a connection is `handler`; each connection has a thread of its own.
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

    fn read_request(s: &mut UnixStream) {
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
    }

    /// Run the question on a worker and wait for it for at most `wait`: a regression is a failed test, not
    /// a hung one. Returns the answer and how long it took.
    fn ask(path: &Path, limits: Limits, wait: Duration) -> (Vec<docker::ContainerHint>, Duration) {
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.to_path_buf();
        std::thread::spawn(move || {
            let t = Instant::now();
            let got = docker::containers_within(&p, limits);
            let _ = tx.send((got, t.elapsed()));
        });
        rx.recv_timeout(wait)
            .unwrap_or_else(|_| panic!("the engine client did not return within {wait:?}"))
    }

    #[test]
    fn the_defaults_are_the_documented_bounds() {
        let d = Limits::default();
        assert_eq!(d.step, Duration::from_secs(2));
        assert_eq!(d.total, Duration::from_secs(4));
        assert_eq!(d.max_head, 4096);
        assert_eq!(d.max_response, docker::MAX_BODY_BYTES + 4096);
    }

    #[test]
    fn a_good_answer_is_read_in_one_piece_and_in_pieces() {
        let (path, _d) = serve(|mut s| {
            read_request(&mut s);
            let _ = s.write_all(&http(ONE));
        });
        let (got, took) = ask(&path, quick(), Duration::from_secs(5));
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].image.as_str(), got[0].ports.clone()),
            ("redis", vec![6379])
        );
        assert!(took < Duration::from_millis(300), "{took:?}");
        // the same answer in pieces that arrive a little apart, inside the bound
        let (path, _d2) = serve(|mut s| {
            read_request(&mut s);
            for piece in http(ONE).chunks(20) {
                let _ = s.write_all(piece);
                let _ = s.flush();
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let (got, _) = ask(
            &path,
            Limits {
                total: Duration::from_secs(2),
                ..quick()
            },
            Duration::from_secs(5),
        );
        assert_eq!(got.len(), 1);
    }

    /// Fill the listening queue of `listener` so that a blocking `connect` would wait for ever. Returns the
    /// connections that hold the queue (keep them alive).
    fn fill_queue(listener: &UnixListener, path: &Path) -> Vec<UnixStream> {
        // SAFETY: `listen` on the descriptor of a bound listening socket that is alive here: it only
        // lowers the length of the queue.
        let rc = unsafe { libc::listen(listener.as_raw_fd(), 0) };
        assert_eq!(rc, 0, "the queue length could not be lowered");
        let mut held = Vec::new();
        loop {
            match connect(path, 60) {
                Ok(s) => held.push(s),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                Err(e) => panic!("filling the queue: {e}"),
            }
            assert!(held.len() < 2000, "the queue never filled");
        }
        held
    }

    /// `connect_bounded` on a worker, so that a connect that blocks fails the test instead of hanging it.
    fn connect(path: &Path, ms: u64) -> std::io::Result<UnixStream> {
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(docker::connect_bounded(
                &p,
                Instant::now() + Duration::from_millis(ms),
            ));
        });
        rx.recv_timeout(Duration::from_millis(ms + 5000))
            .unwrap_or_else(|_| panic!("connect_bounded did not return within its bound plus 5 s"))
    }

    #[test]
    fn a_full_listen_queue_never_blocks_the_engine_client() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("full.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let held = fill_queue(&listener, &path);
        assert!(!held.is_empty(), "the queue held at least one connection");
        // the precondition: a further connect really would wait
        let blocked = connect(&path, 80);
        assert_eq!(
            blocked.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::TimedOut)
        );
        // the question ends at its connect bound (the step), not at the end of the world
        let (got, took) = ask(&path, quick(), Duration::from_secs(5));
        assert!(got.is_empty());
        assert!(
            took >= Duration::from_millis(100) && took < Duration::from_millis(700),
            "the connect is bounded by the step: {took:?}"
        );
        // with the default bounds the same socket costs the 2 s step and no more
        let (got, took) = ask(&path, Limits::default(), Duration::from_secs(8));
        assert!(got.is_empty());
        assert!(took < Duration::from_millis(3500), "{took:?}");
        // the queue drains: the client works again
        listener.set_nonblocking(true).unwrap();
        while listener.accept().is_ok() {}
        drop(held);
        assert!(connect(&path, 1000).is_ok());
    }

    #[test]
    fn a_connect_that_cannot_work_fails_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain");
        std::fs::write(&file, "x").unwrap();
        let long = dir.path().join("l".repeat(200));
        let exactly = dir.path().join("e".repeat(110));
        for (why, p) in [
            (
                "a path that is not there",
                PathBuf::from("/nonexistent/docker.sock"),
            ),
            ("a plain file", file.clone()),
            ("a directory", dir.path().to_path_buf()),
            ("an empty path", PathBuf::new()),
            ("a path longer than a socket address", long),
            ("a long path that does not exist", exactly),
            ("a NUL in the path", PathBuf::from("/tmp/a\0b")),
        ] {
            let started = Instant::now();
            let (got, _) = ask(&p, quick(), Duration::from_secs(5));
            assert!(got.is_empty(), "{why}");
            assert!(
                started.elapsed() < Duration::from_millis(300),
                "{why}: {:?}",
                started.elapsed()
            );
            assert!(connect(&p, 50).is_err(), "{why}");
        }
    }

    #[test]
    fn a_path_with_a_nul_never_connects_to_the_socket_it_is_cut_to() {
        // `sockaddr_un` ends a name at the first NUL: a path `<real socket>\0junk` would connect to the real
        // socket if it were copied as it is
        use std::os::unix::ffi::OsStringExt;
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&connections);
        let (path, _d) = serve(move |mut s| {
            seen.fetch_add(1, Ordering::SeqCst);
            read_request(&mut s);
            let _ = s.write_all(&http(ONE));
        });
        // control: the real path works
        assert_eq!(ask(&path, quick(), Duration::from_secs(5)).0.len(), 1);
        let before = connections.load(Ordering::SeqCst);
        let mut bytes = path.clone().into_os_string().into_vec();
        bytes.extend_from_slice(b"\0junk");
        let tricky = PathBuf::from(std::ffi::OsString::from_vec(bytes));
        let (got, _) = ask(&tricky, quick(), Duration::from_secs(5));
        assert!(got.is_empty(), "the NUL path reached the socket before it");
        assert_eq!(
            connections.load(Ordering::SeqCst),
            before,
            "no connection was made"
        );
        assert!(connect(&tricky, 50).is_err());
    }

    #[test]
    fn an_engine_that_accepts_and_never_answers_is_dropped_at_the_bound() {
        let (path, _d) = serve(|mut s| {
            read_request(&mut s);
            std::thread::sleep(Duration::from_secs(10));
        });
        let (got, took) = ask(&path, quick(), Duration::from_secs(5));
        assert!(got.is_empty());
        assert!(
            took >= Duration::from_millis(100) && took < Duration::from_millis(700),
            "{took:?}"
        );
        // one that never even reads the request
        let (path, _d2) = serve(|_s| std::thread::sleep(Duration::from_secs(10)));
        let (got, took) = ask(&path, quick(), Duration::from_secs(5));
        assert!(got.is_empty());
        assert!(took < Duration::from_millis(700), "{took:?}");
    }

    #[test]
    fn an_engine_that_answers_endlessly_is_cut_at_the_cap_and_read_no_further() {
        let sent = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&sent);
        let (path, _d) = serve(move |mut s| {
            read_request(&mut s);
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\n[");
            let block = vec![b'1'; 8192];
            // until the client goes away, or ~64 MiB: a client that read it all would show
            for _ in 0..8192 {
                if s.write_all(&block).is_err() {
                    break;
                }
                counter.fetch_add(block.len(), Ordering::SeqCst);
            }
        });
        let cap = 64 * 1024;
        let limits = Limits {
            max_response: cap,
            ..quick()
        };
        let (got, took) = ask(&path, limits, Duration::from_secs(5));
        assert!(got.is_empty());
        assert!(
            took < Duration::from_millis(400),
            "the cap ends it early: {took:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
        let n = sent.load(Ordering::SeqCst);
        // the cap plus what the kernel buffers hold between the two ends; nowhere near 64 MiB
        assert!(
            n < cap + 1024 * 1024,
            "the engine was read to {n} bytes of an endless answer"
        );
    }

    #[test]
    fn an_engine_that_never_ends_its_head_is_cut_at_the_head_bound() {
        let sent = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&sent);
        let (path, _d) = serve(move |mut s| {
            read_request(&mut s);
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\n");
            let line = vec![b'a'; 1000];
            for _ in 0..8192 {
                if s.write_all(&line).is_err() || s.write_all(b"\r\nX-A: ").is_err() {
                    break;
                }
                counter.fetch_add(line.len(), Ordering::SeqCst);
            }
        });
        let (got, took) = ask(&path, quick(), Duration::from_secs(5));
        assert!(got.is_empty());
        assert!(took < Duration::from_millis(400), "{took:?}");
        std::thread::sleep(Duration::from_millis(200));
        let n = sent.load(Ordering::SeqCst);
        assert!(
            n < 4096 + 1024 * 1024,
            "{n} bytes of a head that never ended were read"
        );
    }

    #[test]
    fn a_slow_answer_gets_the_total_bound_and_not_a_byte_more() {
        // one byte every 40 ms of a valid answer: ~2 s, against a total of 400 ms
        let (path, _d) = serve(|mut s| {
            read_request(&mut s);
            for b in http(ONE) {
                if s.write_all(&[b]).is_err() {
                    break;
                }
                let _ = s.flush();
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let (got, took) = ask(&path, quick(), Duration::from_secs(5));
        assert!(
            got.is_empty(),
            "an answer that is not in by the total bound is no answer"
        );
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_millis(800),
            "{took:?}"
        );
        // a trickle faster than the read bound but slower than the total: the total ends it, not the read
        let limits = Limits {
            step: Duration::from_millis(300),
            total: Duration::from_millis(500),
            ..Limits::default()
        };
        let (got, took) = ask(&path, limits, Duration::from_secs(5));
        assert!(got.is_empty());
        assert!(took < Duration::from_millis(900), "{took:?}");
    }

    #[test]
    fn a_peer_that_closes_early_or_lies_is_no_containers() {
        type Script = fn(&mut UnixStream);
        let scripts: [(&str, Script); 7] = [
            ("closes at once", |_s| {}),
            ("a head and no body", |s| {
                let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
            }),
            ("a truncated body", |s| {
                let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\n[{\"Image\":\"redis");
            }),
            ("half a head", |s| {
                let _ = s.write_all(b"HTTP/1.0 200 OK\r\nContent-");
            }),
            ("a 500", |s| {
                let _ = s.write_all(b"HTTP/1.0 500 Oops\r\n\r\n[{\"Image\":\"redis\"}]");
            }),
            ("a chunk that lies", |s| {
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nxx",
                );
            }),
            ("binary", |s| {
                let _ = s.write_all(&[0u8, 255, 7, 13, 10, 13, 10, 200]);
            }),
        ];
        for (why, script) in scripts {
            let (path, _d) = serve(move |mut s| {
                read_request(&mut s);
                script(&mut s);
            });
            let (got, took) = ask(&path, quick(), Duration::from_secs(5));
            assert!(got.is_empty(), "{why}");
            assert!(took < Duration::from_millis(700), "{why}: {took:?}");
        }
    }

    #[test]
    fn a_plain_body_has_the_same_cap_as_a_chunked_one() {
        let cap = docker::MAX_BODY_BYTES;
        let pad = |n: usize| {
            let mut b = String::from(r#"[{"Image":"redis","Ports":[]}"#);
            b.push_str(&" ".repeat(n - b.len() - 1));
            b.push(']');
            b
        };
        let exact = pad(cap);
        assert_eq!(exact.len(), cap);
        let plain = |body: &str| format!("HTTP/1.0 200 OK\r\n\r\n{body}").into_bytes();
        assert_eq!(
            docker::response_body(&plain(&exact)).map(|b| b.len()),
            Some(cap)
        );
        let over = pad(cap + 1);
        assert!(
            docker::response_body(&plain(&over)).is_none(),
            "one byte over the cap"
        );
        let chunked = |body: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                body.len()
            )
            .into_bytes()
        };
        assert_eq!(
            docker::response_body(&chunked(&exact)).map(|b| b.len()),
            Some(cap)
        );
        assert!(docker::response_body(&chunked(&over)).is_none());
    }

    #[test]
    fn the_client_opens_its_socket_without_blocking_and_never_with_the_std_connect() {
        let text = include_str!("discovery/docker.rs");
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code.contains("UnixStream::connect("),
            "the std connect has no timeout: a full queue holds it for ever"
        );
        assert!(code.contains("O_NONBLOCK") && code.contains("EAGAIN"));
        assert!(code.contains("set_read_timeout") && code.contains("set_write_timeout"));
    }
}

// ── F-13: the catalog's citation and wording notes ───────────────────────────────────────────────

mod catalog_notes {
    use super::super::catalog;
    use super::super::discovery::procfs::Listener;
    use super::super::discovery::suggest;
    use std::net::IpAddr;

    fn text_of(id: &str) -> &'static str {
        catalog::BUILTIN
            .iter()
            .find(|(i, _)| *i == id)
            .unwrap_or_else(|| panic!("no definition {id}"))
            .1
    }

    /// The text of one metric table of a definition (up to the next table header).
    fn table_of(id: &str, metric: &str) -> String {
        let text = text_of(id);
        let head = format!("[metrics.{metric}]");
        let start = text
            .find(&head)
            .unwrap_or_else(|| panic!("{id}: no {head}"));
        let rest = &text[start + head.len()..];
        rest.split("\n[").next().unwrap().to_string()
    }

    fn header_of(id: &str) -> String {
        text_of(id)
            .lines()
            .take_while(|l| l.starts_with('#') || l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn each_cited_page_is_one_that_names_what_the_definition_reads() {
        // (definition, a page that the header must cite, because it lists what the definition reads)
        for (id, cited) in [
            ("php_fpm", "https://www.php.net/manual/en/fpm.status.php"),
            ("rabbitmq", "https://www.rabbitmq.com/docs/http-api-reference"),
            ("docker", "https://github.com/moby/moby/blob/master/daemon/internal/metrics/metrics.go"),
            ("memcached", "https://github.com/prometheus/memcached_exporter/blob/master/pkg/exporter/exporter.go"),
            ("apache", "https://github.com/Lusitaniae/apache_exporter/blob/master/collector/collector.go"),
            ("prometheus", "https://github.com/prometheus/client_golang/blob/main/prometheus/go_collector.go"),
            ("postgres", "https://github.com/prometheus-community/postgres_exporter/blob/master/collector/pg_stat_database.go"),
            ("haproxy", "addons/promex/service-prometheus.c"),
            ("probe_dns", "https://pubs.opengroup.org/onlinepubs/9799919799/functions/getaddrinfo.html"),
        ] {
            assert!(header_of(id).contains(cited), "{id} must cite {cited}");
            assert!(
                text_of(id).contains("Source (public documentation)"),
                "{id} keeps its source line"
            );
        }
    }

    #[test]
    fn what_a_cited_page_does_not_say_is_said_in_the_header() {
        // docker: the page does not list the names; redis: no rule, not checked live; postgres: pg_up
        assert!(header_of("docker").contains("does not list the `engine_daemon_*`"));
        assert!(header_of("redis").contains("gives no naming rule"));
        assert!(header_of("redis").contains("NOT"));
        assert!(
            header_of("postgres").contains("`pg_up`")
                && header_of("postgres").contains("not named on any page")
        );
        assert!(header_of("memcached").contains("README lists no metric"));
        assert!(header_of("haproxy").contains("names the label `state`"));
        assert!(header_of("rabbitmq").contains("not named for this endpoint"));
        assert!(header_of("etcd").contains("typed") || header_of("etcd").contains("types"));
    }

    #[test]
    fn apache_reads_the_name_the_exporters_source_registers_and_says_why() {
        let header = header_of("apache");
        assert!(
            header.contains("`apache_cpu_load`") && header.contains("registers `apache_cpuload`")
        );
        assert!(text_of("apache").contains("expr = \"apache_cpuload\""));
        assert!(!text_of("apache").contains("expr = \"apache_cpu_load\""));
        assert!(header.contains("ExtendedStatus On"));
    }

    #[test]
    fn the_probe_descriptions_say_what_the_numbers_measure() {
        let tls_up = table_of("probe_tls", "reachable");
        assert!(
            tls_up.contains("a certificate was read") && tls_up.contains("status is not judged")
        );
        assert!(!tls_up.contains("1 when the TLS handshake completed"));
        let tls_ms = table_of("probe_tls", "handshake_ms");
        assert!(tls_ms.contains("whole exchange") && tls_ms.contains("not the handshake alone"));
        let tcp_ms = table_of("probe_tcp", "connect_ms");
        assert!(tcp_ms.contains("includes the name lookup"));
        let http_ms = table_of("probe_http", "response_ms");
        assert!(http_ms.contains("response headers") && http_ms.contains("expect_body"));
        let dns = header_of("probe_dns");
        assert!(dns.contains("getaddrinfo") && dns.contains("NOT a DNS query of its own"));
        assert!(dns.contains("A and AAAA") && dns.contains("literal address"));
        assert!(
            !dns.contains("RFC 1035 (https"),
            "the page cited is no longer a DNS RFC the agent does not speak"
        );
        assert!(table_of("probe_dns", "answers").contains("IPv4 and IPv6 together"));
        assert!(table_of("probe_dns", "lookup_ms").contains("getaddrinfo"));
        assert!(table_of("mysql", "queries_per_s").contains("stored programs"));
    }

    fn listener(port: u16, process: Option<&str>) -> Listener {
        Listener {
            addr: IpAddr::from([127, 0, 0, 1]),
            port,
            inode: u64::from(port),
            process: process.map(str::to_string),
        }
    }

    #[test]
    fn an_erlang_process_alone_is_no_rabbitmq_but_its_port_and_its_image_still_are() {
        let defs = catalog::definitions().0;
        // beam.smp is the VM of every Erlang service: CouchDB's port, ejabberd's, a bare one
        for l in [
            listener(5984, Some("beam.smp")),
            listener(5222, Some("beam.smp")),
            listener(7000, Some("beam.smp")),
        ] {
            let s = suggest::suggest(&defs, &[l], &[]);
            assert!(
                s.iter().all(|x| x.definition != "rabbitmq"),
                "an Erlang VM is not evidence of RabbitMQ: {s:?}"
            );
        }
        assert!(
            !text_of("rabbitmq").contains("beam.smp\"]"),
            "no process hint is left"
        );
        // the management port is, with or without the process name (it adds no weight any more)
        for process in [None, Some("beam.smp")] {
            let s = suggest::suggest(&defs, &[listener(15672, process)], &[]);
            let r: Vec<_> = s.iter().filter(|x| x.definition == "rabbitmq").collect();
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].confidence, 30, "the port alone: {process:?}");
            assert_eq!(r[0].evidence, vec!["port"]);
        }
        // and the image
        let c = [super::super::discovery::docker::ContainerHint {
            image: "rabbitmq".into(),
            ports: vec![],
        }];
        let s = suggest::suggest(&defs, &[], &c);
        assert_eq!(s.iter().filter(|x| x.definition == "rabbitmq").count(), 1);
    }

    #[test]
    fn a_php_fpm_that_is_version_8_5_is_found_by_its_process_name() {
        let defs = catalog::definitions().0;
        let s = suggest::suggest(&defs, &[listener(9000, Some("php-fpm8.5"))], &[]);
        let r: Vec<_> = s.iter().filter(|x| x.definition == "php_fpm").collect();
        assert_eq!(r.len(), 1, "{s:?}");
        assert_eq!(r[0].confidence, 50);
        // and the older names are all still there
        for v in [
            "php-fpm",
            "php-fpm8.4",
            "php-fpm8.3",
            "php-fpm8.2",
            "php-fpm8.1",
            "php-fpm8.0",
            "php-fpm7.4",
        ] {
            let s = suggest::suggest(&defs, &[listener(9000, Some(v))], &[]);
            assert!(s.iter().any(|x| x.definition == "php_fpm"), "{v}");
        }
    }
}
