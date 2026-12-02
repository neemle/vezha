//! The offline pack signer, end to end (VEZHA-208 S3): the real `vezha-pack-sign` binary makes a key and
//! builds packs, and the AGENT'S OWN verification (`pack/format.rs`, included here with `#[path]`, the same
//! file the signer includes) reads them. Nothing here commits a key: each test makes its own, in a temporary
//! directory, with the tool.

#![allow(dead_code)]

#[path = "../src/adapters/declarative/pack/format.rs"]
mod format;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use format::{hex_decode_lower, verify_pack, PackError, PackKeys, MAX_ENTRY_BYTES};

fn tool(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vezha-pack-sign"))
        .args(args)
        .output()
        .expect("the signer runs")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

struct Work {
    dir: tempfile::TempDir,
}

impl Work {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    /// A key made by the tool: the key file and the `kid:hex` of its public key.
    fn key(&self, name: &str) -> (PathBuf, String) {
        let file = self.path(name);
        let out = tool(&["keygen", "--out", s(&file)]);
        assert!(out.status.success(), "{}", text(&out));
        let line = String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("public key: ").map(str::to_string))
            .expect("the public key is printed");
        (file, line)
    }
    fn def(&self, name: &str, body: &str) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, body).unwrap();
        p
    }
}

fn def_text(id: &str) -> String {
    format!("schema = 1\nid = \"{id}\"\nname = \"{id}\"\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = \"{id}_total\"\n")
}

fn keys(kid: &str, pubhex: &str) -> PackKeys {
    PackKeys::parse(&format!("key {kid} {pubhex}\n")).unwrap()
}

#[test]
fn keygen_writes_a_private_key_file_once_and_prints_only_the_public_key() {
    let w = Work::new();
    let (file, pubhex) = w.key("k.key");
    assert_eq!(pubhex.len(), 64);
    let private = std::fs::read_to_string(&file).unwrap();
    assert_eq!(private.trim().len(), 64);
    assert!(hex_decode_lower(private.trim()).is_some());
    assert_ne!(private.trim(), pubhex);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // the private key is not on the tool's output; it never overwrites
    let again = tool(&["keygen", "--out", s(&file)]);
    assert!(!again.status.success());
    assert!(!text(&again).contains(private.trim()));
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        private,
        "the key file was not touched"
    );
    let first = tool(&["keygen", "--out", s(&w.path("k2.key"))]);
    assert!(!text(&first).contains(
        &std::fs::read_to_string(w.path("k2.key"))
            .unwrap()
            .trim()
            .to_string()
    ));
    // two keys differ
    let (_, other) = w.key("k3.key");
    assert_ne!(other, pubhex);
}

#[test]
fn a_pack_built_by_the_tool_verifies_with_the_agents_own_reader_and_not_with_another_key() {
    let w = Work::new();
    let (key, pubhex) = w.key("k.key");
    let a = w.def("alpha.toml", &def_text("alpha"));
    let b = w.def("beta.toml", &def_text("beta"));
    let pack = w.path("p.vpack");
    let out = tool(&[
        "build",
        "--key",
        s(&key),
        "--kid",
        "k1",
        "--name",
        "community",
        "--version",
        "7",
        "--out",
        s(&pack),
        s(&b),
        s(&a),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("2 entries, pack_version 7"));
    let bytes = std::fs::read(&pack).unwrap();
    let verified = verify_pack(&bytes, &keys("k1", &pubhex))
        .expect("the agent's reader accepts the tool's pack");
    assert_eq!(
        (
            verified.name.as_str(),
            verified.pack_version,
            verified.kid.as_str()
        ),
        ("community", 7, "k1")
    );
    let names: Vec<&str> = verified.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        ["alpha.toml", "beta.toml"],
        "sorted, whatever the order of the arguments"
    );
    assert_eq!(verified.entries[0].text, def_text("alpha"));
    // another key, another kid, a tampered byte
    let (_, other_pub) = w.key("o.key");
    assert_eq!(
        verify_pack(&bytes, &keys("k1", &other_pub)),
        Err(PackError::BadSignature)
    );
    assert_eq!(
        verify_pack(&bytes, &keys("k2", &pubhex)),
        Err(PackError::UnknownKey)
    );
    let mut bad = bytes.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_pack(&bad, &keys("k1", &pubhex)),
        Err(PackError::EntryHash)
    );
    // the tool's own verify says the same
    let ok = tool(&["verify", "--pubkey", &format!("k1:{pubhex}"), s(&pack)]);
    assert!(ok.status.success(), "{}", text(&ok));
    assert!(text(&ok).contains("OK: pack community version 7 signed by k1: 2 entries"));
    let no = tool(&["verify", "--pubkey", &format!("k1:{other_pub}"), s(&pack)]);
    assert!(!no.status.success());
    assert!(text(&no).contains("NOT VERIFIED"));
    let bad_file = w.path("bad.vpack");
    std::fs::write(&bad_file, &bad).unwrap();
    assert!(
        !tool(&["verify", "--pubkey", &format!("k1:{pubhex}"), s(&bad_file)])
            .status
            .success()
    );
}

#[test]
fn the_same_inputs_give_the_same_pack_bytes() {
    let w = Work::new();
    let (key, _) = w.key("k.key");
    let a = w.def("alpha.toml", &def_text("alpha"));
    let build = |out: &str| {
        let p = w.path(out);
        let o = tool(&[
            "build",
            "--key",
            s(&key),
            "--kid",
            "k1",
            "--name",
            "c",
            "--version",
            "1",
            "--out",
            s(&p),
            s(&a),
        ]);
        assert!(o.status.success(), "{}", text(&o));
        std::fs::read(p).unwrap()
    };
    assert_eq!(
        build("one.vpack"),
        build("two.vpack"),
        "Ed25519 is deterministic and the entries are sorted"
    );
}

#[test]
fn the_tool_refuses_what_the_agent_would_refuse_and_never_overwrites() {
    let w = Work::new();
    let (key, _) = w.key("k.key");
    let good = w.def("alpha.toml", &def_text("alpha"));
    let run = |extra: &[&str]| {
        let mut args = vec![
            "build",
            "--key",
            s(&key),
            "--kid",
            "k1",
            "--name",
            "c",
            "--version",
            "1",
        ];
        args.extend_from_slice(extra);
        tool(&args)
    };
    let out = w.path("o.vpack");
    // a file not named <id>.toml, upper case, a path-like name, an oversize file, an empty one, text that is not UTF-8
    let wrong_name = w.def("Alpha.toml", &def_text("alpha"));
    let txt = w.def("alpha.txt", &def_text("alpha"));
    let big = w.def("big.toml", &"#".repeat(MAX_ENTRY_BYTES + 1));
    let empty = w.def("empty.toml", "");
    let binary = w.path("bin.toml");
    std::fs::write(&binary, [0xffu8, 0xfe, 0x00]).unwrap();
    for bad in [&wrong_name, &txt, &big, &empty, &binary] {
        let o = run(&["--out", s(&out), s(bad)]);
        assert!(!o.status.success(), "{}", bad.display());
        assert!(!out.exists(), "nothing is written for a refused input");
    }
    // the same file twice
    assert!(!run(&["--out", s(&out), s(&good), s(&good)])
        .status
        .success());
    // no file at all, a version that is not a number, one above 2^63-1, a bad kid, a bad pack name
    assert!(!run(&["--out", s(&out)]).status.success());
    let mut args = vec![
        "build",
        "--key",
        s(&key),
        "--kid",
        "k1",
        "--name",
        "c",
        "--version",
        "x",
        "--out",
        s(&out),
        s(&good),
    ];
    assert!(!tool(&args).status.success());
    args[8] = "9223372036854775808";
    assert!(!tool(&args).status.success());
    args[8] = "9223372036854775807";
    assert!(
        tool(&args).status.success(),
        "the largest version of a TOML integer is fine"
    );
    let big_out = w.path("max.vpack");
    args[10] = s(&big_out);
    std::fs::remove_file(&out).unwrap();
    for (kid, name) in [
        ("k 1", "c"),
        ("", "c"),
        ("k1", "C"),
        ("k1", "a/b"),
        ("k1", ""),
    ] {
        let p = w.path("x.vpack");
        let o = tool(&[
            "build",
            "--key",
            s(&key),
            "--kid",
            kid,
            "--name",
            name,
            "--version",
            "1",
            "--out",
            s(&p),
            s(&good),
        ]);
        assert!(!o.status.success(), "{kid:?} {name:?}");
        assert!(!p.exists());
    }
    // an output that exists is never overwritten
    std::fs::write(&out, b"precious").unwrap();
    assert!(!run(&["--out", s(&out), s(&good)]).status.success());
    assert_eq!(std::fs::read(&out).unwrap(), b"precious");
}

#[test]
fn the_tool_refuses_a_key_file_that_is_not_one_or_that_others_can_read() {
    let w = Work::new();
    let good = w.def("alpha.toml", &def_text("alpha"));
    let out = w.path("o.vpack");
    let upper = "A".repeat(64);
    for (name, content) in [
        (
            "short.key",
            "abcd
",
        ),
        ("upper.key", upper.as_str()),
        ("empty.key", ""),
        ("words.key", "not a key at all"),
    ] {
        let k = w.path(name);
        std::fs::write(&k, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let o = tool(&[
            "build",
            "--key",
            s(&k),
            "--kid",
            "k1",
            "--name",
            "c",
            "--version",
            "1",
            "--out",
            s(&out),
            s(&good),
        ]);
        assert!(!o.status.success(), "{name}");
        assert!(!out.exists());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let (key, _) = w.key("open.key");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let o = tool(&["pubkey", "--key", s(&key), "--kid", "k1"]);
        assert!(!o.status.success());
        assert!(text(&o).contains("readable by others"));
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let o = tool(&["pubkey", "--key", s(&key), "--kid", "k1"]);
        assert!(o.status.success());
        assert!(text(&o).starts_with("key k1 "));
    }
}

#[test]
fn usage_errors_exit_non_zero_and_a_key_is_never_taken_from_the_command_line() {
    assert!(!tool(&[]).status.success());
    assert!(!tool(&["frobnicate"]).status.success());
    assert!(!tool(&["keygen"]).status.success());
    let o = tool(&["keygen", "--out", "x", "--secret", "00"]);
    assert!(!o.status.success());
    assert!(text(&o).contains("unknown option"));
    let o = tool(&["build", "--seed", "00"]);
    assert!(!o.status.success());
    assert!(!tool(&["verify", "--pubkey", "nocolon", "p"])
        .status
        .success());
}

/// S3b QA: a key typed on the command line in a form the tool does not take (`--key=HEX`, a bare key where a
/// definition file goes, in either case) is refused AND not printed back: stderr is what a CI log keeps.
#[test]
fn a_key_typed_on_the_command_line_in_any_form_is_never_echoed_back() {
    let w = Work::new();
    let (key, _) = w.key("k.key");
    let private = std::fs::read_to_string(&key).unwrap().trim().to_string();
    let upper = private.to_uppercase();
    let out = w.path("o.vpack");
    for secret in [&private, &upper] {
        let eq = format!("--key={secret}");
        let eq_hex = format!("--key-hex={secret}");
        let attempts: Vec<Vec<&str>> = vec![
            vec!["pubkey", &eq, "--kid", "k1"],
            vec!["pubkey", &eq_hex, "--kid", "k1"],
            vec!["pubkey", "--key", secret, "--kid", "k1"],
            vec![
                "build",
                "--key",
                s(&key),
                "--kid",
                "k1",
                "--name",
                "n",
                "--version",
                "1",
                "--out",
                s(&out),
                secret,
            ],
            vec!["build", "--seed", secret, "--kid", "k1"],
            vec!["verify", "--pubkey", secret, "p"],
        ];
        for args in attempts {
            let o = tool(&args);
            assert!(!o.status.success(), "{args:?}");
            let said = text(&o);
            assert!(!said.contains(secret.as_str()), "echoed: {said}");
            assert!(!said.to_lowercase().contains(&private), "echoed: {said}");
        }
    }
    assert!(!out.exists());
    // an ordinary mistake is still named, so the message stays useful
    let o = tool(&["build", "--bogus", "1"]);
    assert!(text(&o).contains("unknown option --bogus"));
    let o = tool(&["pubkey", "--key=some/file", "--kid", "k1"]);
    assert!(text(&o).contains("unknown option --key"));
    assert!(text(&o).contains("next argument"));
}

// ── VEZHA-208 S3b (the S3 QA's F-11): the signer's hardening ─────────────────────────────────────

fn build_args<'a>(key: &'a str, version: &'a str, out: &'a str, def: &'a str) -> Vec<&'a str> {
    vec![
        "build",
        "--key",
        key,
        "--kid",
        "k1",
        "--name",
        "c",
        "--version",
        version,
        "--out",
        out,
        def,
    ]
}

#[test]
fn min_version_refuses_a_lower_version_and_accepts_the_minimum_and_above() {
    let w = Work::new();
    let (key, pubhex) = w.key("k.key");
    let def = w.def("alpha.toml", &def_text("alpha"));
    let run = |version: &str, min: &str, out: &str| {
        let out = w.path(out);
        let mut a = build_args(s(&key), version, s(&out), s(&def));
        a.extend_from_slice(&["--min-version", min]);
        (tool(&a), out)
    };
    // one below, far below, version 0 under a minimum of 1: refused, nothing written, nothing signed
    for (v, m) in [("6", "7"), ("0", "1"), ("1", "9223372036854775807")] {
        let (o, out) = run(v, m, &format!("lo-{v}-{m}.vpack"));
        assert!(!o.status.success(), "{v} under {m}");
        assert!(text(&o).contains("below --min-version"), "{}", text(&o));
        assert!(!out.exists(), "no pack for a version below the minimum");
    }
    // the minimum itself and above
    for (v, m) in [
        ("7", "7"),
        ("8", "7"),
        ("0", "0"),
        ("9223372036854775807", "9223372036854775807"),
    ] {
        let (o, out) = run(v, m, &format!("ok-{v}-{m}.vpack"));
        assert!(o.status.success(), "{v} under {m}: {}", text(&o));
        let p = verify_pack(&std::fs::read(&out).unwrap(), &keys("k1", &pubhex)).unwrap();
        assert_eq!(p.pack_version, v.parse::<u64>().unwrap());
    }
    // a minimum that is not a number is a usage error, never read as 0
    for bad in [
        "x",
        "-1",
        "1.5",
        "",
        "9223372036854775808x",
        "18446744073709551616",
    ] {
        let (o, out) = run("5", bad, "bad.vpack");
        assert!(!o.status.success(), "{bad:?}");
        assert!(!out.exists());
    }
    // without the option nothing is checked (the old behaviour)
    let out = w.path("plain.vpack");
    assert!(tool(&build_args(s(&key), "1", s(&out), s(&def)))
        .status
        .success());
    // the option twice is refused
    let out2 = w.path("twice.vpack");
    let mut a = build_args(s(&key), "9", s(&out2), s(&def));
    a.extend_from_slice(&["--min-version", "1", "--min-version", "2"]);
    assert!(!tool(&a).status.success());
    assert!(!out2.exists());
}

#[test]
fn verify_with_a_floor_applies_the_floor_an_agent_of_the_build_would() {
    let w = Work::new();
    let (key, pubhex) = w.key("k.key");
    let def = w.def("alpha.toml", &def_text("alpha"));
    let pack = w.path("p.vpack");
    assert!(tool(&build_args(s(&key), "3", s(&pack), s(&def)))
        .status
        .success());
    let spec = format!("k1:{pubhex}");
    let v = |floor: Option<&str>| {
        let mut a = vec!["verify", "--pubkey", spec.as_str()];
        if let Some(f) = floor {
            a.extend_from_slice(&["--floor", f]);
        }
        a.push(s(&pack));
        tool(&a)
    };
    assert!(v(None).status.success());
    assert!(v(Some("0")).status.success());
    assert!(v(Some("3")).status.success(), "the pack at the floor");
    let below = v(Some("4"));
    assert!(!below.status.success());
    assert!(text(&below).contains("NOT VERIFIED") && text(&below).contains("version floor"));
    for bad in ["x", "-1", "03", "9223372036854775808"] {
        assert!(!v(Some(bad)).status.success(), "{bad:?}");
    }
}

#[test]
fn keygen_asks_the_operating_system_for_the_seed_and_two_hundred_keys_differ() {
    // the seed is `getrandom` (OsRng), not a thread generator: pinned in the text of the tool, and the
    // keys of many runs are all different (a stuck or seeded generator would repeat)
    let src = include_str!("../tools/pack_sign.rs");
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(code.contains("OsRng") && code.contains("try_fill_bytes"));
    for banned in [
        "rand::random",
        "thread_rng",
        "rand::rng(",
        "StdRng",
        "SmallRng",
        "seed_from_u64",
    ] {
        assert!(!code.contains(banned), "the signer names {banned}");
    }
    let w = Work::new();
    let mut seen = std::collections::HashSet::new();
    for i in 0..200 {
        let f = w.path(&format!("k{i}.key"));
        let o = tool(&["keygen", "--out", s(&f)]);
        assert!(o.status.success(), "{}", text(&o));
        let private = std::fs::read_to_string(&f).unwrap().trim().to_string();
        assert_eq!(private.len(), 64);
        assert!(seen.insert(private), "a repeated key");
    }
}

#[cfg(unix)]
mod keyfile {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn pubkey(key: &Path) -> Output {
        tool(&["pubkey", "--key", s(key), "--kid", "k1"])
    }

    #[test]
    fn only_a_private_0600_file_is_a_key() {
        let w = Work::new();
        let (key, _) = w.key("k.key");
        let chmod =
            |m: u32| std::fs::set_permissions(&key, std::fs::Permissions::from_mode(m)).unwrap();
        // refused: anybody else's read or write, a wider or narrower owner mode, special bits
        for (mode, said) in [
            (0o644u32, "readable by others"),
            (0o640, "readable by others"),
            (0o604, "readable by others"),
            (0o660, "readable by others"),
            (0o666, "readable by others"),
            (0o777, "readable by others"),
            (0o602, "readable by others"),
            (0o620, "readable by others"),
            (0o700, "mode 0600 exactly"),
            (0o400, "mode 0600 exactly"),
            (0o200, "mode 0600 exactly|permission denied"),
            (0o500, "mode 0600 exactly"),
            (0o000, "mode 0600 exactly|permission denied"),
            (0o4600, "mode 0600 exactly"),
            (0o1600, "mode 0600 exactly"),
        ] {
            chmod(mode);
            let o = pubkey(&key);
            assert!(!o.status.success(), "mode {mode:o}");
            assert!(
                said.split('|').any(|s| text(&o).contains(s)),
                "mode {mode:o}: {}",
                text(&o)
            );
            assert!(
                !text(&o).starts_with("key k1"),
                "no key line for mode {mode:o}"
            );
        }
        chmod(0o600);
        let o = pubkey(&key);
        assert!(o.status.success(), "{}", text(&o));
        assert!(text(&o).starts_with("key k1 "));
    }

    #[test]
    fn the_file_is_what_is_judged_not_the_directory_it_is_in() {
        let w = Work::new();
        let (key, _) = w.key("k.key");
        std::fs::set_permissions(w.dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!pubkey(&key).status.success());
    }

    #[test]
    fn a_key_file_that_belongs_to_another_user_is_refused() {
        let w = Work::new();
        let (key, _) = w.key("k.key");
        let me = std::fs::metadata(&key).unwrap().uid();
        if me != 0 {
            // only root can give a file away; a non-root run has no second user to test with, and says so
            eprintln!("skipped: not root, so no file of another user can be made");
            return;
        }
        std::os::unix::fs::chown(&key, Some(4242), Some(4242)).unwrap();
        let o = pubkey(&key);
        assert!(!o.status.success());
        assert!(text(&o).contains("belongs to another user"), "{}", text(&o));
        // and it is not read for a build either
        let def = w.def("alpha.toml", &def_text("alpha"));
        let out = w.path("o.vpack");
        assert!(!tool(&build_args(s(&key), "1", s(&out), s(&def)))
            .status
            .success());
        assert!(!out.exists());
    }

    #[test]
    fn a_link_a_pipe_a_directory_and_a_big_file_are_not_a_key() {
        let w = Work::new();
        let (key, _) = w.key("k.key");
        // a link to a perfectly good key is refused: the link itself is not followed
        let link = w.path("link.key");
        std::os::unix::fs::symlink(&key, &link).unwrap();
        let o = pubkey(&link);
        assert!(!o.status.success(), "a symbolic link must not be followed");
        // a FIFO (the open must not block) and a directory
        let fifo = w.path("fifo.key");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if matches!(made, Ok(st) if st.success()) {
            std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600)).unwrap();
            let o = pubkey(&fifo);
            assert!(!o.status.success());
            assert!(text(&o).contains("not a regular file"), "{}", text(&o));
        }
        assert!(!pubkey(w.dir.path()).status.success());
        // a file of the right mode that is far too big, and one with junk after the key
        let big = w.path("big.key");
        std::fs::write(&big, format!("{}\n{}", "a".repeat(64), "b".repeat(10_000))).unwrap();
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!pubkey(&big).status.success());
        let junk = w.path("junk.key");
        std::fs::write(&junk, format!("{}\nmore\n", "a".repeat(64))).unwrap();
        std::fs::set_permissions(&junk, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!pubkey(&junk).status.success());
        // a key with a trailing newline and with CRLF is the same key
        let private = std::fs::read_to_string(&key).unwrap();
        let crlf = w.path("crlf.key");
        std::fs::write(&crlf, format!("{}\r\n", private.trim())).unwrap();
        std::fs::set_permissions(&crlf, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (a, b) = (pubkey(&key), pubkey(&crlf));
        assert!(a.status.success() && b.status.success());
        assert_eq!(text(&a), text(&b));
    }

    #[test]
    fn a_key_is_never_taken_from_the_command_line_and_never_echoed() {
        let w = Work::new();
        let (key, pubhex) = w.key("k.key");
        let private = std::fs::read_to_string(&key).unwrap().trim().to_string();
        let def = w.def("alpha.toml", &def_text("alpha"));
        let out = w.path("o.vpack");
        // the key itself as the value of --key
        for a in [
            vec!["pubkey", "--key", private.as_str(), "--kid", "k1"],
            vec![
                "build",
                "--key",
                private.as_str(),
                "--kid",
                "k1",
                "--name",
                "c",
                "--version",
                "1",
                "--out",
                s(&out),
                s(&def),
            ],
        ] {
            let o = tool(&a);
            assert!(!o.status.success());
            assert!(text(&o).contains("never the key itself"), "{}", text(&o));
            assert!(!text(&o).contains(&private), "the key was repeated");
            assert!(!out.exists());
        }
        // an option that would carry a key is an unknown option, and the value is not repeated
        for flag in [
            "--key-hex",
            "--seed",
            "--private-key",
            "--secret",
            "--key-env",
            "--privkey",
        ] {
            for cmd in ["pubkey", "build", "keygen", "verify"] {
                let o = tool(&[cmd, flag, private.as_str(), "--kid", "k1"]);
                assert!(!o.status.success(), "{cmd} {flag}");
                assert!(
                    text(&o).contains("unknown option"),
                    "{cmd} {flag}: {}",
                    text(&o)
                );
                assert!(
                    !text(&o).contains(&private),
                    "{cmd} {flag}: the key was repeated"
                );
            }
        }
        // the environment is not consulted either
        let o = Command::new(env!("CARGO_BIN_EXE_vezha-pack-sign"))
            .env("VEZHA_PACK_KEY", &private)
            .env("PACK_KEY", &private)
            .env("KEY", &private)
            .args(["pubkey", "--kid", "k1"])
            .output()
            .unwrap();
        assert!(!o.status.success());
        assert!(!text(&o).contains(&private));
        // the public key, by the way, is what the tool prints
        assert!(text(&pubkey(&key)).contains(&pubhex));
    }

    #[test]
    fn the_key_file_is_judged_before_a_byte_of_it_is_used() {
        // a 0644 file with a perfectly good key still signs nothing
        let w = Work::new();
        let (key, _) = w.key("k.key");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let def = w.def("alpha.toml", &def_text("alpha"));
        let out = w.path("o.vpack");
        let o = tool(&build_args(s(&key), "1", s(&out), s(&def)));
        assert!(!o.status.success());
        assert!(!out.exists());
        assert!(text(&o).contains("readable by others"));
    }
}
