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
