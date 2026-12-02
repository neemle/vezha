//! `vezha-pack-sign`: the OFFLINE signer of definition packs (VEZHA-208 S3). A small tool for the owner of the
//! pack key; it is not part of the agent, is not installed on hosts and is not run by CI with a real key.
//!
//! ```text
//! vezha-pack-sign keygen  --out KEYFILE                       a new key pair; the PRIVATE key goes to KEYFILE
//! vezha-pack-sign pubkey  --key KEYFILE --kid KID             the line to put into agent/collectors/pack-keys.txt
//! vezha-pack-sign build   --key KEYFILE --kid KID --name NAME --version N [--min-version M] --out PACK DEFINITION.toml...
//! vezha-pack-sign verify  --pubkey KID:HEX [--floor N] PACK   the check an agent makes, with one public key
//! ```
//!
//! `--min-version M` makes `build` refuse a version below M (pass the `floor` of the build's `pack-keys.txt`, or the
//! version after the last one shipped, so a typo cannot sign a pack that every agent would refuse or, worse, one that
//! an agent without a state file would take back). `verify --floor N` applies the same floor an agent has.
//!
//! The container, the signed message and the verification are the agent's own file
//! (`agent/src/adapters/declarative/pack/format.rs`, included here with `#[path]`): the signer and the
//! verifier cannot disagree about a byte. A definition file must be named `<id>.toml`; the agent itself
//! checks what is IN the definitions (the schema, the content policy) when it installs the pack, so run
//! `build` and then try the pack on a test agent before shipping it.
//!
//! The private key is 32 bytes read straight from the operating system's random source (`OsRng`, the
//! `getrandom` call: not a thread generator), written as 64 lowercase hex characters to a file created NEW
//! with mode 0600 (`keygen` never overwrites). The tool takes the key only from a FILE that it opened without
//! following a link, that is a regular file, is owned by the user who runs the tool and has mode 0600 exactly;
//! it refuses anything else (a key that others can read or write, another user's file, a link). It never
//! prints the key, never reads it from the command line (an argument shows in `ps` and in the shell history:
//! `--key` takes a path, and a value that looks like a key is refused) or the environment, and writes it
//! nowhere else. Generate it on an offline machine, keep it off CI, build hosts and images, and back it up
//! like any signing key.
//!
//! AT REST the file is plain hex: that is the format, kept. Keep it on an encrypted volume, or keep only an
//! encrypted copy (`age -p`, `gpg --symmetric`) and decrypt it to a memory-backed directory (a 0700 `tmpfs`
//! directory, file mode 0600) only for the minutes it takes to sign, then delete it. (An owner
//! recommendation: the tool cannot enforce it.)

#![allow(dead_code)] // the shared file carries more than the tool uses (the agent's own error classes, the key list)

#[path = "../src/adapters/declarative/pack/format.rs"]
mod format;

use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use format::{
    build_pack, entry_name_ok, hex_decode_lower, hex_encode, verify_pack, PackKeys, MAX_ENTRY_BYTES,
};
use rand::TryRngCore;

const USAGE: &str = "usage:
  vezha-pack-sign keygen --out KEYFILE
  vezha-pack-sign pubkey --key KEYFILE --kid KID
  vezha-pack-sign build  --key KEYFILE --kid KID --name NAME --version N [--min-version M] --out PACK DEFINITION.toml...
  vezha-pack-sign verify --pubkey KID:HEX [--floor N] PACK";

fn fail(message: &str) -> ! {
    eprintln!("vezha-pack-sign: {message}");
    std::process::exit(1);
}

/// An argument as it may be shown in a message: one that looks like a key (32 or more hex characters, in
/// either case) or that is very long is never repeated (VEZHA-208 S3b QA: `--key=<hex>` and a key given
/// where a file name goes were echoed).
fn shown(arg: &str) -> String {
    let hexish = arg.len() >= 32 && arg.bytes().all(|b| b.is_ascii_hexdigit());
    if hexish || arg.len() > 64 || arg.contains(['\n', '\0']) {
        "<value not shown>".to_string()
    } else {
        arg.to_string()
    }
}

/// `--flag value` pairs and the positional rest.
fn parse(args: &[String], flags: &[&str]) -> (Vec<(String, String)>, Vec<String>) {
    let mut named = Vec::new();
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            if !flags.contains(&name) {
                // `--key=VALUE` is an unknown option (a value goes in the next argument): only the part
                // before an `=` is named, so a key typed this way is not printed back
                let named_part = name.split('=').next().unwrap_or(name);
                let hint = if name.contains('=') {
                    " (the value is the next argument: --option VALUE, not --option=VALUE)"
                } else {
                    ""
                };
                fail(&format!(
                    "unknown option --{}{hint}\n{USAGE}",
                    shown(named_part)
                ));
            }
            let Some(value) = it.next() else {
                fail(&format!("--{name} needs a value\n{USAGE}"));
            };
            named.push((name.to_string(), value.clone()));
        } else {
            rest.push(a.clone());
        }
    }
    (named, rest)
}

fn flag<'a>(named: &'a [(String, String)], name: &str) -> &'a str {
    let mut found = named.iter().filter(|(n, _)| n == name);
    let first = found
        .next()
        .unwrap_or_else(|| fail(&format!("--{name} is required\n{USAGE}")));
    if found.next().is_some() {
        fail(&format!("--{name} is given twice"));
    }
    &first.1
}

/// The most a key file may hold: 64 hex characters and a newline, with room for a blank or two.
const MAX_KEY_FILE_BYTES: u64 = 256;

fn read_key(path: &Path) -> SigningKey {
    // a key on the command line is a key in `ps` and in the shell history: `--key` is a PATH. A value that
    // is a key (64 lowercase hex) is refused without being repeated.
    if path
        .to_str()
        .is_some_and(|s| s.len() == 64 && hex_decode_lower(s).is_some())
    {
        fail("--key is the path of a key FILE, never the key itself: nothing was read");
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // a link is never followed, and a FIFO does not block the open
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .unwrap_or_else(|e| fail(&format!("cannot open the key file: {}", e.kind())));
    let meta = file
        .metadata()
        .unwrap_or_else(|e| fail(&format!("cannot read the key file: {}", e.kind())));
    if !meta.is_file() {
        fail("the key file is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // judged on the OPEN file, so that the file that is checked is the file that is read
        if meta.uid() != nix::unistd::geteuid().as_raw() {
            fail("the key file belongs to another user: it must be owned by the user who runs the tool");
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o077 != 0 {
            fail("the key file is readable by others: chmod 600 it (or make a new key)");
        }
        if mode != 0o600 {
            fail("the key file must have mode 0600 exactly: chmod 600 it");
        }
    }
    if meta.len() > MAX_KEY_FILE_BYTES {
        fail("the key file is not 64 lowercase hex characters");
    }
    let mut text = String::new();
    std::io::Read::read_to_string(
        &mut std::io::Read::take(&file, MAX_KEY_FILE_BYTES + 1),
        &mut text,
    )
    .unwrap_or_else(|e| fail(&format!("cannot read the key file: {}", e.kind())));
    let seed: [u8; 32] = hex_decode_lower(text.trim())
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| fail("the key file is not 64 lowercase hex characters"));
    SigningKey::from_bytes(&seed)
}

/// Create `path` NEW (never overwrite), private from its first byte.
fn create_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = args.split_first() else {
        fail(USAGE);
    };
    match command.as_str() {
        "keygen" => {
            let (named, extra) = parse(rest, &["out"]);
            if !extra.is_empty() {
                fail(USAGE);
            }
            let out = PathBuf::from(flag(&named, "out"));
            // the seed of a signing key comes straight from the operating system's random source
            // (`getrandom`), not from a generator that was seeded once and kept
            let mut seed = [0u8; 32];
            rand::rngs::OsRng
                .try_fill_bytes(&mut seed)
                .unwrap_or_else(|_| fail("the operating system's random source is not available"));
            let key = SigningKey::from_bytes(&seed);
            let mut file = create_new_private(&out).unwrap_or_else(|e| {
                fail(&format!(
                    "cannot create the key file (it must not exist): {}",
                    e.kind()
                ))
            });
            file.write_all(format!("{}\n", hex_encode(&seed)).as_bytes())
                .and_then(|()| file.sync_all())
                .unwrap_or_else(|e| fail(&format!("cannot write the key file: {}", e.kind())));
            println!("public key: {}", hex_encode(key.verifying_key().as_bytes()));
            println!("add this line to agent/collectors/pack-keys.txt (choose the key id):");
            println!("key <kid> {}", hex_encode(key.verifying_key().as_bytes()));
            println!("the PRIVATE key is in the key file only: keep it offline and back it up");
        }
        "pubkey" => {
            let (named, extra) = parse(rest, &["key", "kid"]);
            if !extra.is_empty() {
                fail(USAGE);
            }
            let kid = flag(&named, "kid");
            if !format::kid_ok(kid) {
                fail("the key id is not [A-Za-z0-9._-]{1,32}");
            }
            let key = read_key(Path::new(flag(&named, "key")));
            println!("key {kid} {}", hex_encode(key.verifying_key().as_bytes()));
        }
        "build" => {
            let (named, files) = parse(
                rest,
                &["key", "kid", "name", "version", "min-version", "out"],
            );
            if files.is_empty() {
                fail(&format!("no definition file given\n{USAGE}"));
            }
            let kid = flag(&named, "kid");
            let version: u64 = flag(&named, "version")
                .parse()
                .unwrap_or_else(|_| fail("--version is a whole number"));
            // asked for, the tool refuses a version below the minimum BEFORE it reads the key
            if named.iter().any(|(n, _)| n == "min-version") {
                let min: u64 = flag(&named, "min-version")
                    .parse()
                    .unwrap_or_else(|_| fail("--min-version is a whole number"));
                if version < min {
                    fail(&format!(
                        "--version {version} is below --min-version {min}: no pack was built"
                    ));
                }
            }
            let key = read_key(Path::new(flag(&named, "key")));
            let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
            for file in &files {
                let path = Path::new(file);
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if !entry_name_ok(&name) {
                    fail(&format!(
                        "{}: a definition file is named <id>.toml, [a-z][a-z0-9_]{{0,47}}",
                        shown(&name)
                    ));
                }
                let meta = std::fs::symlink_metadata(path)
                    .unwrap_or_else(|e| fail(&format!("{name}: {}", e.kind())));
                if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ENTRY_BYTES as u64 {
                    fail(&format!(
                        "{name}: not a regular file of 1 to {MAX_ENTRY_BYTES} bytes"
                    ));
                }
                let bytes =
                    std::fs::read(path).unwrap_or_else(|e| fail(&format!("{name}: {}", e.kind())));
                if std::str::from_utf8(&bytes).is_err() {
                    fail(&format!("{name}: not UTF-8 text"));
                }
                if entries.iter().any(|(n, _)| *n == name) {
                    fail(&format!("{name}: given twice"));
                }
                entries.push((name, bytes));
            }
            let pack = build_pack(&key, kid, flag(&named, "name"), version, &entries)
                .unwrap_or_else(|e| fail(&e));
            // the signer checks its own work with the agent's verifier before it writes a byte
            let keys = PackKeys::parse(&format!(
                "key {kid} {}\n",
                hex_encode(key.verifying_key().as_bytes())
            ))
            .unwrap_or_else(|e| fail(e.class()));
            if let Err(e) = verify_pack(&pack, &keys) {
                fail(&format!(
                    "the pack just built does not verify: {}",
                    e.class()
                ));
            }
            let out = PathBuf::from(flag(&named, "out"));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out)
                .unwrap_or_else(|e| {
                    fail(&format!(
                        "cannot create the output (it must not exist): {}",
                        e.kind()
                    ))
                });
            file.write_all(&pack)
                .and_then(|()| file.sync_all())
                .unwrap_or_else(|e| fail(&format!("cannot write the output: {}", e.kind())));
            println!(
                "{}: {} entries, pack_version {version}, {} bytes",
                out.display(),
                entries.len(),
                pack.len()
            );
        }
        "verify" => {
            let (named, files) = parse(rest, &["pubkey", "floor"]);
            let [pack_path] = files.as_slice() else {
                fail(USAGE);
            };
            let spec = flag(&named, "pubkey");
            let Some((kid, hex)) = spec.split_once(':') else {
                fail("--pubkey is KID:HEX");
            };
            // the floor an agent of the build would have (the `floor` line of pack-keys.txt), when given
            let floor_line = if named.iter().any(|(n, _)| n == "floor") {
                format!("floor {}\n", flag(&named, "floor"))
            } else {
                String::new()
            };
            let keys = PackKeys::parse(&format!("key {kid} {hex}\n{floor_line}"))
                .unwrap_or_else(|e| fail(e.class()));
            let meta = std::fs::metadata(pack_path)
                .unwrap_or_else(|e| fail(&format!("cannot read the pack: {}", e.kind())));
            if !meta.is_file() || meta.len() > format::MAX_PACK_BYTES as u64 {
                fail("the pack is not a regular file within the size limit");
            }
            let bytes = std::fs::read(pack_path)
                .unwrap_or_else(|e| fail(&format!("cannot read the pack: {}", e.kind())));
            match verify_pack(&bytes, &keys) {
                Ok(p) => {
                    println!(
                        "OK: pack {} version {} signed by {}: {} entries",
                        p.name,
                        p.pack_version,
                        p.kid,
                        p.entries.len()
                    );
                    for e in &p.entries {
                        println!("  {} ({} bytes)", e.name, e.text.len());
                    }
                }
                Err(e) => fail(&format!("NOT VERIFIED: {}", e.class())),
            }
        }
        _ => fail(USAGE),
    }
}
