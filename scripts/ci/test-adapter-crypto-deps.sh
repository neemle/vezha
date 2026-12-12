#!/usr/bin/env bash
# Self-test of scripts/ci/check-adapter-crypto-deps.sh (VEZHA-208 S7b-2): the dependency and safety rule of the secret cipher crate against PLANTED evasions.
# The real tree must pass; every plant below must make the script fail (for the reason it names); a few harmless variants must keep it green (no false alarm
# on the shapes the crate really has).
#
#   test-adapter-crypto-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifests, the lock and the sources of the crate through CRYPTO_ADAPTER_DEPS_ROOT, so the working tree
# is never touched; no compile, no cargo. Needs bash, awk, sed and python3 (3.11+, tomllib). Exit 0 when every case behaves as expected.
#
# What the script does NOT see (documented, not asserted here): a weakened primitive that keeps every pinned text (the battery of the crate pins the behaviour: the
# known-answer vectors, the tamper and context tests, src/kat_tests.rs and src/battery_tests.rs); a feature of an allowed crate that is not in this crate's manifest
# (the --cargo-tree mode's job: it reads the features cargo resolves).
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${CRYPTO_ADAPTER_DEPS_SCRIPT:-$root/scripts/ci/check-adapter-crypto-deps.sh}   # the override is for the mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-adapter-crypto"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-adapter-crypto-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-adapter-crypto"
ws="$p/rust-backend/Cargo.toml"
lock="$p/rust-backend/Cargo.lock"
adapter="$d/Cargo.toml"
backend="$p/rust-backend/crates/vezha-backend/Cargo.toml"
aead="$d/src/aead.rs"
cipher="$d/src/cipher.rs"
envelope="$d/src/envelope.rs"
keys="$d/src/keys.rs"
libs="$d/src/lib.rs"
fail=0
total=0

reset() {
  rm -rf "$p"
  mkdir -p "$d" "$p/rust-backend/.cargo"
  cp "$root/rust-backend/Cargo.lock" "$lock"
  cp "$root/rust-backend/Cargo.toml" "$ws"
  cp -r "$src_crate/src" "$d/src"
  cp "$src_crate/Cargo.toml" "$adapter"
  local other name
  for other in "$root"/rust-backend/crates/*/Cargo.toml; do
    name=$(basename "$(dirname "$other")")
    [ "$name" = vezha-adapter-crypto ] && continue
    mkdir -p "$p/rust-backend/crates/$name/src"
    cp "$other" "$p/rust-backend/crates/$name/Cargo.toml"
  done
  [ ! -f "$root/rust-backend/.cargo/config.toml" ] || cp "$root/rust-backend/.cargo/config.toml" "$p/rust-backend/.cargo/config.toml"
}

run() {
  out=$(CRYPTO_ADAPTER_DEPS_ROOT="$p" bash "$script" 2>&1)
  rc=$?
}
check() {
  local name=$1 want=$2 needle=${3:-}
  total=$((total + 1))
  run
  if [ "$want" = green ]; then
    if [ "$rc" -eq 0 ]; then echo "ok   green: $name"; else echo "FAIL green: $name (exit $rc): $(printf '%s' "$out" | head -n 2)"; fail=$((fail + 1)); fi
  elif [ "$rc" -eq 1 ] && { [ -z "$needle" ] || printf '%s' "$out" | grep -qF -- "$needle"; }; then
    echo "ok   red:   $name"
  else
    echo "FAIL red:   $name (exit $rc, needle '$needle'): $(printf '%s' "$out" | head -n 3)"
    fail=$((fail + 1))
  fi
}
add_line() { sed -i "/^\[$2\]\$/a $3" "$1"; }
lock_add_package() { printf '\n[[package]]\nname = "%s"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' "$1" >>"$lock"; }
lock_add_dep() {
  awk -v pkg="$1" -v dep="$2" '
    $0 == "name = \"" pkg "\"" { f = 1 }
    f && /^dependencies = \[/ { print; print " \"" dep "\","; f = 0; next }
    { print }
  ' "$lock" >"$lock.new" && mv "$lock.new" "$lock"
}
ws_set() { sed -i "s|^$1 = .*|$2|" "$ws"; }
# replace in FILE the text FROM by TO (sed, '|' as the separator)
swap() { sed -i "s|$2|$3|g" "$1"; }
# delete the lines of FILE that match PATTERN
drop() { sed -i "/$2/d" "$1"; }

# ---- green: the real tree and harmless variants
reset
check "the real tree" green
reset
sed -i 's|^\[dependencies\]|# aes-gcm, rand, getrandom, tokio, tracing, openssl-sys, serde: a MENTION in a COMMENT is not a dependency\n[dependencies]|' "$adapter"
check "banned names inside a comment of the manifest" green
reset
rm -rf "$d"
check "a tree without the crate is skipped" green
reset
printf '// unsafe, std::env, std::fs, tracing::warn!, println!, getrandom, SystemTime, CHACHA20_POLY1305: a comment may name them\n/// so may a doc comment: AES_128_GCM, /dev/urandom\n//! and an inner one: transmute\n' >>"$d/src/lib.rs"
check "forbidden names in comment lines" green
reset
mkdir -p "$d/tests"
printf 'fn t() { println!("x"); let _ = std::env::var("X"); let _ = std::time::Instant::now(); }\n' >"$d/tests/extra.rs"
check "println, the environment and the clock in a tests/ file of the crate" green
reset
printf '\n#[cfg(test)]\nmod extra_tests;\n' >>"$d/src/lib.rs"
printf 'fn t() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/extra_tests.rs"
check "the clock in a test module declared under #[cfg(test)]" green
reset
rm -rf "$d"
mkdir -p "$p/rust-backend/crates/other"
printf '[package]\nname = "other"\nversion = "0.1.0"\n[dependencies]\nvezha-adapter-crypto = { path = "../vezha-adapter-crypto" }\n' >"$p/rust-backend/crates/other/Cargo.toml"
check "a tree without the crate whose other crates only NAME it is skipped" green
reset
mkdir -p "$p/.cargo"
printf '[build]\njobs = 2\n' >"$p/.cargo/config.toml"
check "a harmless .cargo/config.toml at the repository root" green

# ---- red: a banned or unlisted crate in every place a dependency can hide
for crate in aes-gcm aes aead chacha20poly1305 hkdf sha2 hmac rand rand-core getrandom fastrand uuid tokio async-trait tracing log serde serde-json anyhow thiserror hex subtle secrecy diesel sqlx reqwest axum tonic vezha-domain vezha-backend vezha-adapter-postgres vezha-adapter-nats vezha-adapter-redis vezha-adapter-keycloak vezha-adapter-smtp vezha-adapter-notify-http mock-agent chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls boring; do
  reset
  add_line "$adapter" dependencies "$crate = \"1\""
  check "$crate in [dependencies]" red "'$crate'"
done
reset
add_line "$adapter" dependencies 'bytes = { workspace = true }'
check "a crate that is on no list (bytes)" red "'bytes'"
for crate in aes-gcm rand tokio tracing serde openssl chrono bytes; do
  reset
  add_line "$adapter" dev-dependencies "$crate = \"1\""
  check "$crate in [dev-dependencies]" red "'$crate'"
done
reset
printf '\n[build-dependencies]\nbase64 = { workspace = true }\n' >>"$adapter"
check "a build-dependency (nothing is allowed there)" red "[build-dependencies]"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dependencies]\naes-gcm = "0.10"\n' >>"$adapter"
check "aes-gcm under a [target.<cfg>.dependencies] table" red "'aes-gcm'"
reset
printf '\n[dependencies.aes-gcm]\nversion = "0.10"\n' >>"$adapter"
check "aes-gcm as a [dependencies.aes-gcm] table" red "'aes-gcm'"
reset
add_line "$adapter" dependencies 'crypto = { package = "aes-gcm", version = "0.10" }'
check "a renamed package" red "renames its package"
reset
add_line "$adapter" dependencies 'ring2 = { git = "https://example.invalid/ring" }'
check "a git dependency" red "ring2"
reset
swap "$adapter" '^base64 = { workspace = true }' 'base64 = "0.22"'
check "a dependency with a version of its own instead of the workspace entry" red "workspace = true"
reset
swap "$adapter" '^zeroize = { workspace = true }' 'zeroize = { workspace = true, optional = true }'
check "an optional dependency" red "optional"
reset
swap "$adapter" '^ring = { workspace = true }' 'ring = { workspace = true, features = ["std"] }'
check "a member feature on ring" red "not allowed for it"
reset
swap "$adapter" '^ring = { workspace = true }' 'ring = { workspace = true, default-features = true }'
check "default-features in the member entry of ring" red "default-features"
reset
swap "$adapter" '^zeroize = { workspace = true }' 'zeroize = { workspace = true, features = ["derive"] }'
check "a member feature on zeroize" red "not allowed for it"
reset
swap "$adapter" 'vezha-application = { path = "../vezha-application" }$' 'vezha-application = { path = "../../elsewhere/vezha-application" }'
check "the sibling crate from another path" red "path ="
reset
swap "$adapter" 'features = \["test-support"\]' 'features = ["test-support", "other"]'
check "an extra feature on the application's dev edge" red "not allowed for it"
reset
drop "$adapter" '^ring = '
check "no dependency on ring" red "does not depend on 'ring'"
reset
drop "$adapter" '^zeroize = '
check "no dependency on zeroize" red "does not depend on 'zeroize'"
reset
printf '\n[features]\nweak = []\n' >>"$adapter"
check "a [features] table" red "[features]"
reset
printf 'fn main() {}\n' >"$d/build.rs"
check "a build.rs" red "build.rs"
reset
swap "$adapter" '^edition.workspace = true' 'edition.workspace = true\nbuild = "build.rs"'
check "a build key in the manifest" red "build"
reset
printf '\n[lib]\nproc-macro = true\n' >>"$adapter"
check "a proc-macro library" red "proc-macro"
reset
printf '\n[[bin]]\nname = "x"\npath = "src/main.rs"\n' >>"$adapter"
check "a bin target" red "[[bin]]"
reset
printf '\n[lib]\npath = "src/other.rs"\n' >>"$adapter"
check "a library root other than src/lib.rs" red "src/lib.rs"

# ---- red: the workspace entries
reset
ws_set ring 'ring = "0.17"'
check "ring as a bare version" red "bare version"
reset
ws_set ring 'ring = { version = "0.17" }'
check "ring with the defaults on (dev_urandom_fallback)" red "exactly"
reset
ws_set ring 'ring = { version = "0.17", default-features = false, features = ["alloc", "std"] }'
check "ring with an extra feature" red "exactly"
reset
ws_set ring 'ring = { version = "0.17", default-features = false, features = ["alloc", "dev_urandom_fallback"] }'
check "ring with dev_urandom_fallback" red "exactly"
reset
ws_set ring 'ring = { version = "0.17", default-features = false }'
check "ring without alloc" red "exactly"
reset
ws_set ring 'ring = { version = "0.16", default-features = false, features = ["alloc"] }'
check "ring at another version" red "exactly"
reset
ws_set ring 'ring = { version = "0.17", default-features = false, features = ["alloc"], optional = true }'
check "ring with an extra key" red "exactly"
reset
ws_set zeroize 'zeroize = { version = "1", features = ["derive"] }'
check "zeroize with derive" red "zeroize carries none"
reset
printf '\n[patch.crates-io]\nring = { path = "../x" }\n' >>"$ws"
check "a [patch] in the workspace manifest" red "[patch]"
reset
printf '\n[replace]\n"ring:0.17.14" = { path = "../x" }\n' >>"$ws"
check "a [replace] in the workspace manifest" red "[replace]"
reset
printf '[source.crates-io]\nreplace-with = "mirror"\n' >"$p/rust-backend/.cargo/config.toml"
check "a source replacement in rust-backend/.cargo" red "source"
reset
mkdir -p "$p/.cargo"
printf '[source.crates-io]\nreplace-with = "mirror"\n' >"$p/.cargo/config.toml"
check "a source replacement at the repository root" red "source"
reset
mkdir -p "$p/rust-backend/crates/vezha-adapter-crypto/.cargo"
printf '[patch.crates-io]\nring = { path = "x" }\n' >"$d/.cargo/config.toml"
check "a patch in the crate's own .cargo" red "patch"

# ---- red: who may name what
reset
add_line "$backend" dependencies 'ring = { workspace = true }'
check "the backend names ring" red "'ring'"
reset
add_line "$p/rust-backend/crates/vezha-application/Cargo.toml" dependencies 'ring = { workspace = true }'
check "the application names ring" red "'ring'"
reset
add_line "$p/rust-backend/crates/vezha-adapter-smtp/Cargo.toml" dependencies 'aes-gcm = "0.10"'
check "another adapter names an AEAD crate" red "'aes-gcm'"
reset
add_line "$p/rust-backend/crates/vezha-domain/Cargo.toml" dependencies 'openssl = "0.10"'
check "the domain names openssl" red "'openssl'"
reset
add_line "$p/rust-backend/crates/vezha-adapter-keycloak/Cargo.toml" dependencies 'vezha-adapter-crypto = { path = "../vezha-adapter-crypto" }'
check "another adapter names the cipher crate" red "only vezha-backend"
reset
add_line "$p/rust-backend/crates/vezha-application/Cargo.toml" dependencies 'vezha-adapter-crypto = { path = "../vezha-adapter-crypto" }'
check "the application names the cipher crate" red "only vezha-backend"
reset
# mock-agent has its own [dev-dependencies] table since VEZHA-26 E-VIEW-3 (paused time): the plant goes INTO it
# (a second table of the same name is a TOML error, exit 2, not the red this case means)
awk -v l='vezha-adapter-crypto = { path = "../vezha-adapter-crypto" }' '{ print } /^\[dev-dependencies\]$/ { print l }' "$p/rust-backend/crates/mock-agent/Cargo.toml" >"$p/rust-backend/crates/mock-agent/Cargo.toml.new" && mv "$p/rust-backend/crates/mock-agent/Cargo.toml.new" "$p/rust-backend/crates/mock-agent/Cargo.toml"
check "another crate names the cipher crate as a dev-dependency" red "only vezha-backend"

# ---- red: the source of the crate
src_plant() { # src_plant <file> <text> <name> <needle>
  reset
  printf '%s\n' "$2" >>"$1"
  check "$3" red "$4"
}
src_plant "$cipher" 'fn t() { unsafe { } }' "unsafe in the cipher" "unsafe"
src_plant "$keys" 'fn t() { let _ = std::env::var("K"); }' "the environment in the key ring" "std::env"
src_plant "$keys" 'fn t() { let _ = env::var("K"); }' "env::var in the key ring" "env::var"
src_plant "$keys" 'fn t() { let _ = std::fs::read("k"); }' "a file in the key ring" "std::fs"
src_plant "$cipher" 'fn t() { let _ = std::process::id(); }' "a process in the cipher" "std::process"
src_plant "$cipher" 'fn t() { let _ = std::net::TcpStream::connect("x"); }' "a socket in the cipher" "std::net"
src_plant "$cipher" 'fn t() { tracing::warn!("x"); }' "a tracing call" "tracing::"
src_plant "$cipher" 'fn t() { log::warn!("x"); }' "a log call" "log::"
src_plant "$cipher" 'fn t() { println!("x"); }' "println in the cipher" "println!"
src_plant "$keys" 'fn t() { eprintln!("x"); }' "eprintln in the key ring" "eprintln!"
src_plant "$keys" 'fn t(k: u8) { dbg!(k); }' "dbg in the key ring" "dbg!"
src_plant "$cipher" 'fn t() { let _ = std::time::SystemTime::now(); }' "the clock in the cipher" "SystemTime"
src_plant "$cipher" 'fn t() { let _ = std::time::Instant::now(); }' "an Instant in the cipher" "Instant"
src_plant "$cipher" 'fn t() { let _ = getrandom::fill; }' "getrandom in the cipher" "getrandom"
src_plant "$cipher" 'const U: &str = "/dev/urandom";' "/dev/urandom in the cipher" "/dev/urandom"
src_plant "$aead" 'fn t() { let _ = AES_128_GCM; }' "AES-128-GCM" "AES_128_GCM"
src_plant "$aead" 'fn t() { let _ = CHACHA20_POLY1305; }' "ChaCha20-Poly1305" "CHACHA20_POLY1305"
src_plant "$aead" 'fn t(x: u8) { let _ = std::mem::transmute::<u8, i8>(x); }' "transmute" "transmute"
src_plant "$keys" 'fn t(k: Vec<u8>) { std::mem::forget(k); }' "mem::forget of a key buffer" "mem::forget"
src_plant "$keys" 'fn t(k: Vec<u8>) -> &'"'"'static [u8] { Box::leak(k.into_boxed_slice()) }' "Box::leak of a key buffer" "Box::leak"
src_plant "$cipher" 'fn t(v: Vec<u8>) { let _ = unsafe_free(String::from_utf8_unchecked(v)); }' "from_utf8_unchecked" "from_utf8_unchecked"
src_plant "$cipher" 'use ring::aead::Aad;' "ring::aead named in the cipher" "ring::aead"
src_plant "$keys" 'use ring::hkdf::Salt;' "ring::hkdf named in the key ring" "ring::hkdf"
src_plant "$aead" 'use ring::rand::SystemRandom;' "ring::rand named in the primitive" "ring::rand"
src_plant "$envelope" 'use ring::rand::SecureRandom;' "ring::rand named in the envelope" "ring::rand"
src_plant "$cipher" 'fn t(k: LessSafeKey) {}' "LessSafeKey named in the cipher" "ring AEAD key"
src_plant "$keys" 'fn t(k: UnboundKey) {}' "UnboundKey named in the key ring" "ring AEAD key"
src_plant "$envelope" 'fn t(n: Nonce) {}' "Nonce named in the envelope" "ring AEAD key"
src_plant "$keys" 'use ring::aead as a;' "an alias of ring::aead" "alias"
src_plant "$keys" 'use ring::*;' "a glob import of ring" "glob import"
src_plant "$keys" 'use std::*;' "a glob import of std" "glob import"
src_plant "$cipher" '#[path = "x.rs"] mod x;' "a #[path] module" "#[path"
src_plant "$cipher" 'const K: &str = include_str!("k.txt");' "an include_str!" "include"
src_plant "$cipher" 'fn t() { if cfg!(debug_assertions) {} }' "cfg!" "conditional compilation"
src_plant "$cipher" '#[cfg(feature = "weak")] fn t() {}' "cfg(feature)" "conditional compilation"
src_plant "$cipher" 'mod seal_tests;' "a tests module without cfg(test)" "without #[cfg(test)]"
src_plant "$cipher" 'mod tests { mod real; }' "an inline tests module without cfg(test)" "without #[cfg(test)]"
reset
printf '#[derive(Debug, Clone)]\nstruct Unrelated;\n' >>"$keys"
check "a derive on a struct that is not key material" green
for type_ in DataKey KeyRing Entry AesGcmCipher; do
  for derive in Debug Clone Copy PartialEq Serialize; do
    reset
    printf '#[derive(%s)]\nstruct %s;\n' "$derive" "$type_" >>"$cipher"
    check "$type_ derives $derive" red "derives"
  done
done
src_plant "$cipher" 'pub trait NonceSource {}' "a pub NonceSource" "NonceSource"
src_plant "$cipher" 'impl AesGcmCipher { pub fn with_nonces() {} }' "a pub with_nonces" "with_nonces"
src_plant "$cipher" 'impl AesGcmCipher { pub fn with_seal_limit() {} }' "a pub with_seal_limit" "with_seal_limit"
reset
swap "$cipher" 'pub const SEALS_PER_KEY_PER_PROCESS: u64 = 1 << 22;' 'pub const SEALS_PER_KEY_PER_PROCESS: u64 = 1 << 40;'
check "the usage limit raised" red "usage limit SEALS_PER_KEY_PER_PROCESS"
reset
swap "$cipher" 'if self.sealed.load(Ordering::Relaxed) >= self.seal_limit {' 'if false {'
check "the refusal past the usage limit removed" red "usage limit"

# the pinned shape: a changed text of the cipher must be red
reset
swap "$libs" '#!\[forbid(unsafe_code)\]' '// removed'
check "no forbid(unsafe_code) in lib.rs" red "forbid(unsafe_code)"
reset
swap "$aead" 'pub(crate) const KEY_LEN: usize = 32;' 'pub(crate) const KEY_LEN: usize = 16;'
check "the key length changed" red "KEY_LEN = 32"
reset
swap "$aead" 'pub(crate) const TAG_BYTES: usize = 16;' 'pub(crate) const TAG_BYTES: usize = 12;'
check "the tag length changed" red "TAG_BYTES = 16"
reset
swap "$aead" 'pub(crate) const NONCE_BYTES: usize = NONCE_LEN;' 'pub(crate) const NONCE_BYTES: usize = 8;'
check "the nonce length changed" red "NONCE_BYTES"
reset
swap "$aead" 'Nonce::assume_unique_for_key(nonce),' 'Nonce::assume_unique_for_key([0u8; 12]),'
check "a constant nonce in the primitive" red "assume_unique_for_key"
reset
swap "$aead" 'if bytes.len() != KEY_LEN {' 'if false {'
check "the key length check removed" red "key length check"
reset
swap "$aead" 'hkdf::HKDF_SHA256' 'hkdf::HKDF_SHA384'
check "another hash in the key derivation" red "HKDF-SHA-256"
reset
swap "$aead" 'Zeroizing' 'Wiping'
check "the plaintext buffer is no longer wiped" red "Zeroizing"
reset
swap "$cipher" 'if !self.nonces.fill(&mut nonce) {' 'if false {'
check "a failing random source no longer fails the seal" red "fail closed"
reset
swap "$cipher" '&aad(&primary.id, context)' '\&aad(\&primary.id, "")'
check "the context left out of the seal's additional data" red "additional data of every seal"
reset
swap "$cipher" '&aad(parsed.key_id, context)' '\&aad("k1", context)'
check "the key id left out of the open's additional data" red "additional data of every open"
reset
swap "$cipher" 'if sealed.len() > MAX_SEALED_BYTES {' 'if false {'
check "the size check of the envelope removed" red "size check of an envelope"
reset
swap "$cipher" 'self.keys.get(parsed.key_id)' 'self.keys.primary_for(parsed.key_id)'
check "the open no longer picks the key the envelope names" red "key the envelope names"
reset
swap "$cipher" 'self.keys.primary()' 'self.keys.first()'
check "the seal no longer uses the primary key" red "PRIMARY key"
reset
swap "$cipher" 'struct SystemNonces(SystemRandom);' 'struct SystemNonces(u64);'
check "the production nonce source is not SystemRandom" red "SystemRandom"
reset
printf 'fn t() { let _ = SystemRandom::new(); }\n' >>"$cipher"
check "a second SystemRandom in the cipher" red "SystemRandom"
reset
swap "$envelope" 'const VERSION: &str = "vz1";' 'const VERSION: \&str = "vz2";'
check "the version word changed" red 'version word'
reset
sed -i 's#{VERSION}|{key_id}|{context}#{VERSION}|{context}#' "$envelope"
check "the key id left out of the additional data text" red "additional data"
reset
swap "$envelope" 'URL_SAFE_NO_PAD' 'URL_SAFE'
check "padded base64 in the envelope" red "base64"
reset
swap "$keys" 'HKDF_SALT: &\[u8\] = b"vezha/secret-cipher/v1/salt"' 'HKDF_SALT: \&[u8] = b"salt"'
check "the HKDF salt changed" red "HKDF_SALT"
reset
swap "$keys" 'vezha/secret-cipher/v1/aes-256-gcm/{key_id}' 'vezha/secret-cipher/v1/{key_id}'
check "the HKDF info changed" red "HKDF info"
reset
swap "$keys" 'DataKey::new(&\*derived)' 'DataKey::new(\&master)'
check "the master key used as the data key" red "DERIVED"
reset
printf 'fn t(b: &[u8]) { let _ = DataKey::new(b); }\n' >>"$keys"
check "a second place that makes a key" red "more than once"
reset
swap "$keys" 'MIN_DISTINCT_BYTES' 'MIN_DISTINCT'
check "the weak-key check removed" red "weak-key check"
reset
rm "$aead"
check "no src/aead.rs" red "src/aead.rs is missing"
reset
rm "$cipher"
check "no src/cipher.rs" red "src/cipher.rs is missing"
reset
rm "$libs"
check "no src/lib.rs" red "src/lib.rs is missing"

# ---- red: the lock
reset
lock_add_package aes-gcm
check "aes-gcm in the lock" red "banned crate 'aes-gcm'"
reset
lock_add_package chacha20poly1305
check "chacha20poly1305 in the lock" red "banned crate"
reset
lock_add_package aws-lc-rs
check "aws-lc-rs in the lock" red "banned crate"
reset
lock_add_package openssl
check "openssl in the lock" red "banned crate"
reset
printf '\n[[package]]\nname = "ring"\nversion = "0.16.20"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' >>"$lock"
check "a second ring package in the lock" red "packages named 'ring'"
reset
printf '\n[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "git+https://example.invalid/evil"\n' >>"$lock"
check "a git package in the lock" red "only the crates.io registry"
reset
lock_add_dep vezha-adapter-crypto tokio
check "the cipher crate's lock entry lists tokio" red "depends on 'tokio'"
reset
lock_add_dep vezha-adapter-crypto aes-gcm
check "the cipher crate's lock entry lists aes-gcm" red "depends on 'aes-gcm'"
reset
lock_add_dep vezha-adapter-smtp ring
check "another workspace package depends on ring in the lock" red "depends on 'ring'"
reset
lock_add_dep vezha-adapter-keycloak vezha-adapter-crypto
check "another workspace package depends on the cipher crate in the lock" red "only vezha-backend may"

# ---- a crate moved out of its path is a failure, not a skip
reset
mkdir -p "$p/rust-backend/crates/moved"
mv "$d/Cargo.toml" "$p/rust-backend/crates/moved/Cargo.toml"
check "the cipher crate moved to another directory" red "expected in rust-backend/crates/vezha-adapter-crypto"

echo
if [ "$fail" -eq 0 ]; then
  echo "test-adapter-crypto-deps: all $total cases behaved as expected"
  exit 0
fi
echo "test-adapter-crypto-deps: $fail of $total cases FAILED" >&2
exit 1
