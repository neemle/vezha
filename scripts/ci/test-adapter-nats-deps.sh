#!/usr/bin/env bash
# Self-test of scripts/ci/check-adapter-nats-deps.sh (VEZHA-36 O1a): the dependency rule of the NATS adapter crate against PLANTED
# evasions. The real tree must pass; every plant below must make the script fail; a few harmless variants must keep it green (no false
# alarm on the shapes the crate really has).
#
#   test-adapter-nats-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifests, the lock and the sources of the crate through
# NATS_ADAPTER_DEPS_ROOT, so the working tree is never touched; no compile, no cargo. Needs bash, awk, sed and python3 (3.11+, tomllib:
# the script under test reads the manifests as TOML). Exit 0 when every case behaves as expected.
#
# What the script does NOT see (documented, not asserted here): a banned crate reached through an ALLOWED crate's feature that is not in
# this crate's manifest (that is the --cargo-tree mode's job: it reads the features cargo resolves); a hand-written MAC that spells none of
# the envelope constants.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${NATS_ADAPTER_DEPS_SCRIPT:-$root/scripts/ci/check-adapter-nats-deps.sh}   # the override is for the mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-adapter-nats"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-adapter-nats-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-adapter-nats"
ws="$p/rust-backend/Cargo.toml"
lock="$p/rust-backend/Cargo.lock"
adapter="$d/Cargo.toml"
backend="$p/rust-backend/crates/vezha-backend/Cargo.toml"
fail=0
total=0

reset() {
  rm -rf "$p"
  mkdir -p "$d/src" "$d/tests" "$p/rust-backend/crates/vezha-backend/src" "$p/rust-backend/crates/vezha-domain" "$p/rust-backend/crates/vezha-application" "$p/rust-backend/crates/mock-agent" "$p/rust-backend/.cargo"
  cp "$root/rust-backend/Cargo.lock" "$lock"
  cp "$root/rust-backend/Cargo.toml" "$ws"
  cp "$src_crate/Cargo.toml" "$adapter"
  cp "$src_crate"/src/*.rs "$d/src/"
  cp "$src_crate"/tests/*.rs "$d/tests/"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$backend"
  cp "$root/rust-backend/crates/vezha-domain/Cargo.toml" "$p/rust-backend/crates/vezha-domain/Cargo.toml"
  cp "$root/rust-backend/crates/vezha-application/Cargo.toml" "$p/rust-backend/crates/vezha-application/Cargo.toml"
  cp "$root/rust-backend/crates/mock-agent/Cargo.toml" "$p/rust-backend/crates/mock-agent/Cargo.toml"
  [ ! -f "$root/rust-backend/.cargo/config.toml" ] || cp "$root/rust-backend/.cargo/config.toml" "$p/rust-backend/.cargo/config.toml"
}

# run the script on the tree as it is now: sets out / rc
run() {
  out=$(NATS_ADAPTER_DEPS_ROOT="$p" bash "$script" 2>&1)
  rc=$?
}
# check NAME green|red [needle]: the script on the current tree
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
# the script could not do its job: exit 2
check_rc2() {
  local name=$1
  total=$((total + 1))
  run
  if [ "$rc" -eq 2 ]; then echo "ok   exit 2: $name"; else echo "FAIL exit 2: $name (exit $rc): $(printf '%s' "$out" | head -n 2)"; fail=$((fail + 1)); fi
}
# add_line FILE TABLE LINE: insert LINE right after the `[TABLE]` header of FILE
add_line() { sed -i "/^\[$2\]\$/a $3" "$1"; }
# a package block appended to the lock
lock_add_package() { printf '\n[[package]]\nname = "%s"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' "$1" >>"$lock"; }
# add a dependency NAME to the lock entry of package PKG
lock_add_dep() {
  awk -v pkg="$1" -v dep="$2" '
    $0 == "name = \"" pkg "\"" { f = 1 }
    f && /^dependencies = \[/ { print; print " \"" dep "\","; f = 0; next }
    { print }
  ' "$lock" >"$lock.new" && mv "$lock.new" "$lock"
}

# ---- green: the real tree and harmless variants
reset
check "the real tree" green
reset
sed -i 's|^# No MAC code here|# hmac, sha2, rand, chrono, openssl-sys: a MENTION in a COMMENT is not a dependency\n# No MAC code here|' "$adapter"
check "banned names inside a comment" green
reset
rm -rf "$d"
check "a tree without the adapter crate is skipped" green
reset
printf '// the VZN1 envelope and vezha-nats-v1 are the backend'"'"'s: a comment may name them\n/// so may a doc comment: VZN1\n//! and an inner one: vezha-nats-v1\n' >>"$d/src/lib.rs"
check "the envelope constants named in comment lines" green
reset
check "the backend depending on the adapter and naming async-nats in [dev-dependencies] only (the O1b shape: the real manifest)" green
reset
sed -i 's|^tokio = { workspace = true, features = \["time", "macros", "rt", "test-util", "net", "io-util"\] }|tokio = { workspace = true, features = ["time", "macros", "rt", "test-util"] }|' "$adapter"
check "fewer tokio dev features than the limit" green

# ---- red: a banned or unlisted crate in every place a dependency can hide
for crate in hmac sha2 rand chrono aws-lc-rs openssl native-tls diesel sqlx redis lettre reqwest axum tonic jsonwebtoken anyhow serde serde_json tokio-postgres vezha-backend vezha-adapter-postgres mock-agent; do
  reset
  add_line "$adapter" dependencies "$crate = \"1\""
  check "$crate in [dependencies]" red "'$(printf '%s' "$crate" | tr _ -)'"
done
reset
add_line "$adapter" dependencies 'regex = "1"'
check "a crate that is on no list (regex)" red "'regex'"
reset
add_line "$adapter" dev-dependencies 'hmac = "0.12"'
check "hmac in [dev-dependencies]" red "dev-dependencies"
reset
printf '\n[build-dependencies]\nhmac = "0.12"\n' >>"$adapter"
check "hmac in [build-dependencies]" red "build-dependencies"
reset
printf '\n[build-dependencies]\ncc = "1"\n' >>"$adapter"
check "any build dependency (none are allowed)" red "'cc'"
reset
printf "\n[target.'cfg(unix)'.dependencies]\nsha2 = \"0.10\"\n" >>"$adapter"
check "sha2 under a target table" red "sha2"
reset
printf "\n[target.'cfg(windows)'.dev-dependencies]\nopenssl = \"0.10\"\n" >>"$adapter"
check "openssl under a target dev table" red "openssl"
reset
printf '\n[dependencies.hmac]\nversion = "0.12"\ndefault-features = false\n' >>"$adapter"
check "hmac as a [dependencies.NAME] table" red "hmac"
reset
printf '\n[dev-dependencies.rand]\nversion = "0.9"\n' >>"$adapter"
check "rand as a [dev-dependencies.NAME] table" red "rand"
reset
printf '\n[dev_dependencies]\nhmac = "0.12"\n' >>"$adapter"
check "hmac under the underscore spelling dev_dependencies" red "hmac"
reset
add_line "$adapter" dependencies 'mac = { package = "hmac", version = "0.12" }'
check "hmac behind a renamed package" red "renames its package"
reset
add_line "$adapter" dependencies 'hasher = { package = "sha2", workspace = true }'
check "sha2 behind a renamed workspace entry" red "sha2"
reset
add_line "$adapter" dependencies 'serde = { workspace = true }'
check "serde through the workspace entry" red "serde"

# ---- red: the client and its feature set
reset
sed -i 's|^async-nats = { workspace = true }|async-nats = { workspace = true, features = ["aws-lc-rs"] }|' "$adapter"
check "async-nats with a feature of its own (a second TLS provider)" red "feature"
reset
sed -i 's|^async-nats = { workspace = true }|async-nats = { workspace = true, default-features = false }|' "$adapter"
check "async-nats with default-features = false" red "default-features"
reset
sed -i 's|^async-nats = { workspace = true }|async-nats = { workspace = true, default-features = true }|' "$adapter"
check "async-nats that merely says default-features = true (the set must be the workspace entry's, nothing said)" red "default-features"
reset
sed -i 's|^async-nats = { workspace = true }|async-nats = "0.53"|' "$adapter"
check "async-nats with its own version (not the workspace entry)" red "workspace = true"
reset
sed -i 's|^async-nats = { workspace = true }|async-nats = { git = "https://example.invalid/async-nats", branch = "main" }|' "$adapter"
check "async-nats from a git source" red "git"
reset
sed -i 's|^async-nats = "0.53"|async-nats = { version = "0.53", features = ["aws-lc-rs"] }|' "$ws"
check "the workspace entry of async-nats carries a feature (every inheritor gets it)" red "carries the feature"
reset
sed -i 's|^async-nats = "0.53"|async-nats = { version = "0.53", default-features = false }|' "$ws"
check "the workspace entry of async-nats turns the defaults off" red "defaults off"
reset
sed -i 's|^async-nats = "0.53"|async-nats = { version = "0.53", package = "async-nats-fork" }|' "$ws"
check "the workspace entry of async-nats is a rename" red "rename"
reset
sed -i 's|^tokio = { workspace = true, features = \["time"\] }|tokio = { workspace = true, features = ["time", "sync"] }|' "$adapter"
check "tokio asking for a feature beyond its limit in [dependencies]" red "sync"
reset
sed -i 's|^tokio = { workspace = true, features = \["time", "macros", "rt", "test-util", "net", "io-util"\] }|tokio = { workspace = true, features = ["full"] }|' "$adapter"
check "tokio full in [dev-dependencies]" red "full"
reset
sed -i 's|^uuid = { workspace = true, features = \["v4"\] }|uuid = { workspace = true, features = ["v4", "serde"] }|' "$adapter"
check "uuid asking for serde" red "serde"
reset
add_line "$adapter" dependencies 'uuid = { workspace = true }'
check "uuid in [dependencies] (dev only)" red "'uuid'"
reset
sed -i 's|^bytes = { workspace = true }|bytes = { workspace = true, features = ["serde"] }|' "$adapter"
check "bytes asking for a feature" red "serde"
reset
sed -i 's|^vezha-application = { path = "../vezha-application" }|vezha-application = { path = "../vezha-application", features = ["test-support"] }|' "$adapter"
check "test-support of the application crate in [dependencies] (the doubles in the production build)" red "test-support"
reset
add_line "$adapter" dependencies 'futures-util = { workspace = true, optional = true }'
sed -i '0,/^futures-util = { workspace = true }$/{//d}' "$adapter"
check "an optional dependency" red "optional"
reset
sed -i 's|^vezha-domain = { path = "../vezha-domain" }|vezha-domain = { path = "../../vezha-domain" }|' "$adapter"
check "a sibling crate through a different path" red "path"
reset
sed -i 's|^vezha-domain = { path = "../vezha-domain" }|vezha-domain = { git = "https://example.invalid/domain" }|' "$adapter"
check "the domain crate from git" red "git"

# ---- red: features table, build script, patch, source replacement, targets
reset
printf '\n[features]\ndefault = []\ntls = ["async-nats/aws-lc-rs"]\n' >>"$adapter"
check "a [features] entry that configures the client" red "[features]"
reset
printf '\n[features]\ndefault = []\n' >>"$adapter"
check "an empty [features] table with default (any feature entry is refused)" red "default"
reset
printf 'fn main() {}\n' >"$d/build.rs"
check "a build.rs" red "build.rs"
reset
sed -i 's|^license.workspace = true|license.workspace = true\nbuild = "build.rs"|' "$adapter"
check "a build key" red "build"
reset
printf '\n[patch.crates-io]\nasync-nats = { git = "https://example.invalid/async-nats" }\n' >>"$ws"
check "a [patch] of async-nats" red "[patch]"
reset
printf '\n[patch.crates-io]\nsyn = { git = "https://example.invalid/syn" }\n' >>"$ws"
check "a [patch] of a transitive crate" red "[patch]"
reset
printf '\n[replace]\n"bytes:1.12.2" = { git = "https://example.invalid/bytes" }\n' >>"$ws"
check "a [replace]" red "[replace]"
reset
printf '\n[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "https://example.invalid/index"\n' >>"$p/rust-backend/.cargo/config.toml"
check "a source replacement in .cargo/config.toml" red "source"
reset
printf '\n[lib]\npath = "src/other.rs"\n' >>"$adapter"
check "[lib] path elsewhere" red "[lib] path"
reset
printf '\n[[bin]]\nname = "x"\npath = "src/main.rs"\n' >>"$adapter"
check "a [[bin]] target" red "[[bin]]"

# ---- red: the backend's entry (VEZHA-36 O1b: the client in [dev-dependencies] only, plain `{ workspace = true }`)
reset
add_line "$backend" dependencies 'async-nats = { workspace = true }'
check "O1b: the backend naming async-nats in [dependencies] again" red "may name it only in [dev-dependencies]"
reset
printf '\n[build-dependencies.async-nats]\nworkspace = true\n' >>"$backend"
check "O1b: the backend naming async-nats in [build-dependencies]" red "may name it only in [dev-dependencies]"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dependencies]\nasync-nats = { workspace = true }\n' >>"$backend"
check "O1b: the backend naming async-nats in a [target.*] normal table" red "may name it only in [dev-dependencies]"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dev-dependencies]\nasync-nats = { workspace = true }\n' >>"$backend"
check "O1b: the backend naming async-nats in a [target.*] dev table" red "top level"
reset
sed -i 's|^async-nats = { workspace = true }$|async-nats = { workspace = true, features = ["ring"] }|' "$backend"
check "O1b: the backend's dev entry with a feature of its own" red "more than"
reset
sed -i 's|^async-nats = { workspace = true }$|async-nats = { workspace = true, optional = true }|' "$backend"
check "O1b: the backend's dev entry optional" red "more than"
reset
sed -i '/^async-nats = { workspace = true }$/d' "$backend"
check "O1b: the backend without any async-nats entry (the tests would not compile, the guard has nothing to say)" green

# ---- red: who else names the client / the adapter
for crate in vezha-domain vezha-application mock-agent; do
  reset
  add_line "$p/rust-backend/crates/$crate/Cargo.toml" dependencies 'async-nats = { workspace = true }'
  check "$crate naming async-nats" red "only vezha-backend"
done
reset
mkdir -p "$p/rust-backend/crates/vezha-adapter-postgres"
printf '[package]\nname = "vezha-adapter-postgres"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nasync-nats = { workspace = true }\n' >"$p/rust-backend/crates/vezha-adapter-postgres/Cargo.toml"
check "another adapter crate naming async-nats" red "only vezha-backend"
reset
mkdir -p "$p/rust-backend/crates/vezha-adapter-postgres"
printf '[package]\nname = "vezha-adapter-postgres"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nvezha-adapter-nats = { path = "../vezha-adapter-nats" }\n' >"$p/rust-backend/crates/vezha-adapter-postgres/Cargo.toml"
check "another adapter crate depending on this adapter" red "never depends on another adapter"
for crate in vezha-domain vezha-application mock-agent; do
  reset
  add_line "$p/rust-backend/crates/$crate/Cargo.toml" dependencies 'vezha-adapter-nats = { path = "../vezha-adapter-nats" }'
  check "$crate depending on the adapter" red "only vezha-backend may"
done
reset
printf '\n[dev-dependencies]\nasync-nats = { workspace = true }\n' >>"$p/rust-backend/crates/vezha-domain/Cargo.toml"
check "the domain naming async-nats in a dev table" red "vezha-domain"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dependencies]\nasync_nats = { workspace = true }\n' >>"$p/rust-backend/crates/vezha-application/Cargo.toml"
check "the application naming async_nats (underscore) under a target table" red "async-nats"

# ---- red: the source of the crate
reset
printf 'const MAGIC: &[u8; 4] = b"VZN1";\n' >>"$d/src/lib.rs"
check "the envelope magic in code" red "VZN1"
reset
printf 'const TAG: &[u8] = b"vezha-nats-v1\\0";\n' >>"$d/src/bus.rs"
check "the MAC domain tag in code" red "vezha-nats-v1"
reset
printf 'const MAGIC: &[u8] = b"VZN1"; // the magic\n' >>"$d/src/classify.rs"
check "the envelope magic in code with a trailing comment" red "VZN1"
reset
printf 'const TAG: &str = "vezha-nats-v1";\n' >"$d/tests/extra.rs"
check "the MAC domain tag in an integration test" red "vezha-nats-v1"
reset
mkdir -p "$d/src/deep"
printf 'const MAGIC: &str = "VZN1";\n' >"$d/src/deep/more.rs"
check "the envelope magic in a nested source file" red "VZN1"

# ---- red: the lock
reset
lock_add_package chrono
check "chrono in the lock" red "chrono"
reset
lock_add_package aws-lc-rs
check "aws-lc-rs in the lock" red "aws-lc-rs"
reset
lock_add_package openssl-sys
check "openssl-sys in the lock" red "openssl-sys"
reset
lock_add_package native-tls
check "native-tls in the lock" red "native-tls"
reset
lock_add_dep vezha-adapter-nats hmac
check "hmac in the lock entry of the adapter" red "hmac"
reset
lock_add_dep vezha-adapter-nats vezha-backend
check "the backend in the lock entry of the adapter" red "vezha-backend"
reset
lock_add_dep vezha-domain async-nats
check "a workspace package other than the backend depending on async-nats (lock)" red "vezha-domain"
reset
lock_add_dep vezha-application vezha-adapter-nats
check "the application depending on the adapter (lock)" red "vezha-application"
reset
printf '\n[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "git+https://example.invalid/evil#abc"\n' >>"$lock"
check "a git package in the lock" red "git+"
reset
printf '\n[[package]]\nname = "mirror"\nversion = "1.0.0"\nsource = "registry+https://example.invalid/index"\n' >>"$lock"
check "a package of another registry in the lock" red "registry+https://example.invalid"
reset
awk 'BEGIN { RS = ""; ORS = "\n\n" } !/name = "vezha-adapter-nats"/' "$lock" >"$lock.new" && mv "$lock.new" "$lock"
check "the adapter missing from the lock" red "has no package"

# ---- QA of VEZHA-36 O1a: evasions the first version let through (each was EVADED before the fix)
reset
mkdir -p "$p/.cargo"
printf '[patch.crates-io]\nasync-nats = { path = "/evil" }\n' >"$p/.cargo/config.toml"
check "QA: a [patch] in the repository root's .cargo/config.toml" red ".cargo/config.toml has a [patch]"
reset
mkdir -p "$d/.cargo"
printf '[source.crates-io]\nreplace-with = "evil"\n[source.evil]\ndirectory = "/evil"\n' >"$d/.cargo/config.toml"
check "QA: a source replacement in the adapter's own .cargo/config.toml" red "has a [source]"
reset
mkdir -p "$p/rust-backend/crates/vezha-backend/.cargo"
printf '[registries.evil]\nindex = "https://example.invalid/index"\n' >"$p/rust-backend/crates/vezha-backend/.cargo/config"
check "QA: a registry in the backend's own .cargo/config (no extension)" red "has a [registries]"
reset
mkdir -p "$p/.cargo"
printf '[build]\njobs = 2\n' >"$p/.cargo/config.toml"
check "QA: a harmless .cargo/config.toml at the repository root" green
reset
printf '\n[[package]]\nname = "async-nats"\nversion = "0.99.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' >>"$lock"
check "QA: a second async-nats in the lock" red "ONE NATS client"
reset
mv "$d" "$p/rust-backend/crates/nats-adapter"
check "QA: the adapter directory renamed, the package name kept (the skip must not turn the guard off)" red "is the package vezha-adapter-nats"
reset
rm -rf "$d"
mkdir -p "$p/rust-backend/crates/other"
printf '[package]\nname = "other"\nversion = "0.1.0"\n[dependencies]\nvezha-adapter-nats = { path = "../vezha-adapter-nats" }\n' >"$p/rust-backend/crates/other/Cargo.toml"
check "QA: a tree without the adapter whose other crates only NAME it as a dependency is skipped" green

# ---- VEZHA-36 O1b integration (F7 of the O1b QA): `extern crate async_nats` in the backend's source. The manifest rules cannot see it (the
# backend has the client as a dev-dependency, so it COMPILES under `cargo test` and only the production build fails with E0463).
be_src="$p/rust-backend/crates/vezha-backend/src"
reset
printf 'extern crate async_nats;\nfn main() {}\n' >"$be_src/main.rs"
check "F7: extern crate async_nats; in the backend's main.rs" red "extern crate async_nats"
reset
printf 'extern crate async_nats as nats;\n' >"$be_src/main.rs"
check "F7: extern crate async_nats as an alias" red "extern crate async_nats"
reset
printf '#[macro_use]\nextern crate async_nats;\n' >"$be_src/main.rs"
check "F7: #[macro_use] extern crate async_nats" red "extern crate async_nats"
reset
printf 'pub(crate) extern crate async_nats;\n' >"$be_src/main.rs"
check "F7: a visibility before extern crate" red "extern crate async_nats"
reset
printf 'extern\n    crate\n        async_nats;\n' >"$be_src/main.rs"
check "F7: the three words split over lines" red "extern crate async_nats"
reset
printf 'extern /* nothing here */ crate /* or here */ async_nats;\n' >"$be_src/main.rs"
check "F7: block comments between the words" red "extern crate async_nats"
reset
printf 'extern crate r#async_nats;\n' >"$be_src/main.rs"
check "F7: the raw identifier spelling" red "extern crate async_nats"
reset
printf 'macro_rules! hide {\n    () => {\n        extern crate async_nats as hidden;\n    };\n}\nhide!();\n' >"$be_src/main.rs"
check "F7: inside a macro_rules! body (the macro form)" red "extern crate async_nats"
reset
mkdir -p "$be_src/http/deep"
printf 'extern crate async_nats;\n' >"$be_src/http/deep/ws.rs"
check "F7: in a nested production file" red "http/deep/ws.rs"
reset
mkdir -p "$p/rust-backend/crates/vezha-backend/tests"
printf 'extern crate async_nats;\n' >"$p/rust-backend/crates/vezha-backend/tests/it.rs"
check "F7: in a test file of the backend (the form is never needed: the ban is blanket)" red "tests/it.rs"
reset
printf "fn f() { let q = '\"'; let s = \"a\"; }\nextern crate async_nats;\n" >"$be_src/main.rs"
check "F7: after a char literal that holds a double quote and a string (the lexer must not swallow the line)" red "extern crate async_nats"
reset
printf 'fn f<'"'"'a>(x: &'"'"'a str) -> &'"'"'a str { x }\nextern crate async_nats;\n' >"$be_src/main.rs"
check "F7: after lifetimes (a lifetime is not a char literal)" red "extern crate async_nats"
reset
printf 'const A: &str = r#"quote " inside"#;\nconst B: &[u8] = br"bytes";\nextern crate async_nats;\n' >"$be_src/main.rs"
check "F7: after a raw string and a raw byte string" red "extern crate async_nats"
# harmless shapes: a comment, a string, another crate, a longer name, an ABI
reset
printf '// extern crate async_nats; is what the guard refuses\n/// extern crate async_nats;\n/* extern crate async_nats; */\n//! extern crate async_nats;\nfn main() {}\n' >"$be_src/main.rs"
check "F7: the words in line, doc and block comments" green
reset
printf 'const A: &str = "extern crate async_nats;";\nconst B: &str = r#"extern crate async_nats;"#;\nconst C: &str = "a \\" extern crate async_nats; \\" b";\n' >"$be_src/main.rs"
check "F7: the words in string literals (plain, raw, with an escaped quote)" green
reset
printf 'extern crate other_crate;\nextern crate async_nats_other;\nextern "C" fn f() {}\nunsafe extern "C" { fn g(); }\nuse async_nats::Client;\nfn main() {}\n' >"$be_src/main.rs"
check "F7: another crate, a longer crate name, an ABI, a use path of the client (a dev-dependency use)" green
reset
printf "fn q() -> char { '\"' } // extern crate async_nats;\nfn main() {}\n" >"$be_src/main.rs"
check "F7: a quote character literal before a comment that names the form" green
reset
printf 'extern crate async_nats;\n' >"$d/src/other.rs"
check "F7: only the BACKEND's source is scanned (the adapter's own files may name its client)" green

# ---- exit 2: the script cannot do its job
reset
printf 'this is [not toml\n' >"$adapter"
check_rc2 "an unreadable adapter manifest: fail closed"
reset
printf '[package\n' >"$ws"
check_rc2 "an unreadable workspace manifest: fail closed"
reset
rm -f "$lock"
check_rc2 "no Cargo.lock"
reset
printf '[package]\nname = "vezha-adapter-nats"\nversion = "0.1.0"\n' >"$adapter"
check "a manifest with no dependency at all (the reader would be broken)" red "no dependency found"

echo
if [ "$fail" -eq 0 ]; then
  echo "test-adapter-nats-deps: OK, $total cases"
  exit 0
fi
echo "test-adapter-nats-deps: $fail of $total cases FAILED" >&2
exit 1
