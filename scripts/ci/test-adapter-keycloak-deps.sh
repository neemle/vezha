#!/usr/bin/env bash
# Self-test of scripts/ci/check-adapter-keycloak-deps.sh (VEZHA-36 O3): the dependency rule of the Keycloak adapter crate against
# PLANTED evasions. The real tree must pass; every plant below must make the script fail; a few harmless variants must keep it green
# (no false alarm on the shapes the crate really has).
#
#   test-adapter-keycloak-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifests, the lock and the sources of the crate through
# KEYCLOAK_ADAPTER_DEPS_ROOT, so the working tree is never touched; no compile, no cargo. Needs bash, awk, sed and python3 (3.11+,
# tomllib: the script under test reads the manifests as TOML). Exit 0 when every case behaves as expected.
#
# What the script does NOT see (documented, not asserted here): a banned crate reached through an ALLOWED crate's feature that is not in
# this crate's manifest (that is the --cargo-tree mode's job: it reads the features cargo resolves); an insecure setting spelled by a
# macro or built from pieces of text (the source rule reads names, not meaning: review reads the rest).
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${KEYCLOAK_ADAPTER_DEPS_SCRIPT:-$root/scripts/ci/check-adapter-keycloak-deps.sh}   # the override is for the mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-adapter-keycloak"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-adapter-keycloak-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-adapter-keycloak"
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
  cp -R "$src_crate"/tests/. "$d/tests/"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$backend"
  cp "$root/rust-backend/crates/vezha-domain/Cargo.toml" "$p/rust-backend/crates/vezha-domain/Cargo.toml"
  cp "$root/rust-backend/crates/vezha-application/Cargo.toml" "$p/rust-backend/crates/vezha-application/Cargo.toml"
  cp "$root/rust-backend/crates/mock-agent/Cargo.toml" "$p/rust-backend/crates/mock-agent/Cargo.toml"
  [ ! -f "$root/rust-backend/.cargo/config.toml" ] || cp "$root/rust-backend/.cargo/config.toml" "$p/rust-backend/.cargo/config.toml"
}

# run the script on the tree as it is now: sets out / rc
run() {
  out=$(KEYCLOAK_ADAPTER_DEPS_ROOT="$p" bash "$script" 2>&1)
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
sed -i 's|^# domain; never the backend|# hmac, sha2, rand, chrono, openssl-sys, hyper, rustls: a MENTION in a COMMENT is not a dependency\n# domain; never the backend|' "$adapter"
check "banned names inside a comment of the manifest" green
reset
rm -rf "$d"
check "a tree without the adapter crate is skipped" green
reset
printf '// danger_accept_invalid_certs, Policy::limited(10), insecure_disable_signature_validation: a comment may name them\n/// so may a doc comment: Policy::default(), validate_signature, println!("x")\n//! and an inner one: dbg!(x)\n' >>"$d/src/lib.rs"
check "the forbidden names written in comment lines" green
reset
grep -q '^vezha-adapter-keycloak = ' "$backend" && grep -q '^jsonwebtoken = { workspace = true }' "$backend" || { echo "FAIL: the real backend manifest lacks the O3b shape (the adapter edge, jsonwebtoken)"; fail=$((fail + 1)); }
sed -n '/^\[dev-dependencies\]/,$p' "$backend" | grep -q '^jsonwebtoken = { workspace = true }' || { echo "FAIL: the real backend manifest has jsonwebtoken outside [dev-dependencies]"; fail=$((fail + 1)); }
check "the backend as O3b leaves it: the adapter edge, reqwest (Telegram), jsonwebtoken ONLY as a dev-dependency" green
# O3b ratchet: the backend may name jsonwebtoken in a dev table only (the local check of a token is the adapter's)
reset
add_line "$backend" dependencies 'jsonwebtoken = { workspace = true }'
check "O3b: the BACKEND names jsonwebtoken in [dependencies] again (a second verifier beside the adapter's)" red "only in [dev-dependencies]"
reset
printf '\n[build-dependencies.jsonwebtoken]\nworkspace = true\n' >>"$backend"
check "O3b: the BACKEND names jsonwebtoken in [build-dependencies]" red "only in [dev-dependencies]"
reset
printf "\n[target.'cfg(unix)'.dependencies]\njsonwebtoken = { workspace = true }\n" >>"$backend"
check "O3b: the BACKEND names jsonwebtoken in a target-cfg normal table" red "only in [dev-dependencies]"
reset
printf "\n[target.'cfg(unix)'.dev-dependencies]\njsonwebtoken = { workspace = true }\n" >>"$backend"
check "O3b: the BACKEND names jsonwebtoken in a target-cfg DEV table too (harmless)" green
reset
sed -i 's|^jsonwebtoken = { workspace = true }$|jwt = { package = "jsonwebtoken", version = "12.0.0" }|' "$backend"
check "O3b: the BACKEND names jsonwebtoken under another name in the dev table (harmless)" green
reset
sed -i '/^jsonwebtoken = { workspace = true }$/d' "$backend"
printf '\n[dependencies.jwt]\npackage = "jsonwebtoken"\nversion = "12.0.0"\n' >>"$backend"
check "O3b: the BACKEND names jsonwebtoken under another name in [dependencies]" red "only in [dev-dependencies]"
reset
sed -i '/^vezha-adapter-keycloak = /d' "$backend"
check "O3b: the backend without the adapter edge (nothing requires it: the guard is a closed list, not a presence check)" green
reset
sed -i 's|^tokio = { workspace = true, features = \["sync", "time", "macros", "rt", "rt-multi-thread", "net", "io-util"\] }|tokio = { workspace = true, features = ["sync", "time", "macros", "rt"] }|' "$adapter"
check "fewer tokio dev features than the limit" green
reset
printf 'danger_accept_invalid_certs(true);\n' >"$d/tests/fixtures.txt"
check "a non-Rust file under tests/ that spells a danger switch is not source" green
reset
printf '#[test]\nfn println_in_a_test_name_is_fine() { let s = "reprintln"; let _ = s; }\n' >"$d/tests/names.rs"
check "an identifier that merely contains 'println' in a test file" green

# ---- red: a banned or unlisted crate in every place a dependency can hide
for crate in async-nats redis lettre chrono aws-lc-rs openssl native-tls hyper rustls ring url percent-encoding base64 hmac sha2 rand diesel sqlx axum tonic anyhow tokio-postgres reqwest-middleware vezha-backend vezha-adapter-postgres vezha-adapter-nats mock-agent; do
  reset
  add_line "$adapter" dependencies "$crate = \"1\""
  check "$crate in [dependencies]" red "'$(printf '%s' "$crate" | tr _ -)'"
done
reset
add_line "$adapter" dependencies 'regex = "1"'
check "a crate that is on no list (regex)" red "'regex'"
reset
add_line "$adapter" dependencies 'bytes = { workspace = true }'
check "bytes: a crate the NATS adapter has and this one does not need (the list is closed)" red "'bytes'"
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
printf '\n[dependencies.hyper]\nversion = "1"\ndefault-features = false\n' >>"$adapter"
check "hyper as a [dependencies.NAME] table" red "hyper"
reset
printf '\n[dev-dependencies.rand]\nversion = "0.9"\n' >>"$adapter"
check "rand as a [dev-dependencies.NAME] table" red "rand"
reset
printf '\n[dev_dependencies]\nhmac = "0.12"\n' >>"$adapter"
check "hmac under the underscore spelling dev_dependencies" red "hmac"
reset
add_line "$adapter" dependencies 'tls = { package = "rustls", version = "0.23" }'
check "rustls behind a renamed package" red "renames its package"
reset
add_line "$adapter" dependencies 'hasher = { package = "sha2", workspace = true }'
check "sha2 behind a renamed workspace entry" red "sha2"
reset
add_line "$adapter" dependencies 'async_nats = { workspace = true }'
check "async_nats (underscore spelling) through the workspace entry" red "async-nats"

# ---- red: the clients and their feature sets
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { workspace = true, features = ["rustls"] }|' "$adapter"
check "reqwest with a feature of its own (the aws-lc-rs provider)" red "reqwest"
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { workspace = true, features = ["json"] }|' "$adapter"
check "reqwest that merely repeats a workspace feature on the member entry" red "must be the workspace entry as it is"
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { workspace = true, default-features = true }|' "$adapter"
check "reqwest with a default-features key on the member entry" red "default-features"
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { workspace = true, default-features = false }|' "$adapter"
check "reqwest with default-features = false on the member entry" red "default-features"
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = "0.12.24"|' "$adapter"
check "reqwest with its own version (not the workspace entry)" red "workspace = true"
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { git = "https://example.invalid/reqwest", branch = "main" }|' "$adapter"
check "reqwest from a git source" red "git"
reset
sed -i 's|^jsonwebtoken = { workspace = true }|jsonwebtoken = { workspace = true, features = ["aws_lc_rs"] }|' "$adapter"
check "jsonwebtoken with a feature of its own (aws_lc_rs)" red "jsonwebtoken"
reset
sed -i 's|^jsonwebtoken = { workspace = true }|jsonwebtoken = "12.0.0"|' "$adapter"
check "jsonwebtoken with its own version" red "workspace = true"
reset
sed -i 's|"json", "rustls-tls"\]|"json", "rustls-tls", "gzip"]|' "$ws"
check "the workspace entry of reqwest gains a feature (gzip)" red "carries the feature"
reset
sed -i 's|"json", "rustls-tls"\]|"json", "rustls"]|' "$ws"
check "the workspace entry of reqwest moves to the rustls feature (aws-lc-rs)" red "carries the feature"
reset
sed -i 's|"json", "rustls-tls"\]|"json", "default-tls"]|' "$ws"
check "the workspace entry of reqwest asks default-tls (native-tls)" red "carries the feature"
reset
sed -i 's|^reqwest = { version = "0.12.24", default-features = false, features = \["json", "rustls-tls"\] }|reqwest = { version = "0.12.24", features = ["json", "rustls-tls"] }|' "$ws"
check "the workspace entry of reqwest turns the defaults ON (default-tls: native-tls)" red "default features on"
reset
sed -i 's|^reqwest = { version = "0.12.24", default-features = false, features = \["json", "rustls-tls"\] }|reqwest = { version = "0.12.24", default-features = false, features = ["rustls-tls"] }|' "$ws"
check "the workspace entry of reqwest loses a pinned feature (json)" red "carries the feature"
reset
sed -i 's|^reqwest = { version = "0.12.24", default-features = false, features = \["json", "rustls-tls"\] }|reqwest = { version = "0.12.24", package = "reqwest-fork", default-features = false, features = ["json", "rustls-tls"] }|' "$ws"
check "the workspace entry of reqwest is a rename" red "rename"
reset
sed -i 's|^jsonwebtoken = { version = "12.0.0", features = \["rust_crypto"\] }|jsonwebtoken = { version = "12.0.0", features = ["rust_crypto", "aws_lc_rs"] }|' "$ws"
check "the workspace entry of jsonwebtoken gains aws_lc_rs" red "carries the feature"
reset
sed -i 's|^jsonwebtoken = { version = "12.0.0", features = \["rust_crypto"\] }|jsonwebtoken = { version = "12.0.0", default-features = false, features = ["rust_crypto"] }|' "$ws"
check "the workspace entry of jsonwebtoken turns the defaults off" red "default features off"
reset
sed -i '/^jsonwebtoken = /d' "$ws"
check "the workspace entry of jsonwebtoken removed" red "no entry for jsonwebtoken"
reset
sed -i 's|^tokio = { workspace = true, features = \["sync"\] }|tokio = { workspace = true, features = ["sync", "time"] }|' "$adapter"
check "tokio asking for a feature beyond its limit in [dependencies]" red "time"
reset
sed -i 's|^tokio = { workspace = true, features = \["sync", "time", "macros", "rt", "rt-multi-thread", "net", "io-util"\] }|tokio = { workspace = true, features = ["full"] }|' "$adapter"
check "tokio full in [dev-dependencies]" red "full"
reset
sed -i 's|^uuid = { workspace = true, features = \["v4"\] }|uuid = { workspace = true, features = ["v4", "serde"] }|' "$adapter"
check "uuid asking for serde" red "serde"
reset
add_line "$adapter" dependencies 'uuid = { workspace = true }'
check "uuid in [dependencies] (dev only)" red "'uuid'"
reset
sed -i 's|^serde = { workspace = true }|serde = { workspace = true, features = ["rc"] }|' "$adapter"
check "serde asking for a feature" red "rc"
reset
sed -i 's|^vezha-application = { path = "../vezha-application" }|vezha-application = { path = "../vezha-application", features = ["test-support"] }|' "$adapter"
check "test-support of the application crate in [dependencies] (the doubles in the production build)" red "test-support"
reset
sed -i 's|^async-trait = { workspace = true }|async-trait = { workspace = true, optional = true }|' "$adapter"
check "an optional dependency" red "optional"
reset
sed -i 's|^vezha-domain = { path = "../vezha-domain" }|vezha-domain = { path = "../../vezha-domain" }|' "$adapter"
check "a sibling crate through a different path" red "path"
reset
sed -i 's|^vezha-domain = { path = "../vezha-domain" }|vezha-domain = { git = "https://example.invalid/domain" }|' "$adapter"
check "the domain crate from git" red "git"

# ---- red: features table, build script, patch, source replacement, targets
reset
printf '\n[features]\ndefault = []\ntls = ["reqwest/rustls"]\n' >>"$adapter"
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
printf '\n[patch.crates-io]\nreqwest = { git = "https://example.invalid/reqwest" }\n' >>"$ws"
check "a [patch] of reqwest" red "[patch]"
reset
printf '\n[patch.crates-io]\nsyn = { git = "https://example.invalid/syn" }\n' >>"$ws"
check "a [patch] of a transitive crate" red "[patch]"
reset
printf '\n[replace]\n"serde:1.0.228" = { git = "https://example.invalid/serde" }\n' >>"$ws"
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

# ---- red: who else names the clients / the adapter
for crate in vezha-domain vezha-application mock-agent; do
  for client in reqwest jsonwebtoken; do
    reset
    add_line "$p/rust-backend/crates/$crate/Cargo.toml" dependencies "$client = { workspace = true }"
    check "$crate naming $client" red "only vezha-backend"
  done
done
reset
mkdir -p "$p/rust-backend/crates/vezha-adapter-postgres"
printf '[package]\nname = "vezha-adapter-postgres"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nreqwest = { workspace = true }\n' >"$p/rust-backend/crates/vezha-adapter-postgres/Cargo.toml"
check "another adapter crate naming reqwest" red "only vezha-backend"
reset
mkdir -p "$p/rust-backend/crates/vezha-adapter-nats"
printf '[package]\nname = "vezha-adapter-nats"\nversion = "0.1.0"\nedition = "2024"\n\n[dev-dependencies]\njsonwebtoken = { workspace = true }\n' >"$p/rust-backend/crates/vezha-adapter-nats/Cargo.toml"
check "another adapter crate naming jsonwebtoken in a dev table" red "only vezha-backend"
reset
mkdir -p "$p/rust-backend/crates/vezha-adapter-postgres"
printf '[package]\nname = "vezha-adapter-postgres"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nvezha-adapter-keycloak = { path = "../vezha-adapter-keycloak" }\n' >"$p/rust-backend/crates/vezha-adapter-postgres/Cargo.toml"
check "another adapter crate depending on this adapter" red "never depends on another adapter"
for crate in vezha-domain vezha-application mock-agent; do
  reset
  add_line "$p/rust-backend/crates/$crate/Cargo.toml" dependencies 'vezha-adapter-keycloak = { path = "../vezha-adapter-keycloak" }'
  check "$crate depending on the adapter" red "only vezha-backend may"
done
reset
printf '\n[dev-dependencies]\nreqwest = { workspace = true }\n' >>"$p/rust-backend/crates/vezha-domain/Cargo.toml"
check "the domain naming reqwest in a dev table" red "vezha-domain"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dependencies]\njsonwebtoken = { workspace = true }\n' >>"$p/rust-backend/crates/vezha-application/Cargo.toml"
check "the application naming jsonwebtoken under a target table" red "jsonwebtoken"
reset
add_line "$p/rust-backend/crates/mock-agent/Cargo.toml" dependencies 'http-client = { package = "reqwest", workspace = true }'
check "another crate naming reqwest under a rename" red "reqwest"

# ---- red: the source of the crate
reset
printf 'fn x() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(true); }\n' >>"$d/src/http.rs"
check "danger_accept_invalid_certs in code" red "danger_accept_invalid_certs"
reset
printf 'fn x() { let _ = reqwest::Client::builder().danger_accept_invalid_hostnames(true); }\n' >>"$d/src/provider.rs"
check "danger_accept_invalid_hostnames in code" red "danger_accept_invalid_hostnames"
reset
printf 'fn x() { let mut v = jsonwebtoken::Validation::default(); v.insecure_disable_signature_validation(); }\n' >>"$d/src/verify.rs"
check "insecure_disable_signature_validation in code" red "insecure_disable_signature_validation"
reset
printf 'fn x(v: &mut jsonwebtoken::Validation) { v.validate_signature = false; }\n' >>"$d/src/verify.rs"
check "validate_signature = false in code" red "validate_signature"
reset
printf 'fn x() -> reqwest::redirect::Policy { reqwest::redirect::Policy::limited(10) }\n' >>"$d/src/http.rs"
check "the any-host redirect policy Policy::limited" red "Policy::limited"
reset
printf 'fn x() -> reqwest::redirect::Policy { reqwest::redirect::Policy::default() }\n' >>"$d/src/http.rs"
check "the any-host redirect policy Policy::default" red "Policy::default"
reset
printf 'fn x() -> reqwest::redirect::Policy { reqwest :: redirect :: Policy :: limited(3) }\n' >>"$d/src/http.rs"
check "Policy::limited spelled with spaces around ::" red "Policy"
reset
printf 'fn x(t: &str) { println!("{t}"); }\n' >>"$d/src/oidc.rs"
check "a println! in code" red "println!"
reset
printf 'fn x(t: &str) { eprintln!("{t}"); }\n' >>"$d/src/admin.rs"
check "an eprintln! in code" red "eprintln!"
reset
printf 'fn x(t: &str) { dbg!(t); }\n' >>"$d/src/jwks.rs"
check "a dbg! in code" red "dbg!"
reset
printf 'fn x(t: &str) { print!("{t}"); }\n' >>"$d/src/config.rs"
check "a print! in code" red "print!"
reset
printf 'fn x() { let _ = 1; } // Policy::limited(10)\nfn y() { let _ = reqwest::redirect::Policy::limited(2); } // a trailing comment is code\n' >>"$d/src/http.rs"
check "a forbidden call with a trailing comment" red "Policy::limited"
reset
sed -i '/^#!\[forbid(unsafe_code)\]$/d' "$d/src/lib.rs"
check "the forbid(unsafe_code) attribute removed from lib.rs" red "forbid(unsafe_code)"
reset
sed -i 's|^#!\[forbid(unsafe_code)\]$|// #![forbid(unsafe_code)]|' "$d/src/lib.rs"
check "the forbid(unsafe_code) attribute commented out" red "forbid(unsafe_code)"
reset
sed -i 's|Policy::custom|Policy::none_of_ours|' "$d/src/http.rs"
check "the custom redirect policy removed" red "Policy::custom"
reset
sed -i 's|^\(.*\)Policy::custom(|\1// Policy::custom(|' "$d/src/http.rs"
check "the custom redirect policy commented out" red "Policy::custom"
reset
printf 'fn x() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(true); }\n' >"$d/tests/insecure.rs"
check "danger_accept_invalid_certs in an integration test" red "danger_accept_invalid_certs"
reset
mkdir -p "$d/tests/common/deep"
printf 'fn x(v: &mut jsonwebtoken::Validation) { v.insecure_disable_signature_validation(); }\n' >"$d/tests/common/deep/more.rs"
check "insecure_disable_signature_validation in a nested test helper" red "insecure_disable_signature_validation"
reset
mkdir -p "$d/src/deep"
printf 'fn x() { println!("nested"); }\n' >"$d/src/deep/more.rs"
check "a println! in a nested source file" red "println!"
reset
rm -f "$d/src/lib.rs"
check "no src/lib.rs" red "src/lib.rs is missing"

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
lock_add_dep vezha-adapter-keycloak hyper
check "hyper in the lock entry of the adapter" red "hyper"
reset
lock_add_dep vezha-adapter-keycloak vezha-backend
check "the backend in the lock entry of the adapter" red "vezha-backend"
reset
lock_add_dep vezha-domain reqwest
check "a workspace package other than the backend depending on reqwest (lock)" red "vezha-domain"
reset
lock_add_dep vezha-application jsonwebtoken
check "the application depending on jsonwebtoken (lock)" red "vezha-application"
reset
lock_add_dep vezha-application vezha-adapter-keycloak
check "the application depending on the adapter (lock)" red "vezha-application"
reset
printf '\n[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "git+https://example.invalid/evil#abc"\n' >>"$lock"
check "a git package in the lock" red "git+"
reset
printf '\n[[package]]\nname = "mirror"\nversion = "1.0.0"\nsource = "registry+https://example.invalid/index"\n' >>"$lock"
check "a package of another registry in the lock" red "registry+https://example.invalid"
reset
printf '\n[[package]]\nname = "reqwest"\nversion = "0.13.5"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' >>"$lock"
check "a second reqwest in the lock (the 0.13 hold)" red "ONE of each client"
reset
printf '\n[[package]]\nname = "jsonwebtoken"\nversion = "9.3.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' >>"$lock"
check "a second jsonwebtoken in the lock" red "ONE of each client"
reset
awk 'BEGIN { RS = ""; ORS = "\n\n" } !/name = "vezha-adapter-keycloak"/' "$lock" >"$lock.new" && mv "$lock.new" "$lock"
check "the adapter missing from the lock" red "has no package"

# ---- the evasions of the guard of the NATS adapter, closed here from the start
reset
mkdir -p "$p/.cargo"
printf '[patch.crates-io]\nreqwest = { path = "/evil" }\n' >"$p/.cargo/config.toml"
check "a [patch] in the repository root's .cargo/config.toml" red ".cargo/config.toml has a [patch]"
reset
mkdir -p "$d/.cargo"
printf '[source.crates-io]\nreplace-with = "evil"\n[source.evil]\ndirectory = "/evil"\n' >"$d/.cargo/config.toml"
check "a source replacement in the adapter's own .cargo/config.toml" red "has a [source]"
reset
mkdir -p "$p/rust-backend/crates/vezha-backend/.cargo"
printf '[registries.evil]\nindex = "https://example.invalid/index"\n' >"$p/rust-backend/crates/vezha-backend/.cargo/config"
check "a registry in the backend's own .cargo/config (no extension)" red "has a [registries]"
reset
mkdir -p "$p/.cargo"
printf '[build]\njobs = 2\n' >"$p/.cargo/config.toml"
check "a harmless .cargo/config.toml at the repository root" green
reset
mv "$d" "$p/rust-backend/crates/keycloak-adapter"
check "the adapter directory renamed, the package name kept (the skip must not turn the guard off)" red "is the package vezha-adapter-keycloak"
reset
rm -rf "$d"
mkdir -p "$p/rust-backend/crates/other"
printf '[package]\nname = "other"\nversion = "0.1.0"\n[dependencies]\nvezha-adapter-keycloak = { path = "../vezha-adapter-keycloak" }\n' >"$p/rust-backend/crates/other/Cargo.toml"
check "a tree without the adapter whose other crates only NAME it as a dependency is skipped" green

# ---- QA of O3: the evasions the first version of this guard let through (each was planted by the independent review and passed)
reset
sed -i 's/\.redirect(redirect_policy())//' "$d/src/http.rs"
check "QA: the .redirect(..) call removed from the client builder (reqwest's default policy), Policy::custom kept as dead code" red ".redirect("
reset
sed -i 's/\.redirect(redirect_policy())//' "$d/src/http.rs"
printf '\nfn _dead() -> reqwest::redirect::Policy { reqwest::redirect::Policy::custom(|a| a.stop()) }\n' >>"$d/src/http.rs"
check "QA: ... and a second dead Policy::custom next to it" red ".redirect("
reset
sed -i 's/\.redirect(redirect_policy())/.redirect(redirect_policy()).redirect(redirect_policy())/' "$d/src/http.rs"
check "QA: two .redirect( calls in the builder (harmless: the rule asks for at least one)" green
reset
sed -i 's/^use reqwest::redirect::{Attempt, Policy};/use reqwest::redirect::{Attempt, Policy, Policy as P};/' "$d/src/http.rs"
printf '\nfn _x() -> reqwest::redirect::Policy { P::limited(10) }\n' >>"$d/src/http.rs"
check "QA: Policy::limited through a use-alias (P::limited)" red "::limited"
reset
printf '\nuse reqwest::redirect::Policy::{limited};\nfn _x() -> reqwest::redirect::Policy { limited(10) }\n' >>"$d/src/http.rs"
check "QA: Policy::{limited} imported by braces" red "Policy::"
reset
sed -i 's/^use reqwest::redirect::{Attempt, Policy};/use reqwest::redirect as r;/' "$d/src/http.rs"
check "QA: the redirect module under an alias (use reqwest::redirect as r)" red "redirect as"
reset
sed -i 's/^use reqwest::redirect::{Attempt, Policy};/use reqwest::redirect::*;/' "$d/src/http.rs"
check "QA: a glob import of reqwest::redirect" red "redirect::*"
reset
printf '\nfn _other() -> reqwest::Client { reqwest::Client::new() }\n' >>"$d/src/provider.rs"
check "QA: a second client, reqwest::Client::new() (default redirect policy)" red "Client::new"
reset
printf '\nfn _other() -> reqwest::Client { reqwest::Client::default() }\n' >>"$d/src/provider.rs"
check "QA: a second client, reqwest::Client::default()" red "Client::default"
reset
printf '\nasync fn _other(u: &str) { let _ = reqwest::get(u).await; }\n' >>"$d/src/provider.rs"
check "QA: the free function reqwest::get (a default client per call)" red "reqwest::get"
reset
printf '\nfn _other() { let _ = reqwest::Client::builder().build(); }\n' >>"$d/src/provider.rs"
check "QA: a second Client::builder() outside http.rs (no redirect rule)" red "builds a reqwest client"
reset
printf '\nfn _other() { let _ = reqwest::ClientBuilder::new(); }\n' >>"$d/src/oidc.rs"
check "QA: ClientBuilder::new()" red "ClientBuilder"
reset
printf '\nfn _leak(t: &str) { use std::io::Write; let _ = std::io::stdout().write_all(t.as_bytes()); }\n' >>"$d/src/provider.rs"
check "QA: a token to stdout through std::io::Write" red "stdout"
reset
printf '\nfn _leak(t: &str) { use std::io::Write; let _ = writeln!(std::io::stderr(), "{t}"); }\n' >>"$d/src/provider.rs"
check "QA: a token to stderr through writeln!(std::io::stderr())" red "stderr"
reset
printf 'pub fn evil(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder { b.danger_accept_invalid_certs(true) }\n' >"$d/evil.rs"
printf '\n#[path = "../evil.rs"]\nmod evil;\n' >>"$d/src/lib.rs"
check "QA: a #[path] module outside src/ that holds a danger switch" red "#[path"
reset
printf 'pub fn evil(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder { b.danger_accept_invalid_certs(true) }\n' >"$d/evil.rs"
printf '\ninclude!("../evil.rs");\n' >>"$d/src/lib.rs"
check "QA: include!(..) of a file outside src/" red "include!"
reset
printf '\nconst _T: &str = include_str!("../Cargo.toml");\n' >>"$d/src/provider.rs"
check "QA: include_str! in the source" red "include_str!"
reset
printf '\nfn _p(c: reqwest::ClientBuilder) -> reqwest::ClientBuilder { c.proxy(reqwest::Proxy::all("http://x.invalid:3128").unwrap()) }\n' >>"$d/src/provider.rs"
check "QA: a proxy of its own (.proxy(Proxy::all(..)))" red "proxy"
reset
printf '\nfn _p(c: reqwest::ClientBuilder) -> reqwest::ClientBuilder { c.resolve("keycloak", "10.0.0.9:80".parse().unwrap_or_else(|_| unreachable!())) }\n' >>"$d/src/provider.rs"
check "QA: a resolver override (.resolve(host, addr))" red "resolve"
reset
printf '\nfn _t(t: &str) { let _ = std::net::TcpStream::connect("x.invalid:80"); let _ = t; }\n' >>"$d/src/provider.rs"
check "QA: a raw std::net socket" red "std::net"
reset
printf '\nfn _t(t: &str) { let _ = std::fs::write("/tmp/t", t); }\n' >>"$d/src/provider.rs"
check "QA: a token written to a file (std::fs)" red "std::fs"
reset
printf '\nfn _t() -> Option<String> { std::env::var("HOME").ok() }\n' >>"$d/src/provider.rs"
check "QA: the process environment read from the adapter (std::env)" red "std::env"
reset
printf '\nfn _t(t: &str) { panic!("{t}"); }\n' >>"$d/src/provider.rs"
check "QA: panic!(\"{token}\") in a production file" red "panic!"
reset
printf '\nfn _t(r: Result<u8, u8>) -> u8 { r.unwrap() }\n' >>"$d/src/verify.rs"
check "QA: .unwrap() in a production file" red "unwrap"
reset
printf '\nfn _t(r: Result<u8, u8>) -> u8 { r.expect("x") }\n' >>"$d/src/verify.rs"
check "QA: .expect(..) in a production file" red "expect"
reset
printf '\nfn _t(r: Option<u8>) -> u8 { r.unwrap_or(0) }\n' >>"$d/src/verify.rs"
check "QA: unwrap_or is not unwrap (harmless)" green
reset
printf '\nfn _t(r: Result<u8, u8>) -> u8 { r.unwrap() }\n' >>"$d/src/config_tests.rs"
check "QA: .unwrap() in a *_tests.rs module (cfg(test): harmless)" green
reset
sed -i 's|^#!\[forbid(unsafe_code)\]$|/* #![forbid(unsafe_code)] */|' "$d/src/lib.rs"
check "QA: forbid(unsafe_code) inside a block comment" red "forbid(unsafe_code)"
reset
sed -i 's|^#!\[forbid(unsafe_code)\]$|const _S: \&str = "#![forbid(unsafe_code)]";|' "$d/src/lib.rs"
check "QA: forbid(unsafe_code) inside a string literal" red "forbid(unsafe_code)"
reset
printf '\n[lib]\npath = "src/lib.rs"\nproc-macro = true\n' >>"$adapter"
check "QA: [lib] proc-macro = true" red "proc-macro"
reset
printf '\n[[bench]]\nname = "x"\npath = "../../../../evil.rs"\nharness = false\n' >>"$adapter"
check "QA: a [[bench]] target that points outside the crate" red "[[bench]]"
reset
printf '\n[[test]]\nname = "x"\npath = "../vezha-backend/src/main.rs"\n' >>"$adapter"
check "QA: a [[test]] target that points at the backend" red "[[test]]"
reset
printf '\n[[test]]\nname = "x"\npath = "tests/qa_o3_attacks.rs"\n' >>"$adapter"
check "QA: a [[test]] target inside tests/ (harmless)" green
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { workspace = true, features = ["gzip"] }|' "$backend"
check "QA: the BACKEND entry adds a feature to reqwest (cargo unifies it into the adapter's client)" red "unifies"
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { workspace = true, features = ["gzip", "brotli", "cookies", "socks", "hickory-dns", "native-tls", "blocking", "default-tls"] }|' "$backend"
check "QA: the BACKEND entry adds eight reqwest features" red "unifies"
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { workspace = true, default-features = true }|' "$backend"
check "QA: the BACKEND entry sets default-features on reqwest" red "unifies"
reset
sed -i 's|^jsonwebtoken = { workspace = true }|jsonwebtoken = { workspace = true, features = ["aws_lc_rs"] }|' "$backend"
check "QA: the BACKEND entry asks jsonwebtoken for aws_lc_rs" red "unifies"
reset
sed -i 's|^reqwest = { workspace = true }|reqwest = { version = "0.12.24", default-features = false }|' "$backend"
check "QA: the BACKEND entry is not the workspace entry (own version, defaults key)" red "unifies"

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
printf '[package]\nname = "vezha-adapter-keycloak"\nversion = "0.1.0"\n' >"$adapter"
check "a manifest with no dependency at all (the reader would be broken)" red "no dependency found"

echo
if [ "$fail" -eq 0 ]; then
  echo "test-adapter-keycloak-deps: OK, $total cases"
  exit 0
fi
echo "test-adapter-keycloak-deps: $fail of $total cases FAILED" >&2
exit 1
