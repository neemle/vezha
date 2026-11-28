#!/usr/bin/env bash
# Self-test of scripts/ci/check-domain-deps.sh (VEZHA-34 D1 QA): the dependency rule of the domain crate against PLANTED
# violations. The real tree must pass; every plant below must make the script fail; a few harmless variants must keep it
# green (no false alarm on the shapes the crate really has).
#
#   test-domain-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifest, the lock and the sources of the crate through
# DOMAIN_DEPS_ROOT, so the working tree is never touched; no compile, no cargo. Needs bash, awk, find, xargs, sed.
# Exit 0 when every case behaves as expected.
#
# What the script does NOT see (documented, not asserted here): a multi-line `use std::{\n env,\n fs }`, a randomness or
# clock source reached through an allowed crate's other entry point, a `[dev-dependencies]` entry by itself (the Cargo.lock
# entry, which lists dev-dependencies too, is the backstop: case "lock lists tokio"), code outside src/ other than build.rs.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${DOMAIN_DEPS_SCRIPT:-$root/scripts/ci/check-domain-deps.sh}   # the override is for the mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-domain"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-domain-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-domain"
fail=0
total=0

reset() {
  rm -rf "$p"
  mkdir -p "$d/src"
  cp "$root/rust-backend/Cargo.lock" "$p/rust-backend/Cargo.lock"
  cp "$root/rust-backend/Cargo.toml" "$p/rust-backend/Cargo.toml"   # the workspace entry of uuid (D3a QA, check 2c)
  cp "$src_crate/Cargo.toml" "$d/Cargo.toml"
  for f in "$src_crate"/src/*.rs; do cp "$f" "$d/src/"; done
  mkdir -p "$p/rust-backend/crates/vezha-backend/src"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$p/rust-backend/crates/vezha-backend/Cargo.toml"
  if [ -f "$root/rust-backend/crates/vezha-backend/src/datetime.rs" ]; then
    cp "$root/rust-backend/crates/vezha-backend/src/datetime.rs" "$facade"
  fi
}
facade="$p/rust-backend/crates/vezha-backend/src/datetime.rs"
facade_add() { printf '%s\n' "$1" >>"$facade"; }

# check NAME green|red [needle]: runs the script on the tree as it is now
check() {
  local name=$1 want=$2 needle=${3:-} out rc
  total=$((total + 1))
  out=$(DOMAIN_DEPS_ROOT="$p" bash "$script" 2>&1)
  rc=$?
  if [ "$want" = green ]; then
    if [ "$rc" -eq 0 ]; then echo "ok   green: $name"; else echo "FAIL green: $name (exit $rc): $(printf '%s' "$out" | head -n 2)"; fail=$((fail + 1)); fi
  else
    if [ "$rc" -eq 1 ] && { [ -z "$needle" ] || printf '%s' "$out" | grep -qF -- "$needle"; }; then
      echo "ok   red:   $name"
    else
      echo "FAIL red:   $name (exit $rc, wanted 1 and '$needle'): $(printf '%s' "$out" | head -n 2)"; fail=$((fail + 1))
    fi
  fi
}

manifest_add() { printf '%s\n' "$1" >>"$d/Cargo.toml"; }
manifest_before_time() { sed -i "s|^time = |$1\ntime = |" "$d/Cargo.toml"; }
src_add() { printf '%s\n' "$2" >>"$d/src/pagination.rs"; }

reset
check "the real crate" green

# ---- the manifest
reset; manifest_add '[build-dependencies]
tokio = "1"';                                         check "build-dependencies tokio" red "depends on 'tokio'"
reset; manifest_add "[target.'cfg(unix)'.dependencies]
tokio = \"1\"";                                       check "target-specific dependencies tokio" red "depends on 'tokio'"
reset; manifest_add "[target.'cfg(unix)'.dependencies] # note
tokio = \"1\"";                                       check "target table header with a trailing comment" red "depends on 'tokio'"
reset; manifest_add '[dependencies] # again
tokio = "1"';                                         check "dependencies header with a trailing comment" red "depends on 'tokio'"
reset; manifest_before_time '"tokio" = "1"';          check "quoted key" red "depends on 'tokio'"
reset; manifest_before_time 'tokio.workspace = true'; check "tokio.workspace = true" red "depends on 'tokio'"
reset; manifest_before_time 'tokio = { workspace = true }'; check "workspace-inherited tokio" red "depends on 'tokio'"
reset; manifest_before_time 'foo = { package = "tokio", version = "1" }'; check "renamed package" red "renames a dependency"
reset; manifest_add '[dependencies.tokio]
version = "1"';                                       check "dependencies.tokio table" red "depends on 'tokio'"
reset; manifest_add '[dependencies."tokio"]
version = "1"';                                       check "quoted dependencies.\"tokio\" table" red "depends on 'tokio'"
reset; manifest_add '[lib]
path = "../vezha-backend/src/main.rs"';               check "[lib] path outside src" red "'path ="
reset; manifest_add '[[bin]]
name = "x"
path = "src/x.rs"';                                   check "[[bin]] path" red "'path ="
reset; sed -i 's|^license.workspace = true|license.workspace = true\nbuild = "build.rs"|' "$d/Cargo.toml"; check "package.build key" red "'build ="
reset; : >"$d/build.rs";                              check "a build.rs file" red "build.rs"
reset; sed -i 's|^default = \[\]|default = ["test-support"]|' "$d/Cargo.toml"; check "default = [test-support]" red "'default' of vezha-domain is not empty"
reset; sed -i 's|^default = \[\]|default = [\n"postgres"]|' "$d/Cargo.toml"; check "default multi-line postgres" red "'default' of vezha-domain is not empty"
reset; sed -i 's|^postgres-types = { workspace = true, optional = true }|postgres-types = { workspace = true }|' "$d/Cargo.toml"; check "postgres-types not optional" red "must be \`optional = true\`"
reset; sed -i 's|^bytes = { workspace = true, optional = true }|bytes = { workspace = true }|' "$d/Cargo.toml"; check "bytes not optional" red "must be \`optional = true\`"
reset; sed -i '/^name = "vezha-domain"$/,/^\]/ s/^ "time",/ "time",\n "tokio",/' "$p/rust-backend/Cargo.lock"; check "lock lists tokio (the backstop for dev-dependencies)" red "Cargo.lock: vezha-domain depends on 'tokio'"
reset; sed -i '/^name = "vezha-domain"$/,/^$/ s/^name = "vezha-domain"$/name = "vezha-domainx"/' "$p/rust-backend/Cargo.lock"; check "lock without the package" red "no package vezha-domain"

# ---- (D3a QA) the features of uuid: the domain gets no random source (v4 / v7 / rng), through its own entry or the workspace's
ws="$p/rust-backend/Cargo.toml"
reset; sed -i 's|^uuid = { workspace = true }|uuid = { workspace = true, features = ["v4"] }|' "$d/Cargo.toml";   check "uuid: features v4 in the domain manifest" red "key on uuid"
reset; sed -i 's|^uuid = { workspace = true }|uuid = { workspace = true, default-features = false }|' "$d/Cargo.toml"; check "uuid: default-features = false alone in the domain manifest is fine (no random source)" green
reset; sed -i 's|^uuid = { workspace = true }|uuid.workspace = true\nuuid.features = ["v4"]|' "$d/Cargo.toml"; check "uuid: dotted features key" red "key on uuid"
reset; sed -i 's|^uuid = { workspace = true }|[dependencies.uuid]\nworkspace = true\nfeatures = ["v4"]|' "$d/Cargo.toml"; check "uuid: [dependencies.uuid] table with features" red "key on uuid"
reset; sed -i 's|^uuid = "1.18.1"|uuid = { version = "1.18.1", features = ["v4", "serde"] }|' "$ws"; check "uuid: the workspace entry regains v4 / serde" red "key on uuid"
reset; sed -i 's|^uuid = "1.18.1"|uuid = { version = "1.18.1", features = ["v7"] }|' "$ws";             check "uuid: the workspace entry gets v7" red "key on uuid"
reset; sed -i 's|^uuid = "1.18.1"|[workspace.dependencies.uuid]\nversion = "1.18.1"\nfeatures = ["rng"]|' "$ws"; check "uuid: [workspace.dependencies.uuid] table with features" red "key on uuid"
reset; sed -i 's|^uuid = "1.18.1"|uuid = { version = "1.18.1", default-features = false }|' "$ws";       check "uuid: the workspace entry without the default features and no features key is fine" green
reset; rm -f "$ws"; check "uuid: no workspace manifest in the tree (a partial copy) is skipped" green
reset; sed -i 's|^uuid = "1.18.1"|# uuid = { features = ["v4"] } is what it used to be\nuuid = "1.18.1"|' "$ws"; check "uuid: a comment that spells features is exempt" green
reset; sed -i 's|^tokio = {|tokio_other = { version = "1", features = ["x"] }\ntokio = {|' "$ws"; check "uuid: features on another workspace entry are fine" green

# ---- the source: every line below is one thing the domain must not do
for case_ in \
  'SystemTime::now|fn zz() { let _ = std::time::SystemTime::now(); }' \
  'Instant::now|fn zz() { let _ = std::time::Instant::now(); }' \
  'Instant alias|use std::time::Instant as I; fn zz() { let _ = I::now(); }' \
  'now_utc|fn zz() { let _ = time::OffsetDateTime::now_utc(); }' \
  'now_local|fn zz() { let _ = time::OffsetDateTime::now_local(); }' \
  'UNIX_EPOCH|fn zz() { let _ = std::time::UNIX_EPOCH; }' \
  'use ::tokio|use ::tokio::time::sleep;' \
  'extern crate tokio|extern crate tokio;' \
  'anyhow|use anyhow::Result;' \
  'async fn|pub async fn zz() {}' \
  'async block|fn zz() { let _f = async { 1 }; }' \
  'async move block|fn zz() { let _f = async move { 1 }; }' \
  'async closure|fn zz() { let _f = async || 1; }' \
  'await|fn zz() { let _ = x.await; }' \
  'std::env|fn zz() { let _ = std::env::var("X"); }' \
  'group use env/fs|use std::{env, fs};' \
  'group use thread|use std::{thread};' \
  'group use process|use std::{io, process};' \
  'group use net|use std::{net::TcpStream};' \
  'std::fs|fn zz() { let _ = std::fs::read("x"); }' \
  'std::net|use std::net::TcpStream;' \
  'std::process|fn zz() { std::process::exit(1); }' \
  'std::thread|fn zz() { std::thread::sleep(std::time::Duration::ZERO); }' \
  'Uuid::new_v4|fn zz() { let _ = uuid::Uuid::new_v4(); }' \
  'Uuid::now_v7|fn zz() { let _ = uuid::Uuid::now_v7(); }' \
  'rand::random|fn zz() { let _ = rand::random::<u8>(); }' \
  'getrandom|fn zz() { let _ = getrandom::getrandom(&mut []); }'; do
  name=${case_%%|*}; code=${case_#*|}
  reset; src_add x "$code"; check "source: $name" red "the domain source reads"
done
reset; printf 'fn zz() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/sub.rs"; check "source in a new file" red "the domain source reads"
reset; mkdir -p "$d/src/sub"; printf 'fn zz() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/sub/m.rs"; check "source in a subdirectory" red "the domain source reads"
reset; printf 'fn zz() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/clock_tests.rs"; printf 'mod clock_tests;\n' >>"$d/src/lib.rs"; check "a *_tests module declared without #[cfg(test)]" red "without #[cfg(test)]"
reset; printf 'fn zz() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/clock_tests.rs"; printf '#[cfg(test)]\nmod clock_tests;\n' >>"$d/src/lib.rs"; check "a *_tests module under #[cfg(test)] stays exempt" green

# ---- the clock facade of the backend (mapped to the domain layer, so pinned to its four functions)
reset; facade_add 'pub(crate) fn later() -> i64 { 0 }';                                   check "facade: a fifth function" red "clock facade"
reset; facade_add 'pub(crate) fn now2() { let _ = std::fs::read("x"); }';                 check "facade: a file read" red "clock facade"
reset; facade_add 'fn t() { let _ = std::time::SystemTime::now(); }';                      check "facade: SystemTime" red "clock facade"
reset; facade_add 'fn t() { let _ = std::env::var("X"); }';                                check "facade: the environment" red "clock facade"
reset; facade_add 'use std::{env, fs};';                                                   check "facade: group use" red "clock facade"
reset; facade_add 'pub(crate) async fn now() {}';                                          check "facade: async" red "clock facade"
reset; facade_add 'use tokio::time::sleep;';                                               check "facade: tokio" red "clock facade"
reset; facade_add '// fn not_code() and SystemTime in a comment';                          check "facade: a comment is exempt" green

# ---- test-support is for dev-dependencies only
be="$p/rust-backend/crates/vezha-backend/Cargo.toml"
reset; sed -i 's|^vezha-domain = { path = "../vezha-domain", features = \["postgres"\] }|vezha-domain = { path = "../vezha-domain", features = ["postgres", "test-support"] }|' "$be"; check "test-support in [dependencies] of the backend" red "of vezha-domain on outside [dev-dependencies]"
reset; printf '[build-dependencies]\nvezha-domain = { path = "../vezha-domain", features = ["test-support"] }\n' >>"$be"; check "test-support in [build-dependencies]" red "of vezha-domain on outside [dev-dependencies]"
reset; check "test-support in [dev-dependencies] only (the real backend manifest)" green

# ---- shapes that are fine and must stay green
reset; src_add x '// a comment about SystemTime::now() and async fn is not code'; check "a comment line is exempt" green
reset; src_add x 'pub fn plain(now: std::time::Instant) -> std::time::Instant { now }'; check "an Instant taken as an argument" green
reset; src_add x 'use std::sync::{Mutex, atomic::AtomicU64};'; check "std::sync group use" green
reset; src_add x 'pub fn operand_of(x: u32) -> u32 { x }  // operand::'; check "a word that ends in rand" green

echo
if [ "$fail" -eq 0 ]; then
  echo "test-domain-deps: $total cases behaved as expected"
  exit 0
fi
echo "test-domain-deps: $fail of $total cases FAILED" >&2
exit 1
