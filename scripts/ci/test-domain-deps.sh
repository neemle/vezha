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
# (D5, QA-D4-02: a multi-line `use std::{\n env,\n fs }`, `std :: net`, `extern crate`, `use std as s`, `std::os`, `std::io`, a
# type alias of `Instant` and the others of the "evasion:" block below are SEEN now: the scan reads a file as one joined text.)
# What the script does NOT see (documented, not asserted here): a randomness or
# clock source reached through an allowed crate's other entry point, a `[dev-dependencies]` entry by itself (the Cargo.lock
# entry, which lists dev-dependencies too, is the backstop: case "lock lists tokio"), code outside src/ other than build.rs,
# (D3a2 QA) an I/O or entropy entry point of an allowed crate (`serde_json::from_reader(std::io::stdin())`, `to_writer`,
# `RandomState::new`: the standard library's own HashMap reads the OS entropy, so it cannot be banned), a `[patch]` of an allowed
# crate to a fork in the workspace manifest (the supply-chain gates read sources), and a `features` entry written as a dotted
# key of the root table (`features.postgres = [..]`).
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
# (VEZHA-34 D5) the domain manifest asks for the feature `serde` of uuid (the telemetry payload derives Deserialize over Uuid):
# that, and nothing else, is allowed there; the manifest line the plants below replace is the real one
uu='^uuid = { workspace = true, features = \["serde"\] }'
reset; sed -i "s|$uu|uuid = { workspace = true, features = [\"v4\"] }|" "$d/Cargo.toml";   check "uuid: features v4 in the domain manifest" red "the feature 'v4'"
reset; sed -i "s|$uu|uuid = { workspace = true, features = [\"serde\", \"v4\"] }|" "$d/Cargo.toml"; check "uuid: serde and v4 in the domain manifest" red "the feature 'v4'"
reset; sed -i "s|$uu|uuid = { workspace = true, features = [\"serde\", \"rng\"] }|" "$d/Cargo.toml"; check "uuid: serde and rng in the domain manifest" red "the feature 'rng'"
reset; sed -i "s|$uu|uuid = { workspace = true, features = [\"serde\", \"v7\"] }|" "$d/Cargo.toml"; check "uuid: serde and v7 in the domain manifest" red "the feature 'v7'"
reset; sed -i "s|$uu|uuid = { workspace = true, features = [\"fast-rng\"] }|" "$d/Cargo.toml"; check "uuid: fast-rng in the domain manifest" red "the feature 'fast-rng'"
reset; sed -i "s|$uu|uuid = { workspace = true, features = [\"serde\"], default-features = false }|" "$d/Cargo.toml"; check "uuid: serde with default-features = false is fine" green
reset; sed -i "s|$uu|uuid = { workspace = true, default-features = false }|" "$d/Cargo.toml"; check "uuid: default-features = false alone in the domain manifest is fine (no random source; the D4 case, kept)" green
reset; sed -i "s|$uu|uuid = { workspace = true, features = [\n  \"serde\",\n  \"v4\",\n] }|" "$d/Cargo.toml"; check "uuid: a multi-line features array with v4" red "the feature 'v4'"
reset; sed -i "s|$uu|uuid = { workspace = true } # features = [\"v4\"] is what the telemetry payload would not need|" "$d/Cargo.toml"; check "uuid: no features at all is fine, a comment that spells them is exempt" green
reset; sed -i "s|$uu|uuid.workspace = true\nuuid.features = [\"v4\"]|" "$d/Cargo.toml"; check "uuid: dotted features key" red "the feature 'v4'"
reset; sed -i "s|$uu|uuid.workspace = true\nuuid.features = [\"serde\"]|" "$d/Cargo.toml"; check "uuid: dotted features key with serde is fine" green
reset; sed -i "/$uu/d" "$d/Cargo.toml"; manifest_add '[dependencies.uuid]
workspace = true
features = ["v4"]';                                                                      check "uuid: [dependencies.uuid] table with features" red "the feature 'v4'"
reset; sed -i "/$uu/d" "$d/Cargo.toml"; manifest_add '[dependencies.uuid]
workspace = true
features = ["serde"]';                                                                   check "uuid: [dependencies.uuid] table with serde is fine" green
reset; manifest_add '[dev-dependencies.uuid]
workspace = true
features = ["v4"]';                                                                      check "uuid: [dev-dependencies.uuid] table with v4" red "the feature 'v4'"
reset; sed -i "s|$uu|uuid = { workspace = true, features = serde_features }|" "$d/Cargo.toml"; check "uuid: a features value this check cannot read" red "cannot read"
reset; sed -i 's|^uuid = "1.18.1"|uuid = { version = "1.18.1", features = ["v4", "serde"] }|' "$ws"; check "uuid: the workspace entry regains v4 / serde" red "key on uuid"
reset; sed -i 's|^uuid = "1.18.1"|uuid = { version = "1.18.1", features = ["v7"] }|' "$ws";             check "uuid: the workspace entry gets v7" red "key on uuid"
reset; sed -i 's|^uuid = "1.18.1"|[workspace.dependencies.uuid]\nversion = "1.18.1"\nfeatures = ["rng"]|' "$ws"; check "uuid: [workspace.dependencies.uuid] table with features" red "key on uuid"
reset; sed -i 's|^uuid = "1.18.1"|uuid = { version = "1.18.1", default-features = false }|' "$ws";       check "uuid: the workspace entry without the default features and no features key is fine" green
reset; rm -f "$ws"; check "uuid: no workspace manifest in the tree (a partial copy) is skipped" green
reset; sed -i 's|^uuid = "1.18.1"|# uuid = { features = ["v4"] } is what it used to be\nuuid = "1.18.1"|' "$ws"; check "uuid: a comment that spells features is exempt" green
reset; sed -i 's|^tokio = {|tokio_other = { version = "1", features = ["x"] }\ntokio = {|' "$ws"; check "uuid: features on another workspace entry are fine" green

# ---- (D3a2) serde_json and sha2: the minimum feature set, in the domain manifest and in the workspace entry they inherit
sj='^serde_json = { workspace = true, default-features = false, features = \["alloc"\] }'
sh='^sha2 = { workspace = true, default-features = false }'
reset; check "serde_json / sha2 as the real manifest declares them (alloc only, default-features = false)" green
reset; sed -i "s|$sj|serde_json = { workspace = true, default-features = false, features = [\"alloc\", \"std\"] }|" "$d/Cargo.toml"; check "serde_json: std next to alloc" red "the feature 'std'"
reset; sed -i "s|$sj|serde_json = { workspace = true, default-features = false, features = [\"alloc\", \"preserve_order\"] }|" "$d/Cargo.toml"; check "serde_json: preserve_order (an indexmap, another key order)" red "the feature 'preserve_order'"
reset; sed -i "s|$sj|serde_json = { workspace = true, default-features = false, features = [\"alloc\", \"float_roundtrip\"] }|" "$d/Cargo.toml"; check "serde_json: float_roundtrip (changes how a number parses)" red "the feature 'float_roundtrip'"
reset; sed -i "s|$sj|serde_json = { workspace = true, default-features = false, features = [\"alloc\", \"arbitrary_precision\"] }|" "$d/Cargo.toml"; check "serde_json: arbitrary_precision" red "the feature 'arbitrary_precision'"
reset; sed -i "s|$sj|serde_json = { workspace = true, default-features = false, features = [\"std\"] }|" "$d/Cargo.toml"; check "serde_json: std instead of alloc" red "the feature 'std'"
reset; sed -i "s|$sj|serde_json = { workspace = true, features = [\"alloc\"] }|" "$d/Cargo.toml"; check "serde_json: default features left on (std)" red "serde_json in the domain manifest must say"
reset; sed -i "s|$sj|serde_json = { workspace = true }|" "$d/Cargo.toml"; check "serde_json: workspace = true alone (default features, std)" red "serde_json in the domain manifest must say"
reset; sed -i "s|$sj|serde_json = { workspace = true, default_features = false, features = [\"alloc\"] }|" "$d/Cargo.toml"; check "serde_json: the default_features spelling is read as the same key" green
reset; sed -i "s|$sj|serde_json = { workspace = true, default-features = false, features = [\"alloc\"] }\nserde_json.features = [\"std\"]|" "$d/Cargo.toml"; check "serde_json: a dotted features key next to the inline one" red "the feature 'std'"
reset; sed -i "s|$sj|[dependencies.serde_json]\nworkspace = true\ndefault-features = false\nfeatures = [\"alloc\", \"raw_value\"]|" "$d/Cargo.toml"; check "serde_json: [dependencies.serde_json] table with raw_value" red "the feature 'raw_value'"
reset; sed -i "s|$sj|serde_json = { workspace = true, default-features = false, features = [\n  \"alloc\",\n  \"unbounded_depth\",\n] }|" "$d/Cargo.toml"; check "serde_json: a multi-line features array" red "the feature 'unbounded_depth'"
reset; sed -i "s|$sj|serde_json = { workspace = true, default-features = false, features = FEATURES }|" "$d/Cargo.toml"; check "serde_json: a features value the check cannot read" red "cannot read"
reset; sed -i "s|$sj|# serde_json = { features = [\"std\"] } would be refused\nserde_json = { workspace = true, default-features = false, features = [\"alloc\"] }|" "$d/Cargo.toml"; check "serde_json: a comment that spells features is exempt" green
reset; sed -i "s|$sh|sha2 = { workspace = true }|" "$d/Cargo.toml"; check "sha2: workspace = true alone (default features, std)" red "sha2 in the domain manifest must say"
reset; sed -i "s|$sh|sha2 = { workspace = true, default-features = false, features = [\"std\"] }|" "$d/Cargo.toml"; check "sha2: std" red "sha2: the feature 'std'"
reset; sed -i "s|$sh|sha2 = { workspace = true, default-features = false, features = [\"asm\"] }|" "$d/Cargo.toml"; check "sha2: asm (a C or assembly build)" red "sha2: the feature 'asm'"
reset; sed -i "s|$sh|sha2 = { workspace = true, default-features = false, features = [\"force-soft\", \"oid\"] }|" "$d/Cargo.toml"; check "sha2: force-soft and oid" red "sha2: the feature"
reset; sed -i "s|$sh|sha2.workspace = true\nsha2.default-features = false\nsha2.features = [\"compress\"]|" "$d/Cargo.toml"; check "sha2: dotted keys with a feature" red "sha2: the feature 'compress'"
reset; sed -i "s|$sh|sha2.workspace = true|" "$d/Cargo.toml"; check "sha2: dotted workspace key without default-features = false" red "sha2 in the domain manifest must say"
reset; sed -i "s|$sh|sha2 = { workspace = true, default-features = false, features = [] }|" "$d/Cargo.toml"; check "sha2: an empty features list is the same as none" green
reset; sed -i 's|^serde_json = "1.0.149"|serde_json = { version = "1.0.149", features = ["preserve_order"] }|' "$ws"; check "serde_json: the workspace entry gets preserve_order (inherited by the domain)" red "workspace entry of rust-backend/Cargo.toml"
reset; sed -i 's|^serde_json = "1.0.149"|[workspace.dependencies.serde_json]\nversion = "1.0.149"\nfeatures = ["arbitrary_precision"]|' "$ws"; check "serde_json: [workspace.dependencies.serde_json] table with features" red "workspace entry of rust-backend/Cargo.toml"
reset; sed -i 's|^sha2 = "0.10.9"|sha2 = { version = "0.10.9", features = ["asm"] }|' "$ws"; check "sha2: the workspace entry gets asm" red "features\` key on sha2"
reset; sed -i 's|^sha2 = "0.10.9"|sha2 = { version = "0.10.9", default-features = false }|' "$ws"; check "sha2: the workspace entry without the default features is fine" green
reset; sed -i 's|^serde_json = "1.0.149"|serde_json = { version = "1.0.149", default-features = false }|' "$ws"; check "serde_json: the workspace entry without the default features is fine" green
reset; manifest_before_time 'reqwest = { workspace = true }'; check "the closed list still refuses reqwest next to the two new crates" red "depends on 'reqwest'"
reset; manifest_before_time 'serde_json_extra = "1"';                  check "a crate whose name starts with serde_json is not serde_json" red "depends on 'serde_json_extra'"
reset; sed -i '/^name = "vezha-domain"$/,/^\]/ s/^ "time",/ "reqwest",\n "time",/' "$p/rust-backend/Cargo.lock"; check "lock lists reqwest (the backstop next to serde_json and sha2)" red "Cargo.lock: vezha-domain depends on 'reqwest'"

# ---- (D3a2 QA) the [features] table, a trailing comment that spells default-features, and the dev-dependencies table form
pg='^postgres = \["dep:postgres-types", "dep:bytes"\]'
reset; sed -i "s|$pg|postgres = [\"dep:postgres-types\", \"dep:bytes\", \"serde_json/std\"]|" "$d/Cargo.toml"; check "[features]: postgres switches serde_json/std on" red "turns a feature of 'serde_json' on"
reset; sed -i "s|$pg|postgres = [\"dep:postgres-types\", \"dep:bytes\", \"uuid/v4\"]|" "$d/Cargo.toml"; check "[features]: postgres switches uuid/v4 on (a random source in the production build)" red "turns a feature of 'uuid' on"
reset; sed -i "s|$pg|postgres = [\"dep:postgres-types\", \"dep:bytes\", \"sha2/asm\"]|" "$d/Cargo.toml"; check "[features]: postgres switches sha2/asm on" red "turns a feature of 'sha2' on"
reset; sed -i 's|^test-support = \[\]|test-support = ["serde_json?/preserve_order"]|' "$d/Cargo.toml"; check "[features]: test-support with a weak dependency feature (crate?/feature)" red "turns a feature of 'serde_json' on"
reset; sed -i "s|$pg|postgres = [\n  \"dep:postgres-types\",\n  \"dep:bytes\",\n  \"time/local-offset\",\n]|" "$d/Cargo.toml"; check "[features]: a multi-line list that switches time/local-offset on" red "turns a feature of 'time' on"
reset; sed -i "s|$pg|postgres = [\"dep:postgres-types\", \"dep:bytes\", \"postgres-types/with-time-0_3\", \"bytes?/std\"]|" "$d/Cargo.toml"; check "[features]: the E1 crates may be configured there" green
reset; sed -i "s|$pg|postgres = [\"dep:postgres-types\", \"dep:bytes\"] # not serde_json/std|" "$d/Cargo.toml"; check "[features]: a comment that spells crate/feature is exempt" green
reset; sed -i "s|$sj|serde_json = { workspace = true, features = [\"alloc\"] } # default-features = false|" "$d/Cargo.toml"; check "serde_json: default features ON with a trailing comment that says default-features = false" red "serde_json in the domain manifest must say"
reset; sed -i "s|$sh|sha2 = { workspace = true } # default-features = false|" "$d/Cargo.toml"; check "sha2: default features ON with a trailing comment that says default-features = false" red "sha2 in the domain manifest must say"
reset; sed -i "s|$sh|sha2 = { workspace = true, default-features = false } # features = [\"asm\"] would be refused|" "$d/Cargo.toml"; check "sha2: a trailing comment that spells features is exempt" green
reset; manifest_add '[dev-dependencies.serde_json]
workspace = true
features = ["preserve_order"]';                                       check "serde_json: [dev-dependencies.serde_json] table with preserve_order" red "the feature 'preserve_order'"
reset; manifest_add "[target.'cfg(unix)'.dev-dependencies.sha2]
workspace = true
features = [\"asm\"]";                                                check "sha2: [target.*.dev-dependencies.sha2] table with asm" red "the feature 'asm'"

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

# ---- (VEZHA-34 D5, QA-D4-02) the evasions of the old line-by-line scan: each of these was GREEN before the scan read a file as one
#      joined text; the names are the shapes of the QA's evade.sh. The `$'..\n..'` texts are the shape rustfmt writes.
for case_ in \
  $'multi-line use std::{ net::TcpStream }|use std::{\n    net::TcpStream,\n};' \
  $'multi-line use std::{ env, fs }|use std::{\n    env,\n    fs,\n};' \
  $'a nested group with net after a closed brace|use std::{collections::{HashMap, HashSet}, net::TcpStream};' \
  $'a nested multi-line group with net|use std::{\n    collections::{\n        HashMap,\n    },\n    net::{TcpStream, UdpSocket},\n};' \
  'std :: net (spaces around ::)|fn zz() { let _ = std :: net :: TcpStream::connect("x"); }' \
  $'std::<newline>net|fn zz() { let _ = std::\n    net::TcpStream::connect("x"); }' \
  $'std<newline>::net|fn zz() { let _ = std\n    ::net::TcpStream::connect("x"); }' \
  'extern crate std as s|extern crate std as s; fn zz() { let _ = s::net::TcpStream::connect("x"); }' \
  'extern crate alloc|extern crate alloc;' \
  'use std as s|use std as s; fn zz() { let _ = s::net::TcpStream::connect("x"); }' \
  'use ::std as s|use ::std as s; fn zz() { let _ = s::fs::read("x"); }' \
  'use std::{self as s}|use std::{self as s}; fn zz() { let _ = s::net::TcpStream::connect("x"); }' \
  'use std::*|use std::*; fn zz() { let _ = net::TcpStream::connect("x"); }' \
  'use std::{*}|use std::{*}; fn zz() { let _ = net::TcpStream::connect("x"); }' \
  'std::os::unix::net::UnixStream|fn zz() { let _ = std::os::unix::net::UnixStream::connect("x"); }' \
  'std::os::fd|fn zz(fd: std::os::fd::RawFd) -> i32 { fd }' \
  $'use std::{ os }|use std::{\n    os::fd::RawFd,\n};' \
  'std::io stdout write|fn zz() { use std::io::Write; let _ = std::io::stdout().write_all(b"x"); }' \
  $'use std::{ io } multi-line|use std::{\n    fmt,\n    io,\n};' \
  'println!|fn zz() { println!("x"); }' \
  'eprintln! split from its bang|fn zz() { eprintln !("x"); }' \
  'dbg!|fn zz() { let _ = dbg!(1); }' \
  $'Instant::now split over lines|fn zz() { let _ = std::time::Instant\n    ::now(); }' \
  'Instant::now through <..>|fn zz() { let _ = <std::time::Instant>::now(); }' \
  'Instant::elapsed|fn zz(t: std::time::Instant) -> std::time::Duration { t.elapsed() }' \
  'a type alias of Instant|type Clk = std::time::Instant; fn zz() { let _ = Clk::now(); }' \
  'an aliased import of Instant, grouped|use std::time::{Duration, Instant as I}; fn zz() { let _ = I::now(); }' \
  $'SystemTime::now split over lines|fn zz() { let _ = std::time::SystemTime\n    ::now(); }' \
  'a block comment between the path segments|fn zz() { let _ = std::/* x */net::TcpStream::connect("x"); }'; do
  name=${case_%%|*}; code=${case_#*|}
  reset; src_add x "$code"; check "evasion: $name" red "the domain source reads"
done
# ... and the shapes that must stay green (what rustfmt writes for the allowed modules, and the declared by-design cases)
reset; src_add x $'use std::{\n    collections::{HashMap, HashSet},\n    fmt::{self, Write as _},\n    sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}},\n};'; check "a multi-line std group of allowed modules, nested braces and self" green
reset; src_add x $'use std::{\n    borrow::Cow,\n    time::Duration,\n};';                              check "a multi-line std group: borrow and time::Duration" green
reset; src_add x $'pub fn at(now: std::time::Instant,\n    later: std::time::Instant) -> bool { later >= now }'; check "std::time::Instant as a type over two lines (the log gate takes one as an argument: by design)" green
reset; src_add x $'pub fn s(x: &str) -> String {\n    let mut o = String::new();\n    std::fmt::Write::write_str(&mut o, x).ok();\n    o\n}'; check "std::fmt over lines" green
reset; src_add x 'pub fn bang(a: u32, b: u32) -> bool { a != b } // not a macro'; check "a comparison next to the word print is no macro (a != b)" green
reset; src_add x 'pub fn print(a: u32) -> bool { print != a } fn print() {}' ; check "a function named print without a bang" green
reset; src_add x $'// use std::{\n// net::TcpStream };\n/// std :: net in a doc comment\nfn zz() {}'; check "multi-line comments naming std::net are exempt" green
reset; src_add x 'use core::{net::IpAddr, fmt::{self, Write as _}};'; check "core group with net and self is allowed" green
reset; printf 'fn zz() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/sub.rs"; check "source in a new file" red "the domain source reads"
reset; mkdir -p "$d/src/sub"; printf 'fn zz() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/sub/m.rs"; check "source in a subdirectory" red "the domain source reads"
reset; printf 'fn zz() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/clock_tests.rs"; printf 'mod clock_tests;\n' >>"$d/src/lib.rs"; check "a *_tests module declared without #[cfg(test)]" red "without #[cfg(test)]"
reset; printf 'fn zz() { let _ = std::time::SystemTime::now(); }\n' >"$d/src/clock_tests.rs"; printf '#[cfg(test)]\nmod clock_tests;\n' >>"$d/src/lib.rs"; check "a *_tests module under #[cfg(test)] stays exempt" green

# ---- (VEZHA-34 D4) `core::net`: the value types are allowed, `std::net` stays banned whatever it is used for
reset; src_add x 'use core::net::IpAddr;';                                                check "core::net::IpAddr is allowed" green
reset; src_add x 'use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};';              check "core::net group of the four value types is allowed" green
reset; src_add x 'use core::{fmt, net::IpAddr};';                                          check "core::{.., net::IpAddr} group is allowed" green
reset; src_add x 'pub fn ip(a: core::net::IpAddr) -> core::net::IpAddr { a.to_canonical() }'; check "core::net in a signature is allowed" green
reset; src_add x 'pub fn p(t: &str) -> Option<core::net::SocketAddr> { t.parse().ok() }';  check "core::net::SocketAddr parse is allowed" green
reset; src_add x 'use std::net::IpAddr;';                                                  check "std::net::IpAddr is refused (the same type, spelled with the module that holds the sockets)" red "the domain source reads"
reset; src_add x 'use std::net::{IpAddr, TcpStream};';                                     check "std::net group with a socket is refused" red "the domain source reads"
reset; src_add x 'use std::{net::IpAddr};';                                                check "std::{net::IpAddr} group is refused" red "the domain source reads"
reset; src_add x 'pub fn ip(a: std::net::Ipv4Addr) -> std::net::Ipv4Addr { a }';           check "std::net::Ipv4Addr in a signature is refused" red "the domain source reads"
reset; src_add x 'use core::net::IpAddr; use std::net::UdpSocket;';                        check "core::net next to std::net::UdpSocket is refused" red "the domain source reads"
reset; src_add x '// std::net is mentioned in a comment, core::net::IpAddr is the type';   check "a comment that names std::net is exempt" green
reset; printf 'use core::net::IpAddr;\npub fn zz(a: IpAddr) -> bool { a.is_loopback() }\n' >"$d/src/net_tests.rs"; printf '#[cfg(test)]\nmod net_tests;\n' >>"$d/src/lib.rs"; check "core::net in a test module is allowed" green
reset; facade_add 'use core::net::IpAddr;';                                               check "facade: core::net is not on its list either" green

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

# ---- (VEZHA-34 D5 QA) the `*_tests.rs` exemption is sound only for a module that is test-only: read in every scanned file, with its
# attributes, not in lib.rs by the module's name alone
reset; printf 'pub fn zz() { let _ = std::fs::read("x"); }\n' >"$d/src/evil_tests.rs"; printf '#[path = "evil_tests.rs"]\npub mod evil;\n' >>"$d/src/lib.rs"; check "qa: an exempt *_tests.rs file compiled under another module name through #[path]" red "without #[cfg(test)]"
reset; printf 'pub fn zz() { let _ = std::fs::read("x"); }\n' >"$d/src/evil_tests.rs"; printf '#[cfg(test)]\n#[path = "evil_tests.rs"]\nmod evil;\n' >>"$d/src/lib.rs"; check "qa: the same under #[cfg(test)] (cfg first) stays green" green
reset; printf 'pub fn zz() { let _ = std::fs::read("x"); }\n' >"$d/src/evil_tests.rs"; printf '#[path = "evil_tests.rs"]\n#[cfg(test)]\nmod evil;\n' >>"$d/src/lib.rs"; check "qa: the same under #[cfg(test)] (path first) stays green" green
reset; printf 'pub mod sub;\n' >>"$d/src/lib.rs"; printf 'pub mod evil_tests;\n' >"$d/src/sub.rs"; check "qa: a nested module declares mod x_tests; without #[cfg(test)]" red "without #[cfg(test)]"
reset; printf 'pub mod sub;\n' >>"$d/src/lib.rs"; printf '#[cfg(test)]\nmod evil_tests;\n' >"$d/src/sub.rs"; check "qa: a nested module declares mod x_tests; under #[cfg(test)]" green
reset; printf 'pub mod sub;\n' >>"$d/src/lib.rs"; printf '// the tests\n#[cfg(test)]\n// still the attribute above\n#[path = "sub_tests.rs"]\nmod t;\n' >"$d/src/sub.rs"; check "qa: a comment between the attributes and the declaration" green
reset; printf 'pub mod sub;\n' >>"$d/src/lib.rs"; printf '#[cfg(test)]\nuse std::fmt;\n#[path = "sub_tests.rs"]\nmod t;\n' >"$d/src/sub.rs"; check "qa: a cfg(test) on ANOTHER item does not cover the module" red "without #[cfg(test)]"
reset; printf '#[path = "../outside.rs"]\npub mod outside;\n' >>"$d/src/lib.rs"; check "qa: a #[path] that leaves src/" red "leaves src/"
reset; printf 'pub fn zz() { let _ = std::fs::read("x"); }\n' >"$d/src/evil_tests.rs"; printf '#[path = "evil_tests.rs"] pub mod evil;\n' >>"$d/src/lib.rs"; check "qa: #[path] and the declaration on ONE line, no cfg(test)" red "without #[cfg(test)]"
reset; printf 'pub fn zz() { let _ = std::fs::read("x"); }\n' >"$d/src/evil_tests.rs"; printf '#[cfg(test)] #[path = "evil_tests.rs"] pub mod evil;\n' >>"$d/src/lib.rs"; check "qa: #[cfg(test)], #[path] and the declaration on ONE line" green
# spacing the scan did not normalise: `.` and `async` are written without or with a space the formatter never writes
reset; src_add x 'pub fn t(i: std::time::Instant) -> std::time::Duration { i . elapsed () }'; check "qa: i . elapsed ()" red "a clock read"
reset; src_add x 'pub fn t() { let _ = async{ 1 }; }'; check "qa: async{ with no space" red "async"
reset; src_add x 'pub fn t() { let _ = async move{ 1 }; }'; check "qa: async move{ with no space" red "async"
reset; src_add x 'pub fn t(f: impl core::future::Future<Output = ()>) { let _ = f. await; }'; check "qa: . await with a space" red "async"
reset; src_add x 'pub fn t(is_async: bool) -> u8 { if is_async { 1 } else { 2 } }'; check "qa: an identifier that ENDS in async before a block is no async block" green
reset; printf '#[cfg(test)]\nmod inline_tests { pub fn f() {} }\n' >>"$d/src/lib.rs"; check "qa: an inline test module has no declaration to read" green

echo
if [ "$fail" -eq 0 ]; then
  echo "test-domain-deps: $total cases behaved as expected"
  exit 0
fi
echo "test-domain-deps: $fail of $total cases FAILED" >&2
exit 1
