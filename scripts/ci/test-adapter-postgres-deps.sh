#!/usr/bin/env bash
# Self-test of scripts/ci/check-adapter-postgres-deps.sh (VEZHA-35 PG0b): the dependency rule of the Postgres adapter
# crate against PLANTED evasions. The real tree must pass; every plant below must make the script fail; a few harmless
# variants must keep it green (no false alarm on the shapes the crate really has).
#
#   test-adapter-postgres-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifests, the lock and the build-script probe of the crate
# through ADAPTER_DEPS_ROOT, so the working tree is never touched; no compile, no cargo. Needs bash, awk, sed and python3
# (3.11+, tomllib: the script under test reads the manifests as TOML). Exit 0 when every case behaves as expected.
#
# What the script does NOT see (documented, not asserted here): a banned crate reached through an ALLOWED crate's feature
# that is not in this crate's manifest (that is the --cargo-tree mode's job: it reads the features cargo resolves, and
# CI runs the cargo-tree proof where cargo is available); source text (`extern crate`, a macro that names a crate): without
# a dependency entry such a line does not compile.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${ADAPTER_DEPS_SCRIPT:-$root/scripts/ci/check-adapter-postgres-deps.sh}   # the override is for the mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-adapter-postgres"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-adapter-postgres-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-adapter-postgres"
ws="$p/rust-backend/Cargo.toml"
lock="$p/rust-backend/Cargo.lock"
adapter="$d/Cargo.toml"
backend="$p/rust-backend/crates/vezha-backend/Cargo.toml"
fail=0
total=0

reset() {
  rm -rf "$p"
  mkdir -p "$d/src" "$p/rust-backend/crates/vezha-backend/src" "$p/rust-backend/crates/vezha-domain" "$p/rust-backend/crates/mock-agent"
  cp "$root/rust-backend/Cargo.lock" "$lock"
  cp "$root/rust-backend/Cargo.toml" "$ws"
  cp "$src_crate/Cargo.toml" "$adapter"
  cp "$src_crate/src/lib.rs" "$d/src/lib.rs"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$backend"
  cp "$root/rust-backend/crates/vezha-domain/Cargo.toml" "$p/rust-backend/crates/vezha-domain/Cargo.toml"
  cp "$root/rust-backend/crates/mock-agent/Cargo.toml" "$p/rust-backend/crates/mock-agent/Cargo.toml"
  mkdir -p "$p/rust-backend/.cargo"
  [ ! -f "$root/rust-backend/.cargo/config.toml" ] || cp "$root/rust-backend/.cargo/config.toml" "$p/rust-backend/.cargo/config.toml"
}

# run the script on the tree as it is now: sets out / rc
run() {
  out=$(ADAPTER_DEPS_ROOT="$p" bash "$script" 2>&1)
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
# add_dep FILE TABLE LINE: insert LINE right after the `[TABLE]` header of FILE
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
sed -i 's|^# The pool crate|# chrono is banned; a sqlx / openssl-sys / pq-sys mention in a COMMENT is not a dependency\n# The pool crate|' "$adapter"
check "banned names inside a comment" green
reset
sed -i 's|^vezha-application = { path = "../vezha-application", features = \["test-support"\] }$|vezha-application = { path = "../vezha-application", features = ["test-support"] }\nvezha-domain = { path = "../vezha-domain" }|' "$adapter"
check "the sibling crates vezha-domain and vezha-application in the dev table too (a dev entry may carry test-support)" green
reset
sed -i 's|^tokio = { workspace = true, features = \["net", "io-util", "time", "sync", "macros", "rt-multi-thread"\] }|tokio = { workspace = true, features = ["net", "io-util", "time", "sync", "macros", "rt-multi-thread", "test-util"] }|' "$adapter"
check "another feature of tokio (not pinned) in the dev table" green
reset
rm -rf "$d"
check "a tree without the adapter crate is skipped" green

# ---- red: a banned crate in every place a dependency can hide
for crate in chrono aws-lc-rs openssl openssl-sys native-tls pq-sys tokio-postgres sqlx sea-orm bb8 deadpool-postgres sea-orm-migration reqwest; do
  reset
  add_line "$adapter" dependencies "$crate = \"1\""
  check "$crate in [dependencies]" red "'$crate'"
done
reset
add_line "$adapter" dev-dependencies 'chrono = "0.4"'
check "chrono in [dev-dependencies]" red "dev-dependencies"
reset
printf '\n[build-dependencies]\nchrono = "0.4"\n' >>"$adapter"
check "chrono in [build-dependencies]" red "build-dependencies"
reset
printf '\n[build-dependencies]\ncc = "1"\n' >>"$adapter"
check "any build dependency (none are allowed)" red "'cc'"
reset
printf "\n[target.'cfg(unix)'.dependencies]\nchrono = \"0.4\"\n" >>"$adapter"
check "chrono under a target table" red "chrono"
reset
printf "\n[target.'cfg(windows)'.dev-dependencies]\nopenssl = \"0.10\"\n" >>"$adapter"
check "openssl under a target dev table" red "openssl"
reset
printf '\n[dependencies.chrono]\nversion = "0.4"\ndefault-features = false\n' >>"$adapter"
check "chrono as a [dependencies.NAME] table" red "chrono"
reset
printf '\n[dev-dependencies.chrono]\nversion = "0.4"\n' >>"$adapter"
check "chrono as a [dev-dependencies.NAME] table" red "chrono"
reset
add_line "$adapter" dependencies 'chrono = {'
sed -i '/^chrono = {$/a \  version = "0.4",\n  default-features = false,\n}' "$adapter"
# a newline inside an inline table is TOML 1.1: Cargo's parser may accept it, tomllib (1.0) does not, so the script FAILS CLOSED
# (exit 2: it cannot read the manifest) instead of passing what it cannot see
check_rc2 "chrono as a multi-line inline table (TOML 1.1): unreadable, fail closed"
reset
printf '\n[dev_dependencies]\nchrono = "0.4"\n' >>"$adapter"
check "chrono under the underscore spelling dev_dependencies" red "chrono"
reset
add_line "$adapter" dependencies 'dates = { package = "chrono", version = "0.4" }'
check "chrono behind a renamed package" red "renames its package"
reset
add_line "$adapter" dependencies 'pool = { package = "bb8", version = "0.9" }'
check "bb8 behind a renamed package" red "bb8"
reset
add_line "$adapter" dependencies 'oops = { package = "diesel_migrations", version = "2" }'
check "diesel_migrations behind a renamed package" red "diesel-migrations"
reset
add_line "$adapter" dependencies 'serde = "1"'
check "a crate that is simply not on the closed list (serde)" red "'serde'"
reset
add_line "$adapter" dependencies 'anyhow = { workspace = true }'
check "a workspace-inherited crate that is not on the list (anyhow)" red "'anyhow'"
reset
# PG1: time, uuid, serde_json and async-trait are NORMAL dependencies now (the real tree), each with the features of the workspace
# entry and none of its own
reset
sed -i 's|^time = { workspace = true }$|time = { workspace = true, features = ["formatting"] }|' "$adapter"
check "time with a feature of its own in [dependencies]" red "time in [dependencies] carries"
reset
sed -i 's|^uuid = { workspace = true }$|uuid = { workspace = true, features = ["v4"] }|' "$adapter"
check "uuid with v4 (a random source) in [dependencies]" red "uuid in [dependencies] carries"
reset
sed -i 's|^serde_json = { workspace = true }$|serde_json = { workspace = true, features = ["preserve_order"] }|' "$adapter"
check "serde_json with preserve_order in [dependencies]" red "serde-json in [dependencies] carries"
reset
sed -i 's|^async-trait = { workspace = true }$|async-trait = { workspace = true, features = ["x"] }|' "$adapter"
check "async-trait with a feature of its own in [dependencies]" red "async-trait in [dependencies] carries"
reset
sed -i 's|^vezha-application = { path = "../vezha-application" }$|vezha-application = { path = "../vezha-application", features = ["test-support"] }|' "$adapter"
check "the in-memory doubles (test-support) in [dependencies]" red "vezha-application in [dependencies] carries"
reset
sed -i 's|^uuid = { workspace = true, features = \["v4"\] }$|uuid = { workspace = true, features = ["v4", "fast-rng"] }|' "$adapter"
check "uuid with more features in the DEV table (test code may have a random source)" green

# ---- F-7 (PG1 QA, closed at the PG1 integration): the three crates that were on the list since PG0b are pinned too. The four plants that
# evaded the guard (E06 vezha-domain `postgres`, E07 vezha-domain `test-support`, E08 tokio `net` / `process` / `rt-multi-thread`,
# E09 tracing `log`) and their evasions: another table shape, a target table, the workspace entry, the adapter's own entry asking for
# a feature the workspace happens to give. The real shapes of the crate stay green.
tokio_line='^tokio = { workspace = true, features = \["time", "sync"\] }$'
reset
grep -q "$tokio_line" "$adapter" || { echo "test-adapter-postgres-deps: the tokio line of the adapter manifest changed: update this self-test" >&2; exit 2; }
sed -i 's|^vezha-domain = { path = "../vezha-domain" }$|vezha-domain = { path = "../vezha-domain", features = ["postgres"] }|' "$adapter"
check "E06 vezha-domain with the postgres feature in [dependencies]" red "vezha-domain in [dependencies] carries"
reset
sed -i 's|^vezha-domain = { path = "../vezha-domain" }$|vezha-domain = { path = "../vezha-domain", features = ["test-support"] }|' "$adapter"
check "E07 vezha-domain with test-support in [dependencies]" red "vezha-domain in [dependencies] carries"
reset
sed -i "s|$tokio_line|tokio = { workspace = true, features = [\"time\", \"sync\", \"net\", \"process\", \"rt-multi-thread\"] }|" "$adapter"
check "E08 tokio with net, process and rt-multi-thread in [dependencies]" red "tokio in [dependencies] carries"
reset
sed -i 's|^tracing = { workspace = true }$|tracing = { workspace = true, features = ["log"] }|' "$adapter"
check "E09 tracing with the log feature in [dependencies]" red "tracing in [dependencies] carries"
# the evasions of the four
reset
sed -i '/^vezha-domain = /d' "$adapter"
printf '\n[dependencies.vezha-domain]\npath = "../vezha-domain"\nfeatures = ["postgres"]\n' >>"$adapter"
check "vezha-domain with postgres as a [dependencies.vezha-domain] table" red "vezha-domain in [dependencies] carries"
reset
sed -i '/^vezha-domain = /d' "$adapter"
printf "\n[target.'cfg(unix)'.dependencies]\nvezha-domain = { path = \"../vezha-domain\", features = [\"postgres\"] }\n" >>"$adapter"
check "vezha-domain with postgres under a target table" red "vezha-domain in [dependencies] carries"
reset
printf '\n[features]\ndefault = []\nx = ["vezha-domain/postgres"]\n' >>"$adapter"
check "vezha-domain/postgres behind a [features] entry" red "vezha-domain/postgres"
reset
sed -i 's|^vezha-domain = { path = "../vezha-domain" }$|vezha-domain = { path = "../vezha-domain", features = ["test-support", "postgres"] }|' "$adapter"
check "vezha-domain with both features" red "vezha-domain in [dependencies] carries"
reset
sed -i '/^tokio = /d' "$adapter"
printf "\n[target.'cfg(unix)'.dependencies]\ntokio = { workspace = true, features = [\"time\", \"sync\", \"process\"] }\n" >>"$adapter"
check "tokio with process under a target table" red "tokio in [dependencies] carries"
reset
sed -i '/^tokio = { workspace = true, features = \["time", "sync"\] }$/d' "$adapter"
printf '\n[dependencies.tokio]\nworkspace = true\nfeatures = ["time", "sync", "net"]\n' >>"$adapter"
check "tokio with net as a [dependencies.tokio] table" red "tokio in [dependencies] carries"
reset
sed -i '/^tokio = { workspace = true, features = \["time", "sync"\] }$/d' "$adapter"
printf '\n[dependencies.tokio]\nworkspace = true\nfeatures = ["time", "sync", "io-util"]\n' >>"$adapter"
check "tokio with io-util as a [dependencies.tokio] table" red "tokio in [dependencies] carries"
reset
sed -i "s|$tokio_line|tokio = { workspace = true, features = [\"time\", \"sync\", \"rt-multi-thread\"] }|" "$adapter"
check "tokio asking for rt-multi-thread itself (the workspace entry happens to give it: not a reason)" red "in the adapter's own entry"
reset
sed -i "s|$tokio_line|tokio = { workspace = true, features = [\"time\", \"sync\", \"macros\"] }|" "$adapter"
check "tokio asking for macros itself (the workspace entry gives it)" red "in the adapter's own entry"
reset
sed -i "s|$tokio_line|tokio = { workspace = true, features = [\"time\", \"sync\", \"signal\"] }|" "$adapter"
check "tokio asking for signal itself (the workspace entry gives it)" red "in the adapter's own entry"
reset
sed -i "s|$tokio_line|tokio = { workspace = true, features = [\"time\"] }|" "$adapter"
check "tokio asking for less than the adapter needs is not this guard's finding (the build says it)" green
reset
sed -i 's|^tokio = { version = "1.48.0", features = \["macros", "rt-multi-thread", "signal", "fs"\] }|tokio = { version = "1.48.0", features = ["macros", "rt-multi-thread", "signal", "fs", "net"] }|' "$ws"
grep -q '"fs", "net"' "$ws" || { echo "test-adapter-postgres-deps: the tokio line of the workspace manifest changed: update this self-test" >&2; exit 2; }
check "the workspace entry of tokio grows a feature (net): the adapter's effective set grows with it" red "tokio in [dependencies] carries"
reset
sed -i 's|^tracing = { workspace = true }$|tracing = { workspace = true, features = ["log-always"] }|' "$adapter"
check "tracing with log-always" red "tracing in [dependencies] carries"
reset
sed -i '/^tracing = /d' "$adapter"
printf '\n[dependencies.tracing]\nworkspace = true\nfeatures = ["log"]\n' >>"$adapter"
check "tracing with log as a [dependencies.tracing] table" red "tracing in [dependencies] carries"
reset
sed -i 's|^tracing = { workspace = true }$|tracing = { workspace = true, features = ["std"] }|' "$adapter"
check "tracing asking for a feature itself, even one that changes nothing (the pin is the empty set)" red "tracing in [dependencies] carries"
# the shapes the crate really has, and what a dev table may do
reset
sed -i 's|^vezha-application = { path = "../vezha-application", features = \["test-support"\] }$|vezha-application = { path = "../vezha-application", features = ["test-support"] }\nvezha-domain = { path = "../vezha-domain", features = ["test-support", "postgres"] }\ntracing = { workspace = true, features = ["log"] }|' "$adapter"
check "vezha-domain with postgres and test-support and tracing with log in the DEV table (test code only)" green

# ---- red: the feature sets of diesel / diesel-async / deadpool
for feature in chrono numeric network-address postgres r2d2 uuid-compat 128-column-tables; do
  reset
  sed -i "s|\"32-column-tables\"\]|\"32-column-tables\", \"$feature\"]|" "$adapter"
  check "diesel with the extra feature $feature" red "diesel: effective features"
done
reset
sed -i 's|, "32-column-tables"\]|]|' "$adapter"
check "diesel without 32-column-tables (a feature of the pinned set removed)" red "missing"
reset
sed -i '/^diesel = /s|default-features = false, ||' "$adapter"
check "diesel with default features on" red "default-features = false"
reset
sed -i '/^diesel-async = /s|"async-connection-wrapper"\]|"async-connection-wrapper", "bb8"]|' "$adapter"
check "diesel-async with the bb8 feature" red "diesel-async: effective features"
# VEZHA-29 S-RAW-1: the migration facility's two diesel-async features and diesel_migrations are PINNED, not merely allowed
reset
sed -i '/^diesel-async = /s|, "migrations"||' "$adapter"
check "diesel-async without the migrations feature (a feature of the pinned set removed)" red "missing"
reset
sed -i '/^diesel-async = /s|, "async-connection-wrapper"||' "$adapter"
check "diesel-async without the async-connection-wrapper feature" red "missing"
reset
sed -i '/^diesel-async = /s|"async-connection-wrapper"\]|"async-connection-wrapper", "mysql"]|' "$adapter"
check "diesel-async with a second backend" red "diesel-async: effective features"
reset
sed -i '/^diesel_migrations = /s|default-features = false|default-features = false, features = ["postgres"]|' "$adapter"
check "diesel_migrations with its postgres feature (libpq)" red "diesel-migrations: effective features"
reset
sed -i '/^diesel_migrations = /s|, default-features = false||' "$adapter"
check "diesel_migrations with default features on" red "default-features = false"
reset
sed -i '/^diesel_migrations = /s|^diesel_migrations = .*$|diesel_migrations = "2"|' "$adapter"
check "diesel_migrations as a bare version" red "diesel-migrations"
reset
sed -i '/^diesel_migrations = /d' "$adapter"
check "the manifest without diesel_migrations (the facility's crate is part of the closed list, not required by it)" green
reset
printf '\n[dependencies.diesel_migrations]\nversion = "2"\nfeatures = ["sqlite"]\n' >>"$p/rust-backend/crates/mock-agent/Cargo.toml"
check "another workspace crate naming diesel_migrations (only the adapter may)" red "diesel-migrations"
reset
sed -i '/^deadpool = /s|"rt_tokio_1"\]|"rt_tokio_1", "rt_async-std_1"]|' "$adapter"
check "deadpool with another runtime" red "deadpool: effective features"
reset
sed -i '/^diesel = /s|^diesel = .*$|diesel = "2"|' "$adapter"
check "diesel as a bare version (default features on, no feature set)" red "diesel"
# workspace-inherited features
reset
add_line "$ws" workspace.dependencies 'diesel = { version = "=2.4.0", default-features = false, features = ["postgres_backend", "chrono"] }'
sed -i '/^diesel = /s|^diesel = .*$|diesel = { workspace = true, features = ["postgres_backend", "time", "uuid", "serde_json", "32-column-tables"] }|' "$adapter"
check "chrono smuggled through the workspace entry that the adapter inherits" red "chrono"
reset
add_line "$ws" workspace.dependencies 'diesel = { version = "=2.4.0", features = ["postgres_backend", "time", "uuid", "serde_json", "32-column-tables"] }'
sed -i '/^diesel = /s|^diesel = .*$|diesel = { workspace = true }|' "$adapter"
check "default features on through an inherited workspace entry" red "default-features = false"
reset
add_line "$ws" workspace.dependencies 'diesel = { version = "=2.4.0", default-features = false, features = ["chrono"] }'
check "a workspace entry of diesel with chrono that the adapter does not inherit (whoever inherits it later)" red "[workspace.dependencies] diesel"
reset
add_line "$ws" workspace.dependencies 'diesel = { version = "=2.4.0", default-features = false, features = ["postgres_backend", "time", "uuid", "serde_json", "32-column-tables"] }'
sed -i '/^diesel = /s|^diesel = .*$|diesel = { workspace = true }|' "$adapter"
check "the pinned set carried entirely by the workspace entry (a harmless refactor)" green
reset
add_line "$ws" workspace.dependencies 'dates = { version = "0.4", package = "chrono" }'
check "a workspace entry that renames chrono" red "rename of the banned crate"
reset
add_line "$ws" workspace.dependencies 'dates = { version = "0.4", package = "chrono" }'
add_line "$adapter" dependencies 'dates = { workspace = true }'
check "the adapter inherits a workspace entry that renames chrono" red "chrono"
reset
add_line "$adapter" dependencies 'ghost = { workspace = true }'
check "workspace = true for an entry the workspace does not have" red "no such entry"

# ---- red: the other manifest keys
reset
printf '\n[features]\ndefault = []\nwide = ["diesel/chrono"]\n' >>"$adapter"
check "a [features] entry that turns chrono on in diesel" red "diesel/chrono"
reset
printf '\n[features]\ndefault = ["x"]\nx = []\n' >>"$adapter"
check "a non-empty default feature" red "'default'"
reset
printf '\n[features]\ndefault = []\nwide = ["deadpool/rt_async-std_1"]\n' >>"$adapter"
check "a [features] entry that turns a deadpool feature on" red "deadpool/rt_async-std_1"
reset
add_line "$adapter" dependencies 'tracing-extra = { version = "1", optional = true }'
check "an optional dependency" red "optional"
reset
sed -i '/^diesel = /s|^diesel = {|diesel = { git = "https://example.invalid/diesel.git",|' "$adapter"
check "diesel from a git source" red "git"
reset
add_line "$adapter" dependencies 'vezha-domain-fork = { path = "../elsewhere" }'
check "a path dependency that is not a sibling crate" red "path"
reset
sed -i 's|^edition.workspace = true|edition.workspace = true\nbuild = "build.rs"|' "$adapter"
check "a build key" red "build"
reset
printf 'fn main() {}\n' >"$d/build.rs"
check "a build.rs file" red "build.rs"
reset
printf '\n[patch.crates-io]\ndiesel = { path = "../forks/diesel" }\n' >>"$ws"
check "a [patch] of diesel in the workspace manifest" red "[patch]"
reset
printf '\n[patch.crates-io]\nchrono = { git = "https://example.invalid/chrono" }\n' >>"$ws"
check "a [patch] of chrono in the workspace manifest" red "[patch]"
# QA F1 (VEZHA-35 PG0b QA): provenance. A patch or a source other than the registry under crates that are on no list
reset
printf '\n[patch.crates-io]\ndiesel_derives = { git = "https://example.invalid/diesel_derives" }\n' >>"$ws"
check "a [patch] of the diesel_derives proc-macro (a crate under the ORM that is on no list)" red "no patch or replacement"
reset
printf '\n[patch.crates-io]\nsqlstate = { path = "../forks/sqlstate" }\n' >>"$ws"
check "a [patch] of sqlstate" red "no patch or replacement"
reset
printf '\n[replace]\n"syn:3.0.10" = { git = "https://example.invalid/syn" }\n' >>"$ws"
check "a [replace] of syn" red "no patch or replacement"
reset
sed -i '/^name = "sqlstate"$/,/^checksum/ s#^source = .*#source = "git+https://example.invalid/sqlstate\#abc"#' "$lock"
check "the lock takes sqlstate from a git source" red "only the crates.io registry is allowed"
reset
sed -i '/^name = "diesel_derives"$/,/^checksum/ s#^source = .*#source = "sparse+https://example.invalid/index/"#' "$lock"
check "the lock takes diesel_derives from another registry" red "only the crates.io registry is allowed"
reset
printf '[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "https://example.invalid/index"\n' >"$p/rust-backend/.cargo/config.toml"
check "a cargo config that replaces the crates.io source" red "source replacement"
reset
printf '[patch.crates-io]\nsqlstate = { path = "x" }\n' >"$p/rust-backend/.cargo/config.toml"
check "a cargo config that patches a crate" red "source replacement or patch"

# ---- red: another workspace crate names the ORM
reset
add_line "$backend" dependencies 'diesel = "2"'
check "the backend depends on diesel" red "vezha-backend/Cargo.toml"
reset
add_line "$backend" dependencies 'diesel-async = { version = "0.10", default-features = false }'
check "the backend depends on diesel-async" red "diesel-async"
reset
# mock-agent has its own [dev-dependencies] table since VEZHA-26 E-VIEW-3 (paused time): the plant goes INTO it
# (a second table of the same name is a TOML error, exit 2, not the red this case means)
awk -v l='deadpool = "0.13"' '{ print } /^\[dev-dependencies\]$/ { print l }' "$p/rust-backend/crates/mock-agent/Cargo.toml" >"$p/rust-backend/crates/mock-agent/Cargo.toml.new" && mv "$p/rust-backend/crates/mock-agent/Cargo.toml.new" "$p/rust-backend/crates/mock-agent/Cargo.toml"
check "mock-agent depends on deadpool in its dev table" red "deadpool"
reset
add_line "$backend" dependencies 'db = { package = "diesel-async", version = "0.10" }'
check "the backend depends on diesel-async under another name" red "diesel-async"
reset
add_line "$backend" dependencies 'dbwrap = { workspace = true }'
add_line "$ws" workspace.dependencies 'dbwrap = { package = "diesel", version = "2.4" }'
check "the backend inherits a workspace entry that is diesel under another name" red "diesel"
reset
add_line "$p/rust-backend/crates/vezha-domain/Cargo.toml" dependencies 'bb8 = "0.9"'
check "the domain crate gets a second pool crate" red "bb8"

# ---- red: the lock
reset
lock_add_dep vezha-adapter-postgres chrono
check "the lock entry of the adapter lists chrono" red "depends on 'chrono'"
reset
lock_add_package chrono
check "the lock lists a chrono package" red "banned crate 'chrono'"
reset
lock_add_package openssl-sys
check "the lock lists openssl-sys" red "openssl-sys"
reset
lock_add_package aws-lc-rs
check "the lock lists aws-lc-rs" red "aws-lc-rs"
reset
lock_add_package pq-sys
check "the lock lists pq-sys" red "pq-sys"
reset
lock_add_package sqlx-core
check "the lock lists sqlx-core" red "sqlx-core"
reset
lock_add_package sea-orm
check "the lock lists sea-orm" red "sea-orm"
reset
lock_add_dep vezha-adapter-postgres tokio-postgres
check "the lock entry of the adapter depends directly on tokio-postgres" red "tokio-postgres"
reset
lock_add_dep vezha-backend diesel
check "the lock entry of the backend depends on diesel" red "vezha-backend"
reset
lock_add_dep vezha-domain deadpool
check "the lock entry of the domain depends on deadpool" red "vezha-domain"
reset
sed -i 's|^name = "vezha-adapter-postgres"$|name = "vezha-adapter-elsewhere"|' "$lock"
check "the lock has no entry for the adapter" red "no package vezha-adapter-postgres"

# ---- the script cannot do its job
reset
printf 'this is = not [ valid toml\n' >"$adapter"
check_rc2 "an unparsable manifest is exit 2, not a pass"
reset
rm "$lock"
check_rc2 "a missing Cargo.lock is exit 2"

echo
if [ "$fail" -eq 0 ]; then
  echo "test-adapter-postgres-deps: OK ($total cases)"
  exit 0
fi
echo "test-adapter-postgres-deps: $fail of $total cases FAILED" >&2
exit 1
