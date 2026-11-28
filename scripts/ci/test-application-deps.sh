#!/usr/bin/env bash
# Self-test of scripts/ci/check-application-deps.sh (VEZHA-36 O0): the dependency rule of the application crate against
# PLANTED violations. The real tree must pass; every plant below must make the script fail; a few harmless variants must keep it
# green (no false alarm on the shapes the crate really has).
#
#   test-application-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifests, the lock and the sources through APPLICATION_DEPS_ROOT, so
# the working tree is never touched; no compile, no cargo. Needs bash, awk, find, sed, grep. Exit 0 when every case behaves as
# expected.
#
# What the script does NOT see (documented, not asserted): code outside src/ other than build.rs, a path dependency to another
# workspace crate that is itself on the allowed list under a different name, an I/O or entropy entry point of an allowed crate
# (`bytes`, `uuid` have none that the crate uses), a `[patch]` of an allowed crate in the WORKSPACE manifest (the supply-chain
# gates read sources), and an identifier built by `concat!` / a macro (the arch gate reads string literals; the compiler refuses the
# crate it cannot find).
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${APPLICATION_DEPS_SCRIPT:-$root/scripts/ci/check-application-deps.sh}   # the override is for a mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-application"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-application-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-application"
fail=0
total=0

reset() {
  rm -rf "$p"
  mkdir -p "$d" "$p/rust-backend/crates/vezha-backend" "$p/rust-backend/crates/vezha-domain"
  cp "$root/rust-backend/Cargo.lock" "$p/rust-backend/Cargo.lock"
  cp "$root/rust-backend/Cargo.toml" "$p/rust-backend/Cargo.toml"
  cp "$src_crate/Cargo.toml" "$d/Cargo.toml"
  cp -r "$src_crate/src" "$d/src"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$p/rust-backend/crates/vezha-backend/Cargo.toml"
  cp "$root/rust-backend/crates/vezha-domain/Cargo.toml" "$p/rust-backend/crates/vezha-domain/Cargo.toml"
}
ws="$p/rust-backend/Cargo.toml"
lock="$p/rust-backend/Cargo.lock"

# check NAME green|red [needle]: runs the script on the tree as it is now
check() {
  local name=$1 want=$2 needle=${3:-} out rc
  total=$((total + 1))
  out=$(APPLICATION_DEPS_ROOT="$p" bash "$script" 2>&1)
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
manifest_before_bytes() { sed -i "s|^bytes = |$1\nbytes = |" "$d/Cargo.toml"; }
src_add() { printf '%s\n' "$3" >>"$d/src/$2"; }   # src_add _ FILE TEXT (the first argument is unused: kept for the call sites' shape)

reset
check "the real crate" green

# ---- the manifest: a forbidden dependency in every table shape
reset; manifest_add 'tokio = "1"';                                       check "[dependencies] tokio" red "depends on 'tokio'"
reset; manifest_add '[dev-dependencies]
tokio = "1"';                                                            check "dev-dependencies tokio" red "depends on 'tokio'"
reset; manifest_add '[dev_dependencies]
tokio = "1"';                                                            check "dev_dependencies (underscore spelling) tokio" red "depends on 'tokio'"
reset; manifest_add '[build-dependencies]
tokio = "1"';                                                            check "build-dependencies tokio" red "depends on 'tokio'"
reset; manifest_add "[target.'cfg(unix)'.dependencies]
tokio = \"1\"";                                                          check "target-specific dependencies tokio" red "depends on 'tokio'"
reset; manifest_add "[target.'cfg(unix)'.dev-dependencies]
tokio = \"1\"";                                                          check "target-specific dev-dependencies tokio" red "depends on 'tokio'"
reset; manifest_add "[target.'cfg(unix)'.dependencies] # note
tokio = \"1\"";                                                          check "target table header with a trailing comment" red "depends on 'tokio'"
reset; manifest_add '[dependencies] # again
tokio = "1"';                                                            check "dependencies header with a trailing comment" red "depends on 'tokio'"
reset; manifest_before_bytes '"tokio" = "1"';                            check "quoted key" red "depends on 'tokio'"
reset; manifest_before_bytes 'tokio.workspace = true';                   check "tokio.workspace = true" red "depends on 'tokio'"
reset; manifest_before_bytes 'tokio = { workspace = true }';             check "workspace-inherited tokio" red "depends on 'tokio'"
reset; manifest_add '[dependencies.tokio]
version = "1"';                                                          check "dependencies.tokio table" red "depends on 'tokio'"
reset; manifest_add '[dependencies."tokio"]
version = "1"';                                                          check "quoted dependencies.\"tokio\" table" red "depends on 'tokio'"
reset; manifest_add '[dev-dependencies.tokio]
version = "1"';                                                          check "dev-dependencies.tokio table" red "depends on 'tokio'"
reset; manifest_before_bytes 'foo = { package = "tokio", version = "1" }'; check "renamed package" red "renames a dependency"
reset; manifest_add '[dependencies.foo]
package = "tokio"';                                                      check "renamed package in a table" red "renames a dependency"
for crate in async-nats redis lettre reqwest jsonwebtoken sea-orm sqlx tokio-postgres axum tonic hyper anyhow serde vezha-backend vezha-adapter-nats vezha-adapter-postgres mock-agent; do
  reset; manifest_before_bytes "$crate = { workspace = true }";          check "the client / foreign crate $crate" red "depends on '$crate'"
done
reset; manifest_before_bytes 'vezha-backend = { path = "../vezha-backend" }'; check "a path dependency on the backend (an upward edge)" red "depends on 'vezha-backend'"

# ---- features: none asked for, none declared beyond the two
reset; sed -i 's|^uuid = { workspace = true }|uuid = { workspace = true, features = ["v4"] }|' "$d/Cargo.toml";   check "uuid: features v4 in the manifest" red "asks for \`features\`"
reset; sed -i 's|^uuid = { workspace = true }|uuid.workspace = true\nuuid.features = ["v4"]|' "$d/Cargo.toml";     check "uuid: dotted features key" red "asks for \`features\`"
reset; sed -i 's|^uuid = { workspace = true }|[dependencies.uuid]\nworkspace = true\nfeatures = ["v4"]|' "$d/Cargo.toml"; check "uuid: [dependencies.uuid] table with features" red "asks for \`features\`"
reset; sed -i 's|^bytes = { workspace = true }|bytes = { workspace = true, features = ["serde"] }|' "$d/Cargo.toml"; check "bytes: features serde" red "asks for \`features\`"
reset; sed -i 's|^vezha-domain = { path = "../vezha-domain" }|vezha-domain = { path = "../vezha-domain", features = ["postgres"] }|' "$d/Cargo.toml"; check "vezha-domain: features postgres (a driver crate through the domain)" red "asks for \`features\`"
reset; sed -i 's|^uuid = { workspace = true }|uuid = { workspace = true, default-features = false }|' "$d/Cargo.toml";   check "uuid: default-features = false alone is fine" green
reset; sed -i 's|^default = \[\]|default = ["test-support"]|' "$d/Cargo.toml";   check "default = [test-support]" red "must be declared as \`default = []\`"
reset; sed -i 's|^default = \[\]|default = [\n"test-support"]|' "$d/Cargo.toml"; check "default multi-line test-support" red "must be declared as \`default = []\`"
reset; sed -i 's|^test-support = \[\]|test-support = ["bytes/serde"]|' "$d/Cargo.toml"; check "test-support switches bytes/serde on" red "must be declared as \`test-support = []\`"
reset; sed -i 's|^test-support = \[\]|test-support = ["uuid/v4"]|' "$d/Cargo.toml";     check "test-support switches uuid/v4 on (a random source)" red "must be declared as \`test-support = []\`"
reset; sed -i 's|^test-support = \[\]|test-support = []\nextra = []|' "$d/Cargo.toml"; check "a third feature" red "holds more than"
reset; sed -i 's|^test-support = \[\]|test-support = []\nnats = ["dep:bytes"]|' "$d/Cargo.toml"; check "a feature with a dep: entry" red "holds more than"
reset; sed -i '/^test-support = \[\]/d' "$d/Cargo.toml";                              check "test-support removed" red "'test-support'"
reset; sed -i 's|^test-support = \[\]|# test-support = []|' "$d/Cargo.toml";            check "test-support commented out" red "'test-support'"
reset; sed -i 's|^test-support = \[\]|test-support = [] # not "bytes/serde"|' "$d/Cargo.toml"; check "a trailing comment that spells a feature entry is exempt" green
reset; manifest_add '[patch.crates-io]
bytes = { path = "../x" }';                                                      check "a [patch] table" red "[patch]"
reset; manifest_add '[replace]
"bytes:1.0.0" = { path = "../x" }';                                              check "a [replace] table" red "[patch]"
reset; manifest_add '[lib]
path = "../vezha-backend/src/main.rs"';                                          check "[lib] path outside src" red "'path ="
reset; manifest_add '[[bin]]
name = "x"
path = "src/x.rs"';                                                              check "[[bin]] path" red "'path ="
reset; sed -i 's|^license.workspace = true|license.workspace = true\nbuild = "build.rs"|' "$d/Cargo.toml"; check "package.build key" red "'build ="
reset; : >"$d/build.rs";                                                         check "a build.rs file" red "build.rs"

# ---- the lock: the backstop for what the manifest reader does not parse
reset; sed -i '/^name = "vezha-application"$/,/^\]/ s/^ "bytes",/ "bytes",\n "tokio",/' "$lock";      check "lock lists tokio" red "Cargo.lock: vezha-application depends on 'tokio'"
reset; sed -i '/^name = "vezha-application"$/,/^\]/ s/^ "bytes",/ "bytes",\n "reqwest",/' "$lock";    check "lock lists reqwest (a dev-dependency the manifest reader missed)" red "Cargo.lock: vezha-application depends on 'reqwest'"
reset; sed -i '/^name = "vezha-application"$/,/^\]/ s/^ "bytes",/ "bytes",\n "vezha-backend",/' "$lock"; check "lock lists the backend" red "Cargo.lock: vezha-application depends on 'vezha-backend'"
reset; sed -i 's|^name = "vezha-application"$|name = "vezha-applicationx"|' "$lock";                    check "lock without the package" red "no package vezha-application"

# ---- the workspace entries the crate inherits
reset; sed -i 's|^bytes = "1"|bytes = { version = "1", features = ["serde"] }|' "$ws";             check "workspace bytes gets features" red "workspace entry of rust-backend/Cargo.toml"
reset; sed -i 's|^uuid = "1.18.1"|uuid = { version = "1.18.1", features = ["v4", "serde"] }|' "$ws"; check "workspace uuid regains v4 / serde (inherited)" red "workspace entry of rust-backend/Cargo.toml"
reset; sed -i 's|^uuid = "1.18.1"|[workspace.dependencies.uuid]\nversion = "1.18.1"\nfeatures = ["rng"]|' "$ws"; check "[workspace.dependencies.uuid] table with features" red "workspace entry of rust-backend/Cargo.toml"
reset; sed -i 's|^async-trait = "0.1"|async-trait = { version = "0.1", features = ["x"] }|' "$ws";  check "workspace async-trait gets features" red "workspace entry of rust-backend/Cargo.toml"
reset; sed -i 's|^uuid = "1.18.1"|uuid = { version = "1.18.1", default-features = false }|' "$ws";  check "workspace uuid without the default features and no features key is fine" green
reset; sed -i 's|^tokio = {|tokio_other = { version = "1", features = ["x"] }\ntokio = {|' "$ws"; check "features on another workspace entry are fine" green
reset; rm -f "$ws";                                                                                check "no workspace manifest in the tree (a partial copy)" green

# ---- the source: every line below is one thing the application must not do (appended to src/clock.rs unless said)
for case_ in \
  'use tokio|use tokio::sync::Mutex;' \
  'use ::tokio|use ::tokio::time::sleep_until;' \
  'tokio_postgres|use tokio_postgres::Client;' \
  'tokio_util|use tokio_util::sync::CancellationToken;' \
  'extern crate|extern crate tokio;' \
  'extern crate alias|extern crate bytes as b;' \
  'async_nats|use async_nats::Client;' \
  'redis|use redis::aio::ConnectionManager;' \
  'lettre|use lettre::Message;' \
  'reqwest|use reqwest::Client;' \
  'jsonwebtoken|use jsonwebtoken::decode;' \
  'sea_orm|use sea_orm::DatabaseConnection;' \
  'sqlx|use sqlx::PgPool;' \
  'postgres_types|use postgres_types::ToSql;' \
  'axum|use axum::Router;' \
  'tonic|use tonic::Status;' \
  'hyper|use hyper::Body;' \
  'anyhow|use anyhow::Result;' \
  'rustls|use rustls::ClientConfig;' \
  'a path through a client crate|fn zz() -> reqwest::Client { todo!() }' \
  'std::net|use std::net::TcpStream;' \
  'std::net in a path|fn zz() { let _ = std::net::TcpStream::connect("x"); }' \
  'group use net|use std::{net::TcpStream};' \
  'group use with a neighbour|use std::{io, net::TcpStream};' \
  'group use fs|use std::{fs};' \
  'multi-line group use|use std::{
    io,
    fs,
};' \
  'nested group use|use std::{io::{self, Read}, process};' \
  'group use env|use std::{env, fmt};' \
  'std::fs|fn zz() { let _ = std::fs::read("x"); }' \
  'std::process|fn zz() { std::process::exit(1); }' \
  'std::env|fn zz() { let _ = std::env::var("X"); }' \
  'glob import of std|use std::*;' \
  'SystemTime|fn zz() { let _ = std::time::SystemTime::now(); }' \
  'Instant|fn zz() { let _ = std::time::Instant::now(); }' \
  'Instant alias|use std::time::Instant as I; fn zz() { let _ = I::now(); }' \
  'Instant in a group|use std::time::{Duration, Instant};' \
  'now_utc|fn zz() { let _ = time::OffsetDateTime::now_utc(); }' \
  'now_local|fn zz() { let _ = x.now_local(); }' \
  'OffsetDateTime|fn zz(_t: time::OffsetDateTime) {}' \
  'UNIX_EPOCH|fn zz() { let _ = std::time::UNIX_EPOCH; }' \
  'Uuid::new_v4|fn zz() { let _ = uuid::Uuid::new_v4(); }' \
  'Uuid::now_v7|fn zz() { let _ = uuid::Uuid::now_v7(); }' \
  'rand::random|fn zz() { let _ = rand::random::<u8>(); }' \
  'getrandom|fn zz() { let _ = getrandom::getrandom(&mut []); }' \
  'sleep|fn zz() { sleep(x); }' \
  'unsafe block|fn zz() { unsafe { std::hint::unreachable_unchecked() } }' \
  'unsafe fn|pub unsafe fn zz() {}' \
  'code after a closed block comment|/* hidden */ use std::net::TcpStream;'; do
  name=${case_%%|*}; code=${case_#*|}
  reset; src_add x clock.rs "$code"; check "source: $name" red "src/clock.rs has"
done
reset; src_add x testing/queue.rs 'use std::thread;';                                 check "source: std::thread outside testing/exec.rs" red "uses std::thread"
reset; src_add x testing/queue.rs 'fn zz() { std::thread::spawn(|| {}); }';           check "source: std::thread::spawn in the queue" red "uses std::thread"
reset; src_add x testing/queue.rs 'use std::{thread};';                               check "source: group use thread" red "uses std::thread"
reset; src_add x gateway.rs 'fn zz() { thread::park(); }';                            check "source: thread:: after an import elsewhere" red "uses std::thread"
reset; src_add x testing/exec.rs 'fn zz() { std::thread::park(); }';                 check "std::thread in testing/exec.rs stays allowed (the park / unpark loop)" green
reset; printf 'use reqwest::Client;\n' >"$d/src/sub.rs";                             check "source in a new file" red "src/sub.rs has"
reset; mkdir -p "$d/src/sub"; printf 'use reqwest::Client;\n' >"$d/src/sub/m.rs";   check "source in a subdirectory" red "src/sub/m.rs has"
reset; printf 'use tokio::sync::Mutex;\n' >"$d/src/clock_tests.rs";                  check "a *_tests file is scanned too" red "src/clock_tests.rs has"
reset; sed -i 's|^#!\[forbid(unsafe_code)\]||' "$d/src/lib.rs";                       check "lib.rs without #![forbid(unsafe_code)]" red "forbid(unsafe_code)"
reset; rm -rf "$d/src";                                                               check "no src directory" red "is missing"

# ---- test-support is for dev-dependencies only; the domain never depends on the application
be="$p/rust-backend/crates/vezha-backend/Cargo.toml"
reset; sed -i 's|^vezha-application = { path = "../vezha-application" }|vezha-application = { path = "../vezha-application", features = ["test-support"] }|' "$be"; check "test-support in [dependencies] of the backend" red "outside [dev-dependencies]"
reset; printf '[build-dependencies]\nvezha-application = { path = "../vezha-application", features = ["test-support"] }\n' >>"$be"; check "test-support in [build-dependencies]" red "outside [dev-dependencies]"
reset; printf '[dev-dependencies]\nvezha-application = { path = "../vezha-application", features = ["test-support"] }\n' >>"$be"; check "test-support in [dev-dependencies] is what the doubles are for" green
reset; printf '[target.x.dev-dependencies]\nvezha-application = { path = "../vezha-application", features = ["test-support"] }\n' >>"$be"; check "test-support in a target dev-dependencies table" green
reset; printf '[dependencies]\nvezha-application = { path = "../vezha-application" }\n' >>"$p/rust-backend/crates/vezha-domain/Cargo.toml"; check "the domain depends on the application (a cycle)" red "depends on vezha-application"

# ---- shapes that are fine and must stay green
reset; src_add x clock.rs '// a comment about tokio, SystemTime::now(), std::net and sleep is not code';  check "a comment line is exempt" green
reset; src_add x clock.rs '/// a doc comment about reqwest and Instant::now()';                         check "a doc comment is exempt" green
reset; src_add x clock.rs '/* a block comment about tokio and std::fs */';                                  check "a one-line block comment is exempt" green
reset; src_add x clock.rs '/*
use tokio::sync::Mutex;
std::process::exit(1);
*/
pub fn after_the_block() {}';                                                                                check "a multi-line block comment is exempt" green
reset; src_add x clock.rs 'use std::time::Duration;';                                                       check "Duration is fine" green
reset; src_add x clock.rs 'use std::sync::{Mutex, atomic::AtomicU64};';                                     check "std::sync group use" green
reset; src_add x clock.rs 'pub fn operand_of(x: u32) -> u32 { x } // operand::';                           check "a word that ends in rand" green
reset; src_add x clock.rs 'pub fn sleeper() {} pub fn instantly() {} pub fn thread_id() {}';                check "words that merely contain sleep / instant / thread" green
reset; src_add x clock.rs 'pub const UNSAFE_CODE: &str = "forbid(unsafe_code)";';                            check "unsafe_code as an identifier part" green

echo
if [ "$fail" -eq 0 ]; then
  echo "test-application-deps: $total cases behaved as expected"
  exit 0
fi
echo "test-application-deps: $fail of $total cases FAILED" >&2
exit 1
