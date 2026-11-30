#!/usr/bin/env bash
# Self-test of scripts/ci/check-adapter-redis-deps.sh (VEZHA-36 O2): the dependency rule of the Redis adapter crate against PLANTED
# evasions. The real tree must pass; every plant below must make the script fail; a few harmless variants must keep it green (no false
# alarm on the shapes the crate really has).
#
#   test-adapter-redis-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifests, the lock and the sources of the crate through
# REDIS_ADAPTER_DEPS_ROOT, so the working tree is never touched; no compile, no cargo. Needs bash, awk, sed and python3 (3.11+, tomllib:
# the script under test reads the manifests as TOML). Exit 0 when every case behaves as expected.
#
# What the script does NOT see (documented, not asserted here): a banned crate reached through an ALLOWED crate's feature that is not in
# this crate's manifest (the --cargo-tree mode reads the features cargo resolves); a command built from pieces the scan cannot read
# (`redis::cmd(name)` is refused as non-literal, but a macro that expands to a command is not seen); the words of the source scan are
# matched inside string literals too (a string that says "subscribe" is a hit: a false positive the crate does not have today).
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${REDIS_ADAPTER_DEPS_SCRIPT:-$root/scripts/ci/check-adapter-redis-deps.sh}   # the override is for the mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-adapter-redis"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-adapter-redis-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-adapter-redis"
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
  cp -r "$src_crate"/tests/. "$d/tests/"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$backend"
  cp "$root/rust-backend/crates/vezha-domain/Cargo.toml" "$p/rust-backend/crates/vezha-domain/Cargo.toml"
  cp "$root/rust-backend/crates/vezha-application/Cargo.toml" "$p/rust-backend/crates/vezha-application/Cargo.toml"
  cp "$root/rust-backend/crates/mock-agent/Cargo.toml" "$p/rust-backend/crates/mock-agent/Cargo.toml"
  [ ! -f "$root/rust-backend/.cargo/config.toml" ] || cp "$root/rust-backend/.cargo/config.toml" "$p/rust-backend/.cargo/config.toml"
}

# run the script on the tree as it is now: sets out / rc
run() {
  out=$(REDIS_ADAPTER_DEPS_ROOT="$p" bash "$script" 2>&1)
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
# a source file of the adapter: write_src NAME TEXT (printf format), appended to src/NAME
append_src() { printf "$2" >>"$d/src/$1"; }

# ---- green: the real tree and harmless variants
reset
check "the real tree" green
reset
sed -i 's|^# No MAC code here|# hmac, sha2, rand, chrono, openssl-sys: a MENTION in a COMMENT is not a dependency\n# No MAC code here|' "$adapter"
check "banned names inside a comment of the manifest" green
reset
rm -rf "$d"
check "a tree without the adapter crate is skipped" green
reset
append_src connect.rs '// vezha:telemetry and vezha:hello-nonce are named in a comment line: a comment may say what the keys are called\n/// so may a doc comment: vezha:telemetry:{server}\n//! and an inner one: vezha:hello-nonce\n/* and a block comment: vezha:telemetry redis::cmd("DEL") */\n'
check "the key prefix and a DEL named in comments of a file other than keys.rs" green
reset
append_src cache.rs 'fn commented() {} // vezha:telemetry redis::cmd("DEL")\n'
check "a trailing comment after code that names a key and a command" green
reset
grep -q '^vezha-adapter-redis = { path = "../vezha-adapter-redis" }' "$backend" || { echo "test-adapter-redis-deps: the real backend manifest does not name the adapter (the O2b shape)" >&2; exit 2; }
check "the backend depending on the adapter and naming redis in [dev-dependencies] only (the O2b shape: the real tree)" green
reset
sed -i '/^redis = { workspace = true }/d' "$backend"
check "the backend naming no redis at all (the dev entry may go)" green
reset
sed -i 's|^tokio = { workspace = true, features = \["time", "macros", "rt", "test-util", "net", "io-util"\] }|tokio = { workspace = true, features = ["time", "macros", "rt", "test-util"] }|' "$adapter"
check "fewer tokio dev features than the limit" green
reset
printf 'const GOLDEN: &str = "vezha:telemetry:abc";\n' >>"$d/src/cache_tests.rs"
printf 'const GOLDEN: &str = "vezha:telemetry:abc"; fn t() { redis::cmd("RPUSH"); }\n' >"$d/tests/extra.rs"
check "key literals and another command in a *_tests.rs file and in tests/ (golden values and raw commands are the tests' business)" green
reset
append_src cache.rs 'fn spelled() { let _ = redis::cmd("get"); let _ = redis::cmd("Set"); }\n'
check "SET and GET in any letter case" green
reset
append_src cache.rs 'fn commands_sent_and_publisher_and_subscribed_to() {}\nconst PIPELINED: u8 = 0;\nconst SCRIPTED: u8 = 0;\nfn unsafe_code() {}\nfn cmdline() {}\n'
check "identifiers that merely contain a forbidden word (Commands, publish, subscribe, Pipeline, Script, unsafe, cmd)" green
reset
mkdir -p "$p/.cargo"
printf '[build]\njobs = 2\n' >"$p/.cargo/config.toml"
check "a harmless .cargo/config.toml at the repository root" green
reset
rm -rf "$d"
mkdir -p "$p/rust-backend/crates/other"
printf '[package]\nname = "other"\nversion = "0.1.0"\n[dependencies]\nvezha-adapter-redis = { path = "../vezha-adapter-redis" }\n' >"$p/rust-backend/crates/other/Cargo.toml"
check "a tree without the adapter whose other crates only NAME it as a dependency is skipped" green

# ---- red: a banned or unlisted crate in every place a dependency can hide
for crate in hmac sha2 rand hex chrono aws-lc-rs openssl native-tls diesel sqlx async-nats lettre reqwest axum tonic jsonwebtoken anyhow serde serde_json tokio-postgres vezha-backend vezha-domain vezha-adapter-postgres vezha-adapter-nats mock-agent; do
  reset
  add_line "$adapter" dependencies "$crate = \"1\""
  check "$crate in [dependencies]" red "'$(printf '%s' "$crate" | tr _ -)'"
done
reset
add_line "$adapter" dependencies 'hmac = "0.12"'
check "a banned crate is refused WITH its reason (hmac: no MAC code)" red "no MAC code here"
reset
add_line "$adapter" dependencies 'async-nats = "0.53"'
check "a banned crate is refused WITH its reason (another integration client)" red "belongs to its own adapter"
reset
add_line "$adapter" dependencies 'vezha-domain = { path = "../vezha-domain" }'
check "the domain is refused WITH its reason (the adapter uses none of its types)" red "uses none of its types"
reset
add_line "$adapter" dependencies 'regex = "1"'
check "a crate that is on no list (regex)" red "'regex'"
reset
add_line "$adapter" dependencies 'futures-util = { workspace = true }'
check "futures-util (the NATS adapter's, not this one's)" red "'futures-util'"
reset
add_line "$adapter" dev-dependencies 'hmac = "0.12"'
check "hmac in [dev-dependencies]" red "dev-dependencies"
reset
add_line "$adapter" dev-dependencies 'regex = "1"'
check "an unlisted crate in [dev-dependencies]" red "'regex'"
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
add_line "$adapter" dependencies 'second = { package = "redis", workspace = true }'
check "a second name for redis" red "renames its package"
reset
add_line "$adapter" dependencies 'serde = { workspace = true }'
check "serde through the workspace entry" red "serde"

# ---- red: the client and its feature set
reset
sed -i 's|^redis = { workspace = true }|redis = { workspace = true, features = ["tokio-native-tls-comp"] }|' "$adapter"
check "redis with a feature of its own (a second TLS provider, OpenSSL)" red "feature"
reset
sed -i 's|^redis = { workspace = true }|redis = { workspace = true, features = ["cluster"] }|' "$adapter"
check "redis with the cluster feature of its own" red "feature"
reset
sed -i 's|^redis = { workspace = true }|redis = { workspace = true, default-features = false }|' "$adapter"
check "redis with default-features = false" red "default-features"
reset
sed -i 's|^redis = { workspace = true }|redis = { workspace = true, default-features = true }|' "$adapter"
check "redis that merely says default-features = true (the set must be the workspace entry's, nothing said)" red "default-features"
reset
sed -i 's|^redis = { workspace = true }|redis = "0.27"|' "$adapter"
check "redis with its own version (not the workspace entry)" red "workspace = true"
reset
sed -i 's|^redis = { workspace = true }|redis = { git = "https://example.invalid/redis-rs", branch = "main" }|' "$adapter"
check "redis from a git source" red "git"
reset
sed -i 's|^redis = { workspace = true }|redis = { path = "../../../fork/redis" }|' "$adapter"
check "redis from a path" red "path"
reset
sed -i 's|^redis = { version = "0.27", features = \["tokio-comp", "connection-manager"\] }|redis = { version = "0.27", features = ["tokio-comp", "connection-manager", "tokio-native-tls-comp"] }|' "$ws"
check "the workspace entry of redis gains a TLS feature (every inheritor gets it)" red "feature(s)"
reset
sed -i 's|^redis = { version = "0.27", features = \["tokio-comp", "connection-manager"\] }|redis = { version = "0.27", features = ["tokio-comp", "connection-manager", "cluster-async"] }|' "$ws"
check "the workspace entry of redis gains the cluster feature" red "feature(s)"
reset
sed -i 's|^redis = { version = "0.27", features = \["tokio-comp", "connection-manager"\] }|redis = { version = "0.27", features = ["tokio-comp"] }|' "$ws"
check "the workspace entry of redis loses connection-manager" red "feature(s)"
reset
sed -i 's|^redis = { version = "0.27", features = \["tokio-comp", "connection-manager"\] }|redis = "0.27"|' "$ws"
check "the workspace entry of redis is a bare version (no feature)" red "feature(s)"
reset
sed -i 's|^redis = { version = "0.27", features = \["tokio-comp", "connection-manager"\] }|redis = { version = "0.27", default-features = false, features = ["tokio-comp", "connection-manager"] }|' "$ws"
check "the workspace entry of redis turns the defaults off" red "defaults"
reset
sed -i 's|^redis = { version = "0.27", features = \["tokio-comp", "connection-manager"\] }|redis = { version = "0.27", package = "redis-fork", features = ["tokio-comp", "connection-manager"] }|' "$ws"
check "the workspace entry of redis is a rename" red "rename"
reset
sed -i 's|^tokio = { workspace = true, features = \["time"\] }|tokio = { workspace = true, features = ["time", "sync"] }|' "$adapter"
check "tokio asking for a feature beyond its limit in [dependencies]" red "sync"
reset
sed -i 's|^tokio = { workspace = true, features = \["time", "macros", "rt", "test-util", "net", "io-util"\] }|tokio = { workspace = true, features = ["full"] }|' "$adapter"
check "tokio full in [dev-dependencies]" red "full"
reset
sed -i 's|^uuid = { workspace = true }|uuid = { workspace = true, features = ["v4"] }|' "$adapter"
check "uuid asking for v4 in [dependencies] (the production build would get a random source)" red "v4"
reset
sed -i 's|^uuid = { workspace = true, features = \["v4"\] }|uuid = { workspace = true, features = ["v4", "serde"] }|' "$adapter"
check "uuid asking for serde" red "serde"
reset
sed -i 's|^bytes = { workspace = true }|bytes = { workspace = true, features = ["serde"] }|' "$adapter"
check "bytes asking for a feature" red "serde"
reset
sed -i 's|^vezha-application = { path = "../vezha-application" }|vezha-application = { path = "../vezha-application", features = ["test-support"] }|' "$adapter"
check "test-support of the application crate in [dependencies] (the doubles in the production build)" red "test-support"
reset
sed -i '/^async-trait = { workspace = true }$/d' "$adapter"
add_line "$adapter" dependencies 'async-trait = { workspace = true, optional = true }'
check "an optional dependency" red "optional"
reset
sed -i 's|^vezha-application = { path = "../vezha-application" }|vezha-application = { path = "../../vezha-application" }|' "$adapter"
check "the application crate through a different path" red "path"
reset
sed -i 's|^vezha-application = { path = "../vezha-application" }|vezha-application = { git = "https://example.invalid/application" }|' "$adapter"
check "the application crate from git" red "git"
reset
sed -i '/^vezha-application = { path = "..\/vezha-application" }$/d' "$adapter"
sed -i 's|^vezha-application = { path = "../vezha-application", features = \["test-support"\] }|&|' "$adapter"
check "the application crate only in [dev-dependencies] (still allowed: the port is named in tests; the production code would not build)" green

# ---- red: features table, build script, patch, source replacement, targets
reset
printf '\n[features]\ndefault = []\ntls = ["redis/tokio-native-tls-comp"]\n' >>"$adapter"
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
printf '\n[patch.crates-io]\nredis = { git = "https://example.invalid/redis-rs" }\n' >>"$ws"
check "a [patch] of redis" red "[patch]"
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

# ---- red: who else names the client / the adapter
for crate in vezha-domain vezha-application mock-agent; do
  reset
  add_line "$p/rust-backend/crates/$crate/Cargo.toml" dependencies 'redis = { workspace = true }'
  check "$crate naming redis" red "only vezha-backend"
done
for other in vezha-adapter-postgres vezha-adapter-nats; do
  reset
  mkdir -p "$p/rust-backend/crates/$other"
  printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nredis = { workspace = true }\n' "$other" >"$p/rust-backend/crates/$other/Cargo.toml"
  check "$other naming redis" red "only vezha-backend"
  reset
  mkdir -p "$p/rust-backend/crates/$other"
  printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nvezha-adapter-redis = { path = "../vezha-adapter-redis" }\n' "$other" >"$p/rust-backend/crates/$other/Cargo.toml"
  check "$other depending on this adapter" red "never depends on another adapter"
done
for crate in vezha-domain vezha-application mock-agent; do
  reset
  add_line "$p/rust-backend/crates/$crate/Cargo.toml" dependencies 'vezha-adapter-redis = { path = "../vezha-adapter-redis" }'
  check "$crate depending on the adapter" red "only vezha-backend may"
done
# VEZHA-36 O2b: the backend may name the client in [dev-dependencies] only (its production code goes through the port)
reset
add_line "$backend" dependencies 'redis = { workspace = true }'
check "O2b: the backend naming redis in [dependencies] again" red "only in [dev-dependencies]"
reset
add_line "$backend" build-dependencies 'redis = { workspace = true }'
check "O2b: the backend naming redis in [build-dependencies]" red "only in [dev-dependencies]"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dependencies]\nredis = { workspace = true }\n' >>"$backend"
check "O2b: the backend naming redis under a [target.*] dependencies table" red "only in [dev-dependencies]"
# VEZHA-36 O2b QA F-G: a DEV table under [target.*] is not the top-level [dev-dependencies] (the header of the script says a target table
# of the backend that names the client is refused; the dev-only one passed)
reset
printf "\n[target.'cfg(unix)'.dev-dependencies]\nredis = { workspace = true }\n" >>"$backend"
check "F-G: the backend naming redis under a [target.*] dev-dependencies table" red "not in a [target.*] table"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dev-dependencies]\nredis = { workspace = true }\n' >>"$backend"
check "F-G: the same under a plain target triple" red "not in a [target.*] table"
reset
printf "\n[target.'cfg(unix)'.dev-dependencies]\ncache = { package = \"redis\", workspace = true }\n" >>"$backend"
check "F-G: a target dev table naming the client under another name" red "not in a [target.*] table"
reset
printf "\n[target.'cfg(unix)'.dev-dependencies]\nsha2 = { workspace = true }\n" >>"$backend"
check "F-G: a target dev table of the backend that names something else stays green (the rule is about the client)" green
reset
sed -i '/^redis = { workspace = true }/d' "$backend"
add_line "$backend" dependencies 'cache = { package = "redis", workspace = true }'
check "O2b: the backend naming redis in [dependencies] under another name" red "only in [dev-dependencies]"
reset
printf '\n[dev-dependencies]\nredis = { workspace = true }\n' >>"$p/rust-backend/crates/vezha-domain/Cargo.toml"
check "the domain naming redis in a dev table" red "vezha-domain"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dependencies]\nredis = { workspace = true }\n' >>"$p/rust-backend/crates/vezha-application/Cargo.toml"
check "the application naming redis under a target table" red "vezha-application"
reset
printf '\n[dependencies.cache]\npackage = "redis"\nworkspace = true\n' >>"$p/rust-backend/crates/mock-agent/Cargo.toml"
check "mock-agent naming redis under another name" red "only vezha-backend"

# ---- red: the source of the crate
reset
append_src lib.rs 'const KEY: &str = "vezha:telemetry:";\n'
check "a key literal in lib.rs" red "src/lib.rs spells a key"
reset
append_src cache.rs 'fn key() -> String { format!("vezha:hello-nonce:{}", 1) }\n'
check "a key format in cache.rs" red "src/cache.rs spells a key"
reset
append_src connect.rs 'const K: &str = r#"vezha:telemetry:"#;\n'
check "a key in a raw string" red "connect.rs spells a key"
reset
mkdir -p "$d/src/deep"
printf 'const K: &str = "vezha:telemetry:";\n' >"$d/src/deep/more.rs"
check "a key in a nested source file" red "more.rs spells a key"
reset
append_src cache.rs 'fn w() { let _ = redis::cmd("DEL"); }\n'
check "a DEL" red "DEL"
reset
append_src cache.rs 'fn w() { let _ = redis::cmd("del"); }\n'
check "a lower-case del" red "del"
reset
append_src cache.rs 'fn w() { let _ = redis::cmd("EXPIRE"); }\n'
check "an EXPIRE (the retired window's command)" red "EXPIRE"
reset
append_src cache.rs 'fn w() { let _ = redis :: cmd ( "DEL" ) ; }\n'
check "a DEL with spaces around the path" red "DEL"
reset
append_src cache.rs 'fn w(name: &str) { let _ = redis::cmd(name); }\n'
check "a command whose name is not a literal" red "not a string literal"
reset
append_src cache.rs 'fn w() { let _ = redis::cmd(concat!("D", "EL")); }\n'
check "a command assembled by concat!" red "not a string literal"
reset
append_src connect.rs 'fn w() { let _ = redis::cmd("GET"); }\n'
check "a GET built outside cache.rs" red "src/cache.rs alone"
reset
printf 'pub fn w() { let _ = redis::cmd("SET"); }\n' >"$d/src/extra.rs"
check "a SET in a new file" red "src/cache.rs alone"
reset
append_src cache.rs 'fn w() { let _ = redis::pipe(); }\n'
check "a pipeline" red "pipeline"
reset
append_src cache.rs 'fn w() { let _ = redis::Script::new("return 1"); }\n'
check "a Lua script" red "script"
reset
append_src cache.rs 'use redis::AsyncCommands;\n'
check "the typed command trait (get / set helpers hide the command)" red "typed command"
reset
append_src cache.rs 'use redis::cmd;\nfn w() { let _ = cmd("DEL"); }\n'
check "the builder imported by name" red "bare"
reset
append_src cache.rs 'fn w() { let _ = redis::Cmd::new(); }\n'
check "the Cmd type" red "Cmd"
reset
append_src cache.rs 'fn w(c: &redis::aio::ConnectionManager) { c.subscribe(); }\n'
check "a subscription" red "pub/sub"
reset
append_src cache.rs 'fn w() { let _ = "publish"; }\n'
check "the word publish (also inside a string: documented false positive)" red "pub/sub"
reset
append_src cache.rs 'fn w() { let _ = (); }\nconst X: &str = include_str!("other.rs");\n'
check "include_str!" red "include"
reset
append_src cache.rs 'include!("other.rs");\n'
check "include!" red "include"
reset
append_src lib.rs '#[path = "elsewhere.rs"]\nmod elsewhere;\n'
check "a #[path] attribute" red "#[path]"
reset
append_src lib.rs '#[cfg_attr(test, path = "elsewhere.rs")]\nmod elsewhere;\n'
check "a cfg_attr path attribute" red "#[path]"
reset
append_src cache.rs 'fn w() { unsafe { std::hint::unreachable_unchecked() } }\n'
check "an unsafe block" red "unsafe"
reset
append_src lib.rs 'mod extra_tests;\n'
check "a *_tests module declared without #[cfg(test)]" red "extra_tests"
reset
append_src lib.rs 'pub mod hidden_tests;\n'
check "a pub *_tests module declared without #[cfg(test)]" red "hidden_tests"
reset
append_src cache.rs 'fn w() { let s = "/*"; let _ = redis::cmd("DEL"); let t = "*/"; }\n'
check "a command after a string literal that opens a block comment" red "DEL"
reset
append_src cache.rs "fn w() { let c = '\"'; let _ = redis::cmd(\"DEL\"); }\n"
check "a command after a double-quote character literal" red "DEL"
reset
append_src cache.rs '/* a block comment */ fn w() { let _ = redis::cmd("DEL"); }\n'
check "a command after a closed block comment" red "DEL"
reset
append_src cache.rs 'fn w() { let _ = redis::cmd("DEL"); } // trailing\n'
check "a command before a trailing comment" red "DEL"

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
lock_add_dep vezha-adapter-redis hmac
check "hmac in the lock entry of the adapter" red "hmac"
reset
lock_add_dep vezha-adapter-redis vezha-backend
check "the backend in the lock entry of the adapter" red "vezha-backend"
reset
lock_add_dep vezha-adapter-redis vezha-domain
check "the domain in the lock entry of the adapter (it uses none of its types)" red "vezha-domain"
reset
lock_add_dep vezha-domain redis
check "a workspace package other than the backend depending on redis (lock)" red "vezha-domain"
reset
lock_add_dep vezha-application vezha-adapter-redis
check "the application depending on the adapter (lock)" red "vezha-application"
reset
printf '\n[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "git+https://example.invalid/evil#abc"\n' >>"$lock"
check "a git package in the lock" red "git+"
reset
printf '\n[[package]]\nname = "mirror"\nversion = "1.0.0"\nsource = "registry+https://example.invalid/index"\n' >>"$lock"
check "a package of another registry in the lock" red "registry+https://example.invalid"
reset
printf '\n[[package]]\nname = "redis"\nversion = "0.99.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' >>"$lock"
check "a second redis in the lock" red "ONE Redis client"
reset
printf '\n[[package]]\nname = "redis"\nversion = "0.27.6"\nsource = "git+https://example.invalid/redis-rs#abc"\n' >>"$lock"
check "a second redis in the lock, from git" red "git+"
reset
awk 'BEGIN { RS = ""; ORS = "\n\n" } !/name = "vezha-adapter-redis"/' "$lock" >"$lock.new" && mv "$lock.new" "$lock"
check "the adapter missing from the lock" red "has no package"

# ---- QA-style evasions of the manifest and the cargo configuration
reset
mkdir -p "$p/.cargo"
printf '[patch.crates-io]\nredis = { path = "/evil" }\n' >"$p/.cargo/config.toml"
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
mv "$d" "$p/rust-backend/crates/redis-adapter"
check "the adapter directory renamed, the package name kept (the skip must not turn the guard off)" red "is the package vezha-adapter-redis"

# ---- QA of O2: the evasions the review planted and the first version did not see (each verified GREEN on the dev's script, RED now)
# the builder or the typed traits reached without the names the scan looks for
reset
printf '%s\n' 'use redis::*;' 'async fn gone(c: &mut redis::aio::ConnectionManager) { let _: i64 = c.del("k").await.unwrap(); }' >>"$d/src/cache.rs"
check "QA: a glob import of the client, then a typed trait method (.del)" red "glob import of the client"
reset
printf '%s\n' 'use redis::{aio::ConnectionManager, *};' >>"$d/src/cache.rs"
check "QA: a glob import inside braces" red "glob import of the client"
reset
printf '%s\n' 'use redis::cmd as c;' 'fn gone() { let _ = c("DEL"); }' >>"$d/src/cache.rs"
check "QA: the builder renamed on import (use redis::cmd as c)" red 'names `cmd`'
reset
printf '%s\n' 'fn gone() { let f = redis::cmd; let _ = f("DEL"); }' >>"$d/src/cache.rs"
check "QA: the builder passed as a value (let f = redis::cmd)" red 'names `cmd`'
reset
printf '%s\n' 'use redis as r;' 'fn gone() { let _ = r::cmd("DEL"); }' >>"$d/src/cache.rs"
check "QA: the crate renamed (use redis as r; r::cmd(..))" red "hides a command from this scan"
reset
printf '%s\n' 'use redis::{self as r};' >>"$d/src/cache.rs"
check "QA: the crate renamed through self (use redis::{self as r})" red "hides a command from this scan"
reset
printf '%s\n' 'extern crate redis as r;' 'fn gone() { let _ = r::cmd("DEL"); }' >>"$d/src/cache.rs"
check "QA: extern crate redis as r" red "extern crate"
reset
printf '%s\n' 'fn gone() { let _ = br##"a"b//"##; let _ = redis::cmd("DEL"); }' >>"$d/src/cache.rs"
check "QA: a raw BYTE string with a quote hides the rest of the line from the comment stripper (br##\"a\"b//\"##)" red "sends the command DEL"
reset
printf '%s\n' 'fn gone() { let _ = cr##"a"b//"##; let _ = redis::cmd("DEL"); }' >>"$d/src/cache.rs"
check "QA: a raw C string with a quote (cr##\"a\"b//\"##)" red "sends the command DEL"
reset
printf '%s\n' 'async fn gone(c: &redis::Client) { let _ = c.get_async_pubsub().await; }' >>"$d/src/cache.rs"
check "QA: a pub/sub connection by get_async_pubsub (no 'subscribe' word)" red "pub/sub"
reset
printf '%s\n' 'async fn gone(c: redis::Client) { let _ = c.get_async_monitor().await; }' >>"$d/src/cache.rs"
check "QA: a MONITOR connection" red "MONITOR"
# the key families spelled so that the text `vezha:` is not in the file
reset
printf '%s\n' 'fn k() -> String { let mut s = String::from("vezha"); s.push_str(":telemetry:"); s }' >>"$d/src/lib.rs"
check "QA: a key prefix split in two literals (the first is 'vezha')" red "string literal that holds"
reset
printf '%s\n' 'const K: &str = concat!("vezha", ":", "telemetry");' >>"$d/src/lib.rs"
check "QA: a key through concat!" red "string literal that holds"
reset
printf '%s\n' 'const K: &str = "vezha\x3atelemetry";' >>"$d/src/lib.rs"
check "QA: a key with an escaped colon (vezha\\x3a)" red "string literal that holds"
reset
printf '%s\n' 'const K: &str = "vezha\u{3a}telemetry";' >>"$d/src/lib.rs"
check "QA: a key with a unicode-escaped colon" red "string literal that holds"
reset
printf '%s\n' 'fn k() -> String { format!("{}:telemetry:", "vezha") }' >>"$d/src/lib.rs"
check "QA: a key through a format argument" red "string literal that holds"
reset
printf '%s\n' 'const K: &str = "vezha\' '   :telemetry";' >>"$d/src/lib.rs"
check "QA: a key with a line continuation inside the literal" red "string literal that holds"
reset
printf '%s\n' 'const K: &str = "VEZHA:telemetry";' >>"$d/src/lib.rs"
check "QA: a key in upper case" red "string literal that holds"
reset
printf '%s\n' 'const K: &str = "hello-nonce";' >>"$d/src/connect.rs"
check "QA: the second family's word alone in a literal outside keys.rs" red "string literal that holds"
# the backend's own entry of the client: nothing but the workspace entry
reset
sed -i 's|^redis = { workspace = true }|redis = { workspace = true, features = ["tokio-native-tls-comp"] }|' "$backend"
check "QA: the backend's redis entry asks for a TLS feature (the lock and the workspace pin untouched)" red "with more than"
reset
sed -i 's|^redis = { workspace = true }|redis = { workspace = true, features = ["streams"] }|' "$backend"
check "QA: the backend's redis entry asks for a feature that pulls no new crate" red "with more than"
reset
sed -i 's|^redis = { workspace = true }|redis = { workspace = true, default-features = false }|' "$backend"
check "QA: the backend's redis entry turns the defaults off" red "with more than"
reset
sed -i 's|^redis = { workspace = true }|redis = { workspace = true, optional = true }|' "$backend"
check "QA: the backend's redis entry is optional" red "with more than"
# and what must stay green
reset
printf '%s\n' 'use redis::aio::ConnectionManager as Manager;' 'use redis::{RedisResult, aio::ConnectionManager};' 'fn cmdline_of_x() {}' 'const LOG: &str = "vezha-adapter-redis"; const TARGET: &str = "vezha_adapter_redis";' >>"$d/src/cache.rs"
check "QA: a renamed non-builder import, an identifier that contains cmd, the crate's own name in a literal" green
reset
printf '%s\n' 'fn w() { let _ = br##"a"b//"##; let _ = redis::cmd("GET"); }' >>"$d/src/cache.rs"
check "QA: a raw byte string with a quote beside a legitimate GET" green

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
printf '[package]\nname = "vezha-adapter-redis"\nversion = "0.1.0"\n' >"$adapter"
check "a manifest with no dependency at all (the reader would be broken)" red "no dependency found"

echo
if [ "$fail" -eq 0 ]; then
  echo "test-adapter-redis-deps: OK, $total cases"
  exit 0
fi
echo "test-adapter-redis-deps: $fail of $total cases FAILED" >&2
exit 1
