#!/usr/bin/env bash
# Self-test of scripts/ci/check-adapter-notify-http-deps.sh (VEZHA-208 S7a): the dependency and safety rule of the HTTP notification adapter crate against
# PLANTED evasions. The real tree must pass; every plant below must make the script fail; a few harmless variants must keep it green (no false alarm on the
# shapes the crate really has).
#
#   test-adapter-notify-http-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifests, the lock and the sources of the crate through NOTIFY_HTTP_ADAPTER_DEPS_ROOT, so the
# working tree is never touched; no compile, no cargo. Needs bash, awk, sed and python3 (3.11+, tomllib). Exit 0 when every case behaves as expected.
#
# What the script does NOT see (documented, not asserted here): a loosened rule reached through an ALLOWED crate's feature that is not in this crate's manifest
# (the --cargo-tree mode's job: it reads the features cargo resolves); a behaviour change inside the guarded resolver or the address table (the tests of
# the crate pin the table: src/ssrf_tests.rs); a tracing call written through a macro alias other than the ones named.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${NOTIFY_HTTP_ADAPTER_DEPS_SCRIPT:-$root/scripts/ci/check-adapter-notify-http-deps.sh}   # the override is for the mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-adapter-notify-http"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-adapter-notify-http-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-adapter-notify-http"
ws="$p/rust-backend/Cargo.toml"
lock="$p/rust-backend/Cargo.lock"
adapter="$d/Cargo.toml"
backend="$p/rust-backend/crates/vezha-backend/Cargo.toml"
client="$d/src/client.rs"
chmod_="$d/src/channels/mod.rs"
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
    [ "$name" = vezha-adapter-notify-http ] && continue
    mkdir -p "$p/rust-backend/crates/$name/src"
    cp "$other" "$p/rust-backend/crates/$name/Cargo.toml"
  done
  [ ! -f "$root/rust-backend/.cargo/config.toml" ] || cp "$root/rust-backend/.cargo/config.toml" "$p/rust-backend/.cargo/config.toml"
}

run() {
  out=$(NOTIFY_HTTP_ADAPTER_DEPS_ROOT="$p" bash "$script" 2>&1)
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
# delete the lines of FILE that match PATTERN (a plain sed regex)
drop() { sed -i "/$2/d" "$1"; }
# replace in FILE the text FROM by TO (sed, '|' as the separator)
swap() { sed -i "s|$2|$3|" "$1"; }

# ---- green: the real tree and harmless variants
reset
check "the real tree" green
reset
sed -i 's|^\[dependencies\]|# regex, hyper, url, ring, openssl-sys, native-tls, reqwest-retry: a MENTION in a COMMENT is not a dependency\n[dependencies]|' "$adapter"
check "banned names inside a comment" green
reset
rm -rf "$d"
check "a tree without the adapter crate is skipped" green
reset
printf '// danger_accept_invalid_certs, Policy::limited, .proxy(, .resolve(, local_test(, unsafe, println!, std::env: a comment may name them\n/// so may a doc comment: reqwest::get, Client::new, HttpPolicy::local_test\n//! and an inner one: Policy::custom\n' >>"$d/src/lib.rs"
check "forbidden names in comment lines" green
reset
swap "$adapter" 'features = \["time", "macros", "rt", "rt-multi-thread", "net", "io-util", "sync"\]' 'features = ["time", "macros", "rt"]'
check "fewer tokio dev features than the limit" green
reset
mkdir -p "$d/tests"
printf 'fn t() { println!("x"); let _ = HttpPolicy::local_test(); }\n' >"$d/tests/extra.rs"
check "println and the local-test override in a tests/ file of the crate" green
reset
printf 'fn t() { let _ = HttpPolicy::local_test(); }\n' >"$p/rust-backend/crates/vezha-backend/src/notify_wiring_tests.rs"
printf 'fn main() {}\n#[cfg(test)]\nmod notify_wiring_tests;\n' >"$p/rust-backend/crates/vezha-backend/src/main.rs"
mkdir -p "$p/rust-backend/crates/vezha-backend/tests"
printf 'fn t() { let _ = vezha_adapter_notify_http::HttpPolicy::local_test(); }\n' >"$p/rust-backend/crates/vezha-backend/tests/notify.rs"
check "the local-test override in the backend's test-only module and tests/ file" green
reset
mkdir -p "$p/.cargo"
printf '[build]\njobs = 2\n' >"$p/.cargo/config.toml"
check "a harmless .cargo/config.toml at the repository root" green
reset
rm -rf "$d"
mkdir -p "$p/rust-backend/crates/other"
printf '[package]\nname = "other"\nversion = "0.1.0"\n[dependencies]\nvezha-adapter-notify-http = { path = "../vezha-adapter-notify-http" }\n' >"$p/rust-backend/crates/other/Cargo.toml"
check "a tree without the adapter whose other crates only NAME it as a dependency is skipped" green
reset
printf 'use reqwest::Url;\nuse reqwest::{Url};\nfn t(u: reqwest::Url) {}\n' >>"$d/src/channels/slack.rs"
check "reqwest::Url in a channel file" green

# ---- red: a banned or unlisted crate in every place a dependency can hide
for crate in regex hyper hyper-util url ureq rustls ring webpki-roots rustls-pemfile hickory-resolver ipnet rand anyhow thiserror serde chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls hyper-tls boring diesel sqlx redis async-nats lettre axum tonic jsonwebtoken tokio-postgres reqwest-middleware reqwest-retry vezha-backend vezha-adapter-postgres vezha-adapter-nats vezha-adapter-redis vezha-adapter-keycloak vezha-adapter-smtp mock-agent; do
  reset
  add_line "$adapter" dependencies "$crate = \"1\""
  check "$crate in [dependencies]" red "'$(printf '%s' "$crate" | tr _ -)'"
done
reset
add_line "$adapter" dependencies 'bytes = { workspace = true }'
check "a crate that is on no list (bytes)" red "'bytes'"
for crate in regex hyper url chrono openssl native-tls bytes; do
  reset
  add_line "$adapter" dev-dependencies "$crate = \"1\""
  check "$crate in [dev-dependencies]" red "'$crate'"
done
reset
printf '\n[build-dependencies]\nhex = { workspace = true }\n' >>"$adapter"
check "a build-dependency (nothing is allowed there)" red "[build-dependencies]"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dependencies]\nregex = "1"\n' >>"$adapter"
check "regex under a [target.<cfg>.dependencies] table" red "'regex'"
reset
printf '\n[dependencies.regex]\nversion = "1"\n' >>"$adapter"
check "regex as a [dependencies.regex] table" red "'regex'"
reset
add_line "$adapter" dependencies 'http = { package = "reqwest", workspace = true }'
check "a renamed package" red "renames its package"
reset
add_line "$adapter" dependencies 'hex2 = { git = "https://example.invalid/hex" }'
check "a git dependency" red "hex2"
reset
swap "$adapter" '^hex = { workspace = true }' 'hex = "0.4"'
check "a dependency with a version of its own instead of the workspace entry" red "workspace = true"
reset
swap "$adapter" 'hex = { workspace = true }' 'hex = { workspace = true, optional = true }'
check "an optional dependency" red "optional"
reset
swap "$adapter" 'vezha-domain = { path = "../vezha-domain" }' 'vezha-domain = { path = "../../elsewhere/vezha-domain" }'
check "a sibling crate from another path" red "path ="

# ---- red: the client's features
reset
swap "$adapter" '^reqwest = { workspace = true }' 'reqwest = { workspace = true, features = ["cookies"] }'
check "a member feature on reqwest" red "features"
reset
swap "$adapter" '^reqwest = { workspace = true }' 'reqwest = { workspace = true, default-features = true }'
check "default-features on reqwest in the member entry" red "default-features"
for feature in cookies http2 socks blocking stream gzip native-tls default-tls hickory-dns rustls-tls-native-roots; do
  reset
  ws_set reqwest "reqwest = { version = \"0.12.24\", default-features = false, features = [\"json\", \"rustls-tls\", \"$feature\"] }"
  check "the workspace entry of reqwest with $feature" red "closed set"
done
reset
ws_set reqwest 'reqwest = { version = "0.12.24", features = ["json", "rustls-tls"] }'
check "the workspace entry of reqwest with the defaults on" red "default features"
reset
ws_set reqwest 'reqwest = "0.12.24"'
check "the workspace entry of reqwest as a bare version" red "bare version"
reset
ws_set reqwest 'reqwest = { version = "0.12.24", default-features = false, features = ["json"] }'
check "the workspace entry of reqwest without rustls-tls" red "closed set"
reset
swap "$adapter" 'features = \["time", "net"\]' 'features = ["time", "net", "fs"]'
check "tokio with fs in the normal table" red "not allowed for it"
reset
swap "$adapter" '^uuid = { workspace = true }' 'uuid = { workspace = true, features = ["v4"] }'
check "uuid with v4 (a random source) in the normal table" red "not allowed for it"
reset
printf '\n[features]\nloose = []\n' >>"$adapter"
check "a [features] table" red "[features]"
reset
printf '\n[patch.crates-io]\nreqwest = { path = "../x" }\n' >>"$ws"
check "a [patch] in the workspace manifest" red "[patch]"
reset
printf '[source.crates-io]\nreplace-with = "mirror"\n' >"$p/rust-backend/.cargo/config.toml"
check "a source replacement in rust-backend/.cargo" red "source"
reset
mkdir -p "$p/.cargo"
printf '[source.crates-io]\nreplace-with = "mirror"\n' >"$p/.cargo/config.toml"
check "a source replacement at the repository root" red "source"
reset
mkdir -p "$d/.cargo"
printf '[source.crates-io]\nreplace-with = "mirror"\n' >"$d/.cargo/config"
check "a source replacement in the crate directory" red "source"
reset
printf 'fn main() {}\n' >"$d/build.rs"
check "a build.rs" red "build.rs"
reset
sed -i 's|^\[package\]|[package]\nbuild = "gen.rs"|' "$adapter"
check "a build key" red "build"
reset
printf '\n[[bin]]\nname = "x"\npath = "src/main.rs"\n' >>"$adapter"
check "a [[bin]] target" red "[[bin]]"
reset
printf '\n[lib]\nproc-macro = true\n' >>"$adapter"
check "a proc-macro library" red "proc-macro"
reset
printf '\n[[test]]\nname = "x"\npath = "../elsewhere/x.rs"\n' >>"$adapter"
check "a [[test]] target outside tests/" red "[[test]]"

# ---- red: who may name the client and the adapter
reset
add_line "$p/rust-backend/crates/vezha-application/Cargo.toml" dependencies 'reqwest = { workspace = true }'
check "the application crate naming reqwest" red "vezha-application/Cargo.toml"
reset
add_line "$p/rust-backend/crates/vezha-adapter-smtp/Cargo.toml" dependencies 'reqwest = { workspace = true }'
check "another adapter naming reqwest" red "vezha-adapter-smtp/Cargo.toml"
reset
add_line "$p/rust-backend/crates/vezha-adapter-smtp/Cargo.toml" dependencies 'vezha-adapter-notify-http = { path = "../vezha-adapter-notify-http" }'
check "another adapter depending on this one" red "vezha-adapter-smtp/Cargo.toml"
reset
add_line "$p/rust-backend/crates/vezha-domain/Cargo.toml" dependencies 'vezha-adapter-notify-http = { path = "../vezha-adapter-notify-http" }'
check "the domain depending on the adapter" red "vezha-domain/Cargo.toml"
reset
swap "$backend" '^reqwest = { workspace = true }' 'reqwest = { workspace = true, features = ["cookies"] }'
check "the backend's reqwest entry with a feature of its own (cargo unifies it into the adapter's client)" red "exactly"
reset
swap "$backend" '^reqwest = { workspace = true }' 'reqwest = { workspace = true, default-features = true }'
check "the backend's reqwest entry with default-features" red "exactly"

# ---- red: the lock
reset
lock_add_package chrono
check "chrono in the lock" red "chrono"
reset
lock_add_package aws-lc-sys
check "aws-lc-sys in the lock" red "aws-lc-sys"
reset
lock_add_dep vezha-adapter-notify-http regex
check "the adapter's lock entry depending on regex" red "'regex'"
reset
lock_add_dep vezha-application reqwest
check "the application crate depending on reqwest in the lock" red "'vezha-application' depends on 'reqwest'"
reset
lock_add_dep vezha-adapter-smtp vezha-adapter-notify-http
check "another workspace package depending on the adapter in the lock" red "depends on 'vezha-adapter-notify-http'"
reset
lock_add_package reqwest
check "a second reqwest package in the lock" red "packages named 'reqwest'"
reset
printf '\n[[package]]\nname = "sneaky"\nversion = "1.0.0"\nsource = "git+https://example.invalid/sneaky"\n' >>"$lock"
check "a git package in the lock" red "only the crates.io registry"
reset
sed -i 's|^name = "vezha-adapter-notify-http"|name = "vezha-adapter-renamed"|' "$lock"
check "no lock entry for the adapter" red "has no package"

# ---- red: the shape of the client
reset
swap "$client" 'redirect::Policy::none()' 'redirect::Policy::limited(5)'
check "a limited redirect policy instead of none" red "Policy::limited"
reset
swap "$client" 'redirect::Policy::none()' 'redirect::Policy::default()'
check "the default redirect policy" red "Policy::default"
reset
drop "$client" '\.redirect('
check "the redirect call removed (reqwest then follows ten)" red "redirect"
reset
drop "$client" '\.no_proxy()'
check ".no_proxy() removed" red "no_proxy"
reset
drop "$client" '\.https_only('
check ".https_only(..) removed" red "https_only"
reset
swap "$client" 'pool_max_idle_per_host(0)' 'pool_max_idle_per_host(8)'
check "connection reuse switched on" red "pool_max_idle_per_host(0)"
reset
drop "$client" '\.connect_timeout('
check "the connect timeout removed" red "connect_timeout"
reset
drop "$client" 'check_url(&request.url'
check "the URL rules no longer run before a request" red "check_url"
reset
swap "$client" '\.timeout(limits.total_timeout)' '.timeout(Duration::from_secs(600))'
check "the total timeout no longer the caller's" red "total_timeout"
reset
drop "$client" 'max_response_bytes()'
check "the cap on the answer removed" red "max_response_bytes"
reset
swap "$client" '\.dns_resolver(' '.dns_resolver_unused('
check "the guarded resolver no longer installed" red "dns_resolver"
reset
swap "$client" '\.no_proxy()' '.no_proxy().danger_accept_invalid_certs(true)'
check "certificate verification switched off" red "danger_"
reset
swap "$client" '\.no_proxy()' '.no_proxy().proxy(p)'
check "a proxy" red ".proxy("
reset
swap "$client" '\.no_proxy()' '.no_proxy().resolve("hooks.example.test", addr)'
check "a pinned address that skips the guarded resolver" red ".resolve("
reset
swap "$client" '\.no_proxy()' '.no_proxy().resolve_to_addrs("hooks.example.test", \&addrs)'
check "pinned addresses that skip the guarded resolver" red ".resolve_to_addrs("
reset
printf 'fn second() { let _ = reqwest::Client::new(); }\n' >>"$chmod_"
check "a second client made with Client::new" red "Client::new"
reset
printf 'fn second() { let _ = Client::default(); }\n' >>"$chmod_"
check "a second client made with Client::default" red "Client"
reset
printf 'fn second() { let _ = reqwest::Client::builder().build(); }\n' >>"$chmod_"
check "a second Client::builder()" red "Client::builder"
reset
printf 'async fn second() { let _ = reqwest::get("https://x.example.test/").await; }\n' >>"$chmod_"
check "a free reqwest::get" red "reqwest::get"
reset
printf 'fn second() { let _ = reqwest::ClientBuilder::new(); }\n' >>"$chmod_"
check "a ClientBuilder" red "ClientBuilder"
reset
printf 'use reqwest::{Client, Url};\n' >>"$d/src/channels/slack.rs"
check "a channel file importing the client type" red "reqwest::"
reset
printf 'fn h() -> reqwest::header::HeaderMap { todo!() }\n' >>"$d/src/channels/slack.rs"
check "a channel file using reqwest's header module" red "reqwest::"
reset
printf 'fn e(_: reqwest::Error) {}\n' >>"$client"
check "a second function taking a reqwest::Error" red "classify_error"
reset
swap "$client" 'ChannelError::new(ChannelErrorKind::Timeout, "timeout")' 'ChannelError::new(ChannelErrorKind::Timeout, format!("{error}"))'
check "classify_error printing the reqwest error (it holds the URL)" red "classify_error"
reset
swap "$client" 'ChannelError::new(ChannelErrorKind::Timeout, "timeout")' 'ChannelError::new(ChannelErrorKind::Timeout, error.to_string())'
check "classify_error calling to_string on the reqwest error" red "classify_error"
reset
swap "$client" 'ChannelError::new(ChannelErrorKind::Timeout, "timeout")' 'ChannelError::new(ChannelErrorKind::Timeout, format!("{:?}", error))'
check "classify_error debug-printing the reqwest error" red "classify_error"
reset
rm -f "$client"
check "no src/client.rs" red "src/client.rs"

# ---- red: the switch that loosens the address rules
reset
printf 'fn t() { let _ = HttpPolicy::local_test(); }\n' >>"$d/src/channels/slack.rs"
check "the local-test override in a production file of the crate" red "local-test override"
reset
printf 'fn t() { let _ = HttpPolicy::local_test(); }\n' >>"$p/rust-backend/crates/vezha-backend/src/main.rs"
check "the local-test override in the backend's production code" red "local-test override"
reset
printf 'fn t() { let _ = vezha_adapter_notify_http::HttpPolicy::local_test(); }\n' >"$p/rust-backend/crates/vezha-backend/src/notify_wiring_tests.rs"
printf 'fn main() {}\nmod notify_wiring_tests;\n' >"$p/rust-backend/crates/vezha-backend/src/main.rs"
check "the local-test override in a module named *_tests but declared without #[cfg(test)]" red "local-test override"
reset
printf 'fn t() { let _ = vezha_adapter_notify_http::HttpPolicy::local_test(); }\n' >"$p/rust-backend/crates/vezha-adapter-smtp/src/lib.rs"
check "the local-test override in another adapter's source" red "local-test override"
reset
sed -i '/^#\[cfg(test)\]$/{N;s/^#\[cfg(test)\]\nmod stub;/mod stub;/}' "$d/src/lib.rs"
check "the stub module declared without #[cfg(test)]" red "stub"
reset
sed -i '/^#\[cfg(test)\]$/{N;s/^#\[cfg(test)\]\nmod ssrf_tests;/mod ssrf_tests;/}' "$d/src/lib.rs"
check "a tests module declared without #[cfg(test)]" red "ssrf_tests"

# ---- red: the logs, the Debug of a request, the one table
reset
printf 'fn t() { tracing::debug!(url = %%request.url, "sending"); }\n' >>"$chmod_"
check "a second tracing call naming the URL" red "tracing calls"
reset
swap "$chmod_" 'detail = %error.detail' 'detail = %error.detail, url = %request.url'
check "the tracing call naming a URL" red "tracing calls"
reset
printf 'fn t() { tracing::warn!("x"); }\n' >>"$client"
check "a tracing call in the client" red "tracing calls"
reset
drop "$chmod_" 'tracing::warn!'
check "the tracing call removed (the pinned call must exist)" red "tracing calls"
reset
printf 'use tracing::warn as w;\n' >>"$client"
check "a renamed tracing import" red "renamed or glob import"
reset
printf '#[tracing::instrument]\nfn t(r: HttpRequest) {}\n' >>"$client"
check "#[tracing::instrument] (every argument becomes a field)" red "instrument"
reset
printf 'fn t(r: HttpRequest) { let s = tracing::info_span!("send", url = %%r.url); }\n' >>"$client"
check "a tracing span" red "span"
reset
sed -i '/^pub(crate) struct HttpRequest/i #[derive(Debug)]' "$client"
check "HttpRequest deriving Debug" red "HttpRequest derives Debug"
reset
printf 'fn t() { let _ = std::net::Ipv4Addr::new(10, 0, 0, 1); }\n' >>"$d/src/channels/slack.rs"
check "an address range spelled outside src/ssrf.rs" red "address table"
reset
printf 'fn t(ip: std::net::IpAddr) -> bool { ip.is_loopback() }\n' >>"$d/src/text.rs"
check "an address asked about itself outside src/ssrf.rs" red "address table"

# ---- red: the rest of the source
reset
printf 'fn t() { println!("x"); }\n' >>"$client"
check "println in src" red "println!"
reset
printf 'fn t(u: &str) { print!("{u}"); }\n' >>"$client"
check "print! in src (QA: only println!, eprintln! and dbg! were listed)" red "print!"
reset
printf 'fn t(u: &str) { eprint!("{u}"); }\n' >>"$client"
check "eprint! in src" red "eprint!"
reset
printf 'use reqwest::redirect::Policy as P;\nfn t() { let _ = P::limited(9); }\n' >>"$client"
check "a reqwest alias that hides Policy::limited (QA)" red "alias"
reset
printf 'use std::*;\nfn t() { let _ = process::Command::new("curl"); }\n' >>"$client"
check "a glob import of std that hides process:: (QA)" red "glob import"
reset
printf 'type C = reqwest::Client;\nfn second() -> reqwest::Result<reqwest::Client> { C::builder().build() }\n' >>"$d/src/resolver.rs"
check "a type alias of the client that hides a second Client::builder() (QA)" red "type alias"
reset
printf 'use tokio::net::*;\n' >>"$client"
check "a glob import of tokio::net (QA)" red "glob import"
reset
printf 'mod real_tests {\n    pub(crate) mod real;\n}\n' >>"$client"
mkdir -p "$d/src/real_tests"
printf 'pub(crate) fn f() { let _ = std::process::Command::new("curl"); }\n' >"$d/src/real_tests/real.rs"
check "an inline *_tests module declared without #[cfg(test)] whose file would skip the scan (QA)" red "inline module"
reset
printf '#[cfg(test)]\nmod inline_tests {\n    fn t() {}\n}\n' >>"$client"
check "an inline *_tests module WITH #[cfg(test)] stays green (QA)" green
reset
printf 'fn t() { dbg!(1); }\n' >>"$client"
check "dbg in src" red "dbg!"
reset
printf 'fn t() { let _ = std::env::var("X"); }\n' >>"$client"
check "std::env in src" red "std::env"
reset
printf 'fn t() { let _ = std::fs::read("x"); }\n' >>"$client"
check "std::fs in src" red "std::fs"
reset
printf 'use std::{fs, io};\n' >>"$client"
check "a brace import of std::fs" red "brace import"
reset
printf 'fn t() { unsafe { } }\n' >>"$client"
check "unsafe in src" red "unsafe"
reset
printf 'fn t() { let _ = std::net::TcpStream::connect("127.0.0.1:9"); }\n' >>"$client"
check "a raw socket in src" red "raw socket"
reset
printf 'fn t() { let _ = tokio::net::lookup_host("x"); }\n' >>"$client"
check "tokio::net outside the resolver" red "tokio::net"
reset
printf '#[path = "../elsewhere.rs"]\nmod elsewhere;\n' >>"$client"
check "a #[path] module" red "#[path"
reset
printf 'fn t() { let _ = include_str!("x"); include!("y.rs"); }\n' >>"$client"
check "include!" red "include!"
reset
printf '#[cfg(debug_assertions)]\nfn t() {}\n' >>"$client"
check "conditional compilation other than cfg(test)" red "conditional compilation"
reset
printf 'fn t() { if cfg!(debug_assertions) {} }\n' >>"$client"
check "cfg!()" red "conditional compilation"
reset
printf 'fn t() { let _ = builder.min_tls_version(v); }\n' >>"$client"
check "a TLS version floor" red "min_tls_version"
reset
printf 'fn t() { let _ = builder.add_root_certificate(c); }\n' >>"$client"
check "an extra root certificate" red "add_root_certificate"
reset
printf 'fn t() { let _ = builder.local_address(a); }\n' >>"$client"
check "binding to a local address" red "local_address"

# ---- the script itself
reset
rm -rf "$d"
mkdir -p "$p/rust-backend/crates/moved/src"
printf '[package]\nname = "vezha-adapter-notify-http"\nversion = "0.1.0"\n' >"$p/rust-backend/crates/moved/Cargo.toml"
check "the adapter moved to another directory (a failure, not a skip)" red "expected in rust-backend/crates/vezha-adapter-notify-http"

echo "test-adapter-notify-http-deps: $((total - fail)) of $total cases behaved as expected"
[ "$fail" -eq 0 ]
