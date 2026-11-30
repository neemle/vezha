#!/usr/bin/env bash
# Self-test of scripts/ci/check-adapter-smtp-deps.sh (VEZHA-36 O4): the dependency rule of the SMTP adapter crate against PLANTED evasions. The real
# tree must pass; every plant below must make the script fail; a few harmless variants must keep it green (no false alarm on the shapes the crate
# really has).
#
#   test-adapter-smtp-deps.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the manifests, the lock and the sources of the crate through SMTP_ADAPTER_DEPS_ROOT, so the
# working tree is never touched; no compile, no cargo. Needs bash, awk, sed and python3 (3.11+, tomllib: the script under test reads the manifests as
# TOML). Exit 0 when every case behaves as expected. It runs in about ten seconds (a budget of 40: the sum of the guard self-tests is a CI step).
#
# What the script does NOT see (documented, not asserted here): a banned crate reached through an ALLOWED crate's feature that is not in this crate's
# manifest (that is the --cargo-tree mode's job: it reads the features cargo resolves); a certificate check switched off through an API of lettre this
# list does not name yet (the source rule is a list of names, a review reads the rest); a tracing call written through a macro alias.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${SMTP_ADAPTER_DEPS_SCRIPT:-$root/scripts/ci/check-adapter-smtp-deps.sh}   # the override is for the mutation run of this self-test
src_crate="$root/rust-backend/crates/vezha-adapter-smtp"
[ -f "$script" ] && [ -f "$src_crate/Cargo.toml" ] || { echo "test-adapter-smtp-deps: the script or the crate is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
d="$p/rust-backend/crates/vezha-adapter-smtp"
ws="$p/rust-backend/Cargo.toml"
lock="$p/rust-backend/Cargo.lock"
adapter="$d/Cargo.toml"
backend="$p/rust-backend/crates/vezha-backend/Cargo.toml"
fail=0
total=0

reset() {
  rm -rf "$p"
  mkdir -p "$d" "$p/rust-backend/.cargo"
  cp "$root/rust-backend/Cargo.lock" "$lock"
  cp "$root/rust-backend/Cargo.toml" "$ws"
  cp -r "$src_crate/src" "$d/src"
  cp -r "$src_crate/tests" "$d/tests"
  cp "$src_crate/Cargo.toml" "$adapter"
  local other name
  for other in "$root"/rust-backend/crates/*/Cargo.toml; do
    name=$(basename "$(dirname "$other")")
    [ "$name" = vezha-adapter-smtp ] && continue
    mkdir -p "$p/rust-backend/crates/$name/src"
    cp "$other" "$p/rust-backend/crates/$name/Cargo.toml"
  done
  [ ! -f "$root/rust-backend/.cargo/config.toml" ] || cp "$root/rust-backend/.cargo/config.toml" "$p/rust-backend/.cargo/config.toml"
}

# run the script on the tree as it is now: sets out / rc
run() {
  out=$(SMTP_ADAPTER_DEPS_ROOT="$p" bash "$script" 2>&1)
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
# the workspace line of an entry NAME, replaced by LINE
ws_set() { sed -i "s|^$1 = .*|$2|" "$ws"; }

# ---- green: the real tree and harmless variants
reset
check "the real tree" green
reset
sed -i 's|^\[dependencies\]|# hmac, sha2, rand, chrono, openssl-sys, native-tls: a MENTION in a COMMENT is not a dependency\n[dependencies]|' "$adapter"
check "banned names inside a comment" green
reset
rm -rf "$d"
check "a tree without the adapter crate is skipped" green
reset
printf '// dangerous_accept_invalid_certs, Tls::Opportunistic, unsafe, println!, std::env, hello_name: a comment may name them\n/// so may a doc comment: from_url, builder_dangerous, Xoauth2\n//! and an inner one: native_tls\n' >>"$d/src/lib.rs"
check "forbidden names in comment lines" green
reset
grep -q '^vezha-adapter-smtp = ' "$backend" || { echo "test-adapter-smtp-deps: the real backend manifest does not depend on the adapter (the O4b shape)" >&2; exit 2; }
check "the backend depending on the adapter (the O4b shape, as the real tree has it) and naming no mail library" green
reset
sed -i 's|^tokio = { workspace = true, features = \["time", "macros", "rt", "rt-multi-thread", "net", "io-util", "sync"\] }|tokio = { workspace = true, features = ["time", "macros", "rt"] }|' "$adapter"
check "fewer tokio dev features than the limit" green
reset
printf 'fn t() { tracing::warn!(class = class.as_str(), "mail relay: the send failed"); tracing::debug!("mail relay: sent"); }\n' >>"$d/src/mailer.rs"
check "tracing calls that name only the class word" green
reset
printf 'fn t() { println!("x"); }\n' >"$d/tests/extra.rs"
printf 'fn t(s: &SmtpSettings) { let _ = s.plaintext_loopback_for_tests(); }\n' >"$p/rust-backend/crates/vezha-backend/src/mail_adapter_tests.rs"
printf 'fn main() {}\n#[cfg(test)]\nmod mail_adapter_tests;\n' >"$p/rust-backend/crates/vezha-backend/src/main.rs"
mkdir -p "$p/rust-backend/crates/vezha-backend/tests"
printf 'fn t(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$p/rust-backend/crates/vezha-backend/tests/mail.rs"
check "println in a test file of the crate; the loopback switch in the backend's test files" green
reset
mkdir -p "$p/.cargo"
printf '[build]\njobs = 2\n' >"$p/.cargo/config.toml"
check "a harmless .cargo/config.toml at the repository root" green
reset
rm -rf "$d"
mkdir -p "$p/rust-backend/crates/other"
printf '[package]\nname = "other"\nversion = "0.1.0"\n[dependencies]\nvezha-adapter-smtp = { path = "../vezha-adapter-smtp" }\n' >"$p/rust-backend/crates/other/Cargo.toml"
check "a tree without the adapter whose other crates only NAME it as a dependency is skipped" green

# ---- red: a banned or unlisted crate in every place a dependency can hide
for crate in hmac sha2 rand chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls boring diesel sqlx redis async-nats reqwest axum tonic jsonwebtoken anyhow serde serde_json tokio-postgres email_address idna regex vezha-backend vezha-adapter-postgres vezha-adapter-nats vezha-adapter-redis vezha-adapter-keycloak mock-agent; do
  reset
  add_line "$adapter" dependencies "$crate = \"1\""
  check "$crate in [dependencies]" red "'$(printf '%s' "$crate" | tr _ -)'"
done
reset
add_line "$adapter" dependencies 'bytes = { workspace = true }'
check "a crate that is on no list (bytes)" red "'bytes'"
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
printf '\n[dev-dependencies.native-tls]\nversion = "0.2"\n' >>"$adapter"
check "native-tls as a [dev-dependencies.NAME] table" red "native-tls"
reset
printf '\n[dev_dependencies]\nhmac = "0.12"\n' >>"$adapter"
check "hmac under the underscore spelling dev_dependencies" red "hmac"
reset
add_line "$adapter" dependencies 'mac = { package = "hmac", version = "0.12" }'
check "hmac behind a renamed package" red "renames its package"
reset
add_line "$adapter" dependencies 'tls = { package = "native-tls", workspace = true }'
check "native-tls behind a renamed workspace entry" red "native-tls"

# ---- red: the client and its feature set
reset
sed -i 's|^lettre = { workspace = true }|lettre = { workspace = true, features = ["native-tls"] }|' "$adapter"
check "lettre with a feature of its own (native-tls: a C TLS stack)" red "native-tls"
reset
sed -i 's|^lettre = { workspace = true }|lettre = { workspace = true, features = ["pool"] }|' "$adapter"
check "lettre asking for the pool in the member entry" red "features"
reset
sed -i 's|^lettre = { workspace = true }|lettre = { workspace = true, default-features = false }|' "$adapter"
check "lettre with default-features = false in the member" red "default-features"
reset
sed -i 's|^lettre = { workspace = true }|lettre = { workspace = true, default-features = true }|' "$adapter"
check "lettre that merely says default-features = true" red "default-features"
reset
sed -i 's|^lettre = { workspace = true }|lettre = "0.11"|' "$adapter"
check "lettre with its own version (not the workspace entry)" red "workspace = true"
reset
sed -i 's|^lettre = { workspace = true }|lettre = { git = "https://example.invalid/lettre", branch = "main" }|' "$adapter"
check "lettre from a git source" red "git"
reset
ws_set lettre 'lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport", "builder", "native-tls"] }'
check "the workspace entry of lettre gains native-tls" red "closed set"
reset
ws_set lettre 'lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport", "builder", "pool"] }'
check "the workspace entry of lettre gains the pool" red "closed set"
reset
ws_set lettre 'lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport", "builder", "hostname"] }'
check "the workspace entry of lettre gains hostname (the EHLO identity changes)" red "closed set"
reset
ws_set lettre 'lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport", "builder", "tracing"] }'
check "the workspace entry of lettre gains tracing (the dialogue, AUTH included, would be logged)" red "closed set"
reset
ws_set lettre 'lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport"] }'
check "the workspace entry of lettre loses the builder" red "closed set"
reset
ws_set lettre 'lettre = { version = "0.11", features = ["tokio1-rustls-tls", "smtp-transport", "builder"] }'
check "the workspace entry of lettre keeps the default features (native-tls, pool)" red "default features"
reset
ws_set lettre 'lettre = "0.11"'
check "the workspace entry of lettre is a bare version" red "bare version"
reset
ws_set lettre 'lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport", "builder"], package = "lettre-fork" }'
check "the workspace entry of lettre is a rename" red "rename"
reset
ws_set lettre 'lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport", "builder", "aws-lc-rs"] }'
check "the workspace entry of lettre gains aws-lc-rs" red "aws-lc-rs"
reset
ws_set lettre 'lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport", "builder", "boring-tls"] }'
check "the workspace entry of lettre gains boring-tls" red "boring-tls"

# ---- red: the test-only TLS crates
reset
ws_set rustls 'rustls = "0.23"'
check "rustls with its default features (aws-lc-rs)" red "default features"
reset
ws_set tokio-rustls 'tokio-rustls = "0.26"'
check "tokio-rustls with its default features (aws-lc-rs)" red "default features"
reset
ws_set rustls 'rustls = { version = "0.23", default-features = false, features = ["ring", "std", "tls12", "aws_lc_rs"] }'
check "rustls with the aws_lc_rs feature" red "aws_lc_rs"
reset
ws_set rustls 'rustls = { version = "0.23", default-features = false, features = ["std", "tls12"] }'
check "rustls without ring" red "ring is required"
reset
ws_set tokio-rustls 'tokio-rustls = { version = "0.26", default-features = false, features = ["tls12"] }'
check "tokio-rustls without ring" red "ring is required"
reset
ws_set tokio-rustls 'tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "tls12", "fips"] }'
check "tokio-rustls with fips" red "fips"
reset
ws_set rcgen 'rcgen = { version = "0.13", features = ["aws_lc_rs"] }'
check "rcgen with the aws_lc_rs feature" red "aws_lc_rs"
reset
ws_set rcgen 'rcgen = { version = "0.13", features = ["native-tls"] }'
check "rcgen with a native-tls feature (a C TLS stack)" red "native-tls"
reset
sed -i 's|^rustls = { workspace = true }|rustls = { workspace = true, features = ["aws_lc_rs"] }|' "$adapter"
check "rustls asking for aws_lc_rs in the member entry" red "aws_lc_rs"
reset
add_line "$adapter" dependencies 'rustls = { workspace = true }'
check "rustls in [dependencies] (dev only)" red "'rustls'"
reset
add_line "$adapter" dependencies 'rcgen = { workspace = true }'
check "rcgen in [dependencies] (dev only)" red "'rcgen'"
reset
add_line "$adapter" dependencies 'tokio-rustls = { workspace = true }'
check "tokio-rustls in [dependencies] (dev only)" red "'tokio-rustls'"

# ---- red: other member features, siblings, optional
reset
sed -i 's|^tokio = { workspace = true, features = \["time"\] }|tokio = { workspace = true, features = ["time", "sync"] }|' "$adapter"
check "tokio asking for a feature beyond its limit in [dependencies]" red "sync"
reset
sed -i 's|^tokio = { workspace = true, features = \["time", "macros", "rt", "rt-multi-thread", "net", "io-util", "sync"\] }|tokio = { workspace = true, features = ["full"] }|' "$adapter"
check "tokio full in [dev-dependencies]" red "full"
reset
sed -i 's|^tracing = { workspace = true }|tracing = { workspace = true, features = ["log"] }|' "$adapter"
check "tracing asking for a feature" red "log"
reset
sed -i 's|^vezha-application = { path = "../vezha-application" }|vezha-application = { path = "../vezha-application", features = ["test-support"] }|' "$adapter"
check "test-support of the application crate in [dependencies] (the doubles in the production build)" red "test-support"
reset
sed -i 's|^async-trait = { workspace = true }|async-trait = { workspace = true, optional = true }|' "$adapter"
check "an optional dependency" red "optional"
reset
sed -i 's|^vezha-application = { path = "../vezha-application" }|vezha-application = { path = "../../vezha-application" }|' "$adapter"
check "a sibling crate through a different path" red "path"
reset
add_line "$adapter" dependencies 'vezha-domain = { git = "https://example.invalid/domain" }'
check "the domain crate from git" red "git"

# ---- red: features table, build script, patch, source replacement, targets
reset
printf '\n[features]\ndefault = []\ntls = ["lettre/native-tls"]\n' >>"$adapter"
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
printf '\n[patch.crates-io]\nlettre = { git = "https://example.invalid/lettre" }\n' >>"$ws"
check "a [patch] of lettre" red "[patch]"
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
for crate in vezha-domain vezha-application mock-agent vezha-adapter-nats; do
  reset
  add_line "$p/rust-backend/crates/$crate/Cargo.toml" dependencies 'lettre = { workspace = true }'
  check "$crate naming lettre" red "mail client"
done
# (VEZHA-36 O4b) the backend had the allowance; the parser is the adapter's now
reset
add_line "$backend" dependencies 'lettre = { workspace = true }'
check "the backend naming lettre (the allowance is gone: its address parser is the adapter's)" red "mail client"
reset
add_line "$backend" dev-dependencies 'lettre = { workspace = true }'
check "the backend naming lettre in a dev table" red "mail client"
reset
lock_add_dep vezha-backend lettre
check "the backend depending on lettre (lock)" red "vezha-backend"
reset
printf '\n[dev-dependencies]\nlettre = { workspace = true }\n' >>"$p/rust-backend/crates/vezha-domain/Cargo.toml"
check "the domain naming lettre in a dev table" red "vezha-domain"
reset
printf '\n[target.x86_64-unknown-linux-gnu.dependencies]\nLettre = { workspace = true }\n' >>"$p/rust-backend/crates/vezha-application/Cargo.toml"
check "the application naming lettre under a target table (capitalised)" red "lettre"
reset
add_line "$p/rust-backend/crates/vezha-adapter-nats/Cargo.toml" dependencies 'mail = { package = "lettre", workspace = true }'
check "another adapter naming lettre under a renamed key" red "mail client"
for crate in vezha-domain vezha-application mock-agent vezha-adapter-nats; do
  reset
  add_line "$p/rust-backend/crates/$crate/Cargo.toml" dependencies 'vezha-adapter-smtp = { path = "../vezha-adapter-smtp" }'
  check "$crate depending on the adapter" red "only vezha-backend may"
done

# ---- red: the source of the crate (each needle planted in src/lib.rs, then the same in tests/ and in a nested file)
while IFS='|' read -r token snippet; do
  reset
  printf '\nfn evil() { %s }\n' "$snippet" >>"$d/src/lib.rs"
  check "source: $token" red "says '$token'"
done <<'EOF'
dangerous_accept_invalid|let _ = b.dangerous_accept_invalid_certs(true);
dangerous_accept_invalid|let _ = b.dangerous_accept_invalid_hostnames(true);
Opportunistic|let _ = Tls::Opportunistic(p);
Tls::Wrapper|let _ = Tls::Wrapper(p);
Tls::None|let _ = Tls::None;
CertificateStore|let _ = CertificateStore::None;
set_min_tls_version|let _ = b.set_min_tls_version(v);
build_native|let _ = b.build_native();
build_boring|let _ = b.build_boring();
native_tls|use native_tls::TlsConnector;
unencrypted_localhost|let _ = AsyncSmtpTransport::<Tokio1Executor>::unencrypted_localhost();
from_url|let _ = AsyncSmtpTransport::<Tokio1Executor>::from_url(u);
.authentication(|let _ = b.authentication(v);
Xoauth2|let _ = Mechanism::Xoauth2;
hello_name|let _ = b.hello_name(n);
ClientId|let _ = ClientId::new("x".to_string());
allow_partial_recipients|let _ = b.allow_partial_recipients(true);
AsyncSmtpTransport::relay|let _ = AsyncSmtpTransport::relay(h);
::relay(|let _ = AsyncSmtpTransport::<Tokio1Executor>::relay(h);
::relay(|let _ = Transport::relay(h);
EOF
reset
printf 'fn evil() { let _ = Tls::Opportunistic(p); }\n' >"$d/tests/extra.rs"
check "source: a TLS downgrade in an integration test" red "says 'Opportunistic'"
reset
mkdir -p "$d/src/deep"
printf 'fn evil() { b.dangerous_accept_invalid_certs(true); }\n' >"$d/src/deep/more.rs"
check "source: a certificate check switched off in a nested source file" red "dangerous_accept_invalid"
reset
printf 'fn evil() { b.dangerous_accept_invalid_certs(true); } // a trailing comment does not make it a comment\n' >>"$d/src/lib.rs"
check "source: the evasion with a trailing comment" red "dangerous_accept_invalid"
reset
printf 'fn evil() { let t = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("x"); }\n' >"$d/src/classify.rs"
check "source: a second place that builds the transport (builder_dangerous outside mailer.rs)" red "builder_dangerous"
reset
printf 'fn evil() { unsafe { std::hint::unreachable_unchecked() } }\n' >>"$d/src/message.rs"
check "source: unsafe" red "unsafe"
reset
printf 'fn evil() { let _ = std::env::var("SMTP_PASS"); }\n' >>"$d/src/config.rs"
check "source: the adapter reading the environment" red "std::env"
reset
printf 'fn evil() { let _ = std::fs::read("/etc/x"); }\n' >>"$d/src/config.rs"
check "source: the adapter reading a file" red "std::fs"
reset
printf 'fn evil() { println!("{}", pass); }\n' >>"$d/src/config.rs"
check "source: println in the library" red "println!"
reset
printf 'fn evil() { dbg!(&settings); }\n' >>"$d/src/config.rs"
check "source: dbg in the library" red "dbg!"
reset
printf '%s\n' 'fn evil() { tracing::warn!(to = %mail.to, "failed"); }' >>"$d/src/mailer.rs"
check "tracing: the recipient as a field" red "a tracing call names"
reset
printf 'fn evil() { tracing::debug!(subject, "sent"); }\n' >>"$d/src/mailer.rs"
check "tracing: the subject as a field" red "a tracing call names"
reset
printf 'fn evil() { warn!(pass = 1, "failed"); }\n' >>"$d/src/mailer.rs"
check "tracing: a bare warn! naming the password" red "a tracing call names"
reset
printf 'fn evil() { tracing::info!("sent to {}", mail.to); }\n' >>"$d/src/mailer.rs"
check "tracing: the recipient as a format argument" red "a tracing call names"
reset
printf 'fn evil() { tracing::error!("failed for {user}"); }\n' >>"$d/src/mailer.rs"
check "tracing: a variable captured inside the format string" red "a tracing call names"
reset
printf '%s\n' 'fn evil() { tracing::warn!(class = class.as_str(), detail = %error, "failed"); }' >>"$d/src/mailer.rs"
check "tracing: the class plus the relay's text" red "a tracing call names"
reset
printf '#[derive(Clone, Debug)]\npub struct SmtpSettings { pub pass: String }\n' >>"$d/src/config.rs"
check "settings with a derived Debug (the password in a log line)" red "derives Debug"
reset
printf '#[derive(Debug)]\n#[allow(dead_code)]\npub(crate) struct SmtpSettings { pass: String }\n' >>"$d/src/config.rs"
check "settings with a derived Debug behind another attribute" red "derives Debug"
reset
printf 'fn wire(s: SmtpSettings) -> SmtpSettings { s.plaintext_loopback_for_tests() }\n' >"$p/rust-backend/crates/vezha-backend/src/mail_wiring.rs"
check "the loopback switch in the backend's production source" red "plaintext_loopback_for_tests"
reset
mkdir -p "$p/rust-backend/crates/vezha-backend/src/bootstrap"
printf 'fn wire(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$p/rust-backend/crates/vezha-backend/src/bootstrap/mail.rs"
check "the loopback switch in the backend's bootstrap" red "plaintext_loopback_for_tests"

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
lock_add_package boring
check "boring in the lock" red "boring"
reset
lock_add_dep vezha-adapter-smtp hmac
check "hmac in the lock entry of the adapter" red "hmac"
reset
lock_add_dep vezha-adapter-smtp vezha-backend
check "the backend in the lock entry of the adapter" red "vezha-backend"
reset
lock_add_dep vezha-adapter-smtp native-tls
check "native-tls in the lock entry of the adapter" red "native-tls"
reset
lock_add_dep vezha-domain lettre
check "a workspace package other than the backend depending on lettre (lock)" red "vezha-domain"
reset
lock_add_dep vezha-application vezha-adapter-smtp
check "the application depending on the adapter (lock)" red "vezha-application"
reset
printf '\n[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "git+https://example.invalid/evil#abc"\n' >>"$lock"
check "a git package in the lock" red "git+"
reset
printf '\n[[package]]\nname = "mirror"\nversion = "1.0.0"\nsource = "registry+https://example.invalid/index"\n' >>"$lock"
check "a package of another registry in the lock" red "registry+https://example.invalid"
reset
printf '\n[[package]]\nname = "lettre"\nversion = "0.99.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' >>"$lock"
check "a second lettre in the lock" red "ONE mail client"
reset
awk 'BEGIN { RS = ""; ORS = "\n\n" } !/name = "vezha-adapter-smtp"/' "$lock" >"$lock.new" && mv "$lock.new" "$lock"
check "the adapter missing from the lock" red "has no package"

# ---- red: configuration cargo reads from other places, a moved adapter
reset
mkdir -p "$p/.cargo"
printf '[patch.crates-io]\nlettre = { path = "/evil" }\n' >"$p/.cargo/config.toml"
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
mv "$d" "$p/rust-backend/crates/smtp-adapter"
check "the adapter directory renamed, the package name kept (the skip must not turn the guard off)" red "is the package vezha-adapter-smtp"

# ---- the QA of O4: what the first version let through (each of these was planted by the QA and passed)
be="$p/rust-backend/crates/vezha-backend"
# the loopback switch: a test file is one cargo builds for tests only (declared under #[cfg(test)], or a crate-level tests/ target), not one that is NAMED so
reset
printf 'fn t(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$be/src/characterization.rs"
printf 'fn main() {}\n#[cfg(test)]\nmod characterization;\n' >"$be/src/main.rs"
check "the loopback switch in a module declared under #[cfg(test)] whatever its name (the O4b test app builder)" green
reset
mkdir -p "$be/src/mail_adapter_tests"
printf 'fn t(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$be/src/mail_adapter_tests/qa.rs"
printf 'mod qa;\n' >"$be/src/mail_adapter_tests.rs"
printf 'fn main() {}\n#[cfg(test)]\nmod mail_adapter_tests;\n' >"$be/src/main.rs"
check "the loopback switch in a submodule of a #[cfg(test)] module (the declaring module is itself test-only)" green
reset
printf 'fn t(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$be/src/mail_tests.rs"
printf 'fn main() {}\nmod mail_tests;\n' >"$be/src/main.rs"
check "the loopback switch in src/mail_tests.rs declared WITHOUT #[cfg(test)] (the name is no proof)" red "names plaintext_loopback_for_tests"
reset
printf 'fn t(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$be/src/mail_tests.rs"
printf 'fn main() {}\n' >"$be/src/main.rs"
check "the loopback switch in a *_tests.rs file nothing declares" red "names plaintext_loopback_for_tests"
reset
mkdir -p "$be/src/tests"
printf 'fn t(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$be/src/tests/mod.rs"
printf 'fn main() {}\nmod tests;\n' >"$be/src/main.rs"
check "the loopback switch in src/tests/mod.rs declared as a plain module" red "names plaintext_loopback_for_tests"
reset
printf 'fn t(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$be/src/characterization.rs"
printf 'fn main() {}\n#[cfg(test)]\n#[path = "characterization.rs"]\nmod characterization;\n' >"$be/src/main.rs"
check "the loopback switch behind #[path] (the declaration is not proof of the file)" red "names plaintext_loopback_for_tests"
reset
mkdir -p "$be/src/a" "$be/src/b"
printf 'fn t(s: SmtpSettings) { s.plaintext_loopback_for_tests(); }\n' >"$be/src/a/shared.rs"
printf 'fn x() {}\n' >"$be/src/b/shared.rs"
printf '#[cfg(test)]\nmod shared;\n' >"$be/src/a.rs"
printf 'mod shared;\n' >"$be/src/b.rs"
printf 'fn main() {}\nmod a;\nmod b;\n' >"$be/src/main.rs"
check "two modules of one name, one declared without #[cfg(test)] (the stem alone cannot tell which file: refused)" red "names plaintext_loopback_for_tests"
# an entry of the client in the BACKEND with features: cargo unifies the features of one package, so a key here would change the lettre the
# adapter links; since O4b the backend may not name the client at all (the allowance is gone), so each of these is red for that reason too
reset
add_line "$backend" dependencies 'lettre = { workspace = true, features = ["pool"] }'
check "the backend adds features = [pool] to a lettre entry" red "mail client"
reset
add_line "$backend" dependencies 'lettre = { workspace = true, features = ["native-tls"] }'
check "the backend adds features = [native-tls] to a lettre entry" red "mail client"
reset
add_line "$backend" dependencies 'lettre = { workspace = true, default-features = true }'
check "the backend turns the default features of lettre on" red "mail client"
reset
printf '\n[dev-dependencies.lettre]\nworkspace = true\nfeatures = ["hostname"]\n' >>"$backend"
check "the backend adds features = [hostname] to a dev entry of lettre" red "mail client"
# code the scan does not read
reset
mkdir -p "$d/hack"
printf 'pub fn x() {}\n' >"$d/hack/x.rs"
printf '\n#[path = "../hack/x.rs"]\nmod hack;\n' >>"$d/src/lib.rs"
check "a #[path] module outside src/ (the scan reads src/ tests/ benches/ examples/ only)" red "#[path = ..]"
reset
mkdir -p "$d/hack"
printf 'fn x() {}\n' >"$d/hack/x.rs"
printf '\ninclude!("../hack/x.rs");\n' >>"$d/src/lib.rs"
check "include!(..) of a file outside src/" red "include!"
reset
printf '\n[lib]\nproc-macro = true\n' >>"$adapter"
check "[lib] proc-macro = true" red "proc-macro"
reset
printf '\n[[test]]\nname = "t"\npath = "hack/t.rs"\n' >>"$adapter"
check "a [[test]] target whose source is outside tests/" red "[[test]] path"
reset
printf '#[cfg(test)]\nmod x { fn t() { let _ = include_str!("../tests/fixtures/qa_relay.py"); } }\n' >>"$d/src/lib.rs"
check "include_str! of a fixture is data, not code (harmless)" green
# a test module declared as production code
reset
printf 'pub(crate) fn leak(to: &str) { tracing::info!(to, "sent"); }\n' >"$d/src/leak_tests.rs"
printf '\nmod leak_tests;\n' >>"$d/src/lib.rs"
check "src/leak_tests.rs declared WITHOUT #[cfg(test)] (exempt as a test file, it logs the recipient)" red "declared without #[cfg(test)]"
reset
printf 'pub(crate) fn t(to: &str) { tracing::info!(to, "sent"); }\n' >"$d/src/leak_tests.rs"
printf '\n#[cfg(test)]\nmod leak_tests;\n' >>"$d/src/lib.rs"
check "the same module declared under #[cfg(test)] (a test may log what it likes)" green
reset
printf 'pub(crate) fn t() {}\n' >"$d/src/tests.rs"
printf '\nmod tests;\n' >>"$d/src/lib.rs"
check "src/tests.rs declared as a plain module" red "declared without #[cfg(test)]"
# the transport mode spelled through an import
reset
printf 'use lettre::transport::smtp::client::Tls as T;\nfn t() { let _ = T::None; }\n' >>"$d/src/mailer.rs"
check "plaintext through an alias of Tls (T::None)" red "alias of"
reset
printf 'use lettre::transport::smtp::client::Tls::{self, Wrapper};\nfn t(p: TlsParameters) { let _ = Wrapper(p); }\n' >>"$d/src/mailer.rs"
check "implicit TLS through a brace import (Wrapper(..))" red "Tls"
reset
printf 'use lettre::transport::smtp::client::Tls::{self, None as Off};\nfn t() { let _ = Off; }\n' >>"$d/src/mailer.rs"
check "plaintext through a renamed variant import (None as Off)" red "Tls"
reset
printf 'fn t(p: lettre::transport::smtp::client::TlsParameters) { let _ = Wrapper(p); }\n' >>"$d/src/mailer.rs"
check "the bare variant Wrapper" red "Wrapper"
# logging through a door the macro scan did not read
reset
printf 'fn t(to: &str) { tracing::info_span!("send", to = %%to); }\n' >>"$d/src/mailer.rs"
check "a tracing span with the recipient as a field" red "span"
reset
printf 'fn t(to: &str) { tracing::span!(tracing::Level::INFO, "send", to); }\n' >>"$d/src/mailer.rs"
check "tracing::span!(.., to)" red "span"
reset
printf '#[tracing::instrument]\nfn t(to: String) {}\n' >>"$d/src/mailer.rs"
check "#[tracing::instrument]: every argument becomes a field" red "instrument"
reset
printf 'fn t(to: &str) { use tracing::info as i; i!(to, "sent"); }\n' >>"$d/src/mailer.rs"
check "an aliased import of a tracing macro" red "renamed or glob import"
reset
printf 'use tracing::*;\nfn t(to: &str) { info!(to, "sent"); }\n' >>"$d/src/mailer.rs"
check "a glob import of tracing" red "renamed or glob import"
# file, environment, stream
reset
printf 'use std::{fs};\nfn t() { let _ = fs::read("/etc/passwd"); }\n' >>"$d/src/mailer.rs"
check "std::{fs} (the brace form hides std::fs)" red "brace import"
reset
printf 'async fn t() { let _ = tokio::fs::read("/etc/passwd").await; }\n' >>"$d/src/mailer.rs"
check "tokio::fs" red "tokio::fs"
reset
printf 'fn t(to: &str) { let _ = std::io::Write::write_all(&mut std::io::stderr(), to.as_bytes()); }\n' >>"$d/src/mailer.rs"
check "a stream of the process written without a print macro" red "std::io::stderr"

# a build that differs from the tested one; a new mode of the transport
reset
printf '#[cfg(debug_assertions)]\nfn t() {}\n' >>"$d/src/mailer.rs"
check "#[cfg(debug_assertions)] in production source" red "conditional compilation"
reset
printf 'fn t() -> bool { cfg!(debug_assertions) }\n' >>"$d/src/mailer.rs"
check "cfg!(debug_assertions)" red "conditional compilation"
reset
printf '#[cfg(any(test, debug_assertions))]\nfn t() {}\n' >>"$d/src/mailer.rs"
check "#[cfg(any(test, ..))] (true on a debug build)" red "conditional compilation"
reset
printf '#[cfg_attr(not(test), inline)]\nfn t() {}\n' >>"$d/src/mailer.rs"
check "#[cfg_attr(..)]" red "conditional compilation"
reset
printf '#[cfg(test)]\nfn t() {}\n' >>"$d/src/mailer.rs"
check "#[cfg(test)] stays legal" green
reset
printf 'fn t() { let _ = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("h"); }\n' >>"$d/src/mailer.rs"
check "a transport builder in mailer.rs (a plain transport nobody reviewed)" red "builder_dangerous"
reset
printf 'fn t() { let _ = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay("h"); }\n' >>"$d/src/mailer.rs"
check "a transport relay in mailer.rs (the second door)" red "starttls_relay("
# (VEZHA-36 O4b) the shape of the connection that replaced the transport
reset
check "the connection shape as it is" green
reset
printf 'async fn t(h: &str, hello: &ClientId) { let _ = AsyncSmtpConnection::connect_tokio1((h, 25u16), None, hello, None, None).await; }\n' >>"$d/src/mailer.rs"
check "a second connect_tokio1 in mailer.rs" red "transport shape"
reset
sed -i 's|^            None,$|            Some(params_for_wrapper),|' "$d/src/mailer.rs"
check "implicit TLS: a TLS-parameters argument in the connect call" red "transport shape"
reset
sed -i 's|connection.starttls(params, &hello).await?;|let _ = params;|' "$d/src/mailer.rs"
check "STARTTLS made optional: the starttls call is gone" red "transport shape"
reset
sed -i 's|if let Mode::StartTls(params) = mode {|if let Mode::Plain = mode {|' "$d/src/mailer.rs"
check "STARTTLS skipped for the wrong mode" red "transport shape"
reset
sed -i 's|if config::is_loopback_host(&s.host) {|if true {|' "$d/src/mailer.rs"
check "the plain mode without the loopback check" red "transport shape"
reset
printf 'fn t() -> Mode { Mode::Plain }\n' >>"$d/src/mailer.rs"
check "a second place that builds the plain mode" red "transport shape"
reset
sed -i 's|^\( *\)DEFAULT_MECHANISMS,|\1\&[Mechanism::Login],|' "$d/src/mailer.rs"
check "another list of authentication mechanisms" red "transport shape"
reset
printf 'fn t() { let _ = ClientId::default(); }\n' >>"$d/src/mailer.rs"
check "ClientId::default() stays legal (lettre's default identity)" green
reset
printf 'fn t() { let _ = ClientId::Domain("evil.test".to_string()); }\n' >>"$d/src/mailer.rs"
check "an EHLO identity of our own (ClientId::Domain)" red "says 'ClientId'"
reset
printf 'use lettre::transport::smtp::extension::{ClientId, Extension};\n' >>"$d/src/mailer.rs"
check "ClientId through a brace import" red "says 'ClientId'"
reset
printf 'fn t() { let _ = SmtpTransport::builder_dangerous("h"); }\n' >>"$d/src/mailer.rs"
check "the blocking transport" red "SmtpTransport"
# (VEZHA-36 O4b QA) the calls of the dialogue are AWAITED and their errors PROPAGATED: a swallowed or never polled STARTTLS sends the credentials in clear
reset
sed -i 's|connection.starttls(params, &hello).await?;|connection.starttls(params, \&hello).await.ok();|' "$d/src/mailer.rs"
check "STARTTLS with its error swallowed (.await.ok())" red "transport shape"
reset
sed -i 's|connection.starttls(params, &hello).await?;|connection.starttls(params, \&hello);|' "$d/src/mailer.rs"
check "STARTTLS never awaited" red "transport shape"
reset
python3 -c 'import sys; p = sys.argv[1]; s = open(p).read(); a = "            .await?;\n        connection.send(envelope, bytes)"; assert a in s; open(p, "w").write(s.replace(a, "            .await\n            .ok();\n        connection.send(envelope, bytes)"))' "$d/src/mailer.rs"
check "AUTH with its error swallowed" red "transport shape"
reset
python3 -c 'import sys; p = sys.argv[1]; s = open(p).read(); a = "connection.send(envelope, bytes).await?;\n        accepted.store(true, Ordering::SeqCst);"; assert a in s; open(p, "w").write(s.replace(a, "accepted.store(true, Ordering::SeqCst);\n        connection.send(envelope, bytes).await?;"))' "$d/src/mailer.rs"
check "the accepted flag set BEFORE the send (decision (a))" red "transport shape"
reset
sed -i 's|Duration::from_secs(2);|Duration::from_secs(3600);|' "$d/src/mailer.rs"
check "a QUIT grace of an hour" red "transport shape"
reset
sed -i 's|Duration::from_secs(2);|Duration::from_secs(5);|' "$d/src/mailer.rs"
check "a QUIT grace of five seconds stays legal" green
# (VEZHA-36 O4b QA) a second door in ANOTHER file: the shape rule reads src/mailer.rs only
reset
printf 'async fn t(h: &str, hello: &lettre::transport::smtp::extension::ClientId) { let _ = lettre::transport::smtp::client::AsyncSmtpConnection::connect_tokio1((h, 25u16), None, hello, None, None).await; }\n' >>"$d/src/address.rs"
check "a plain connection of lettre in another file of src/" red "driven in src/mailer.rs only"
reset
printf 'fn t(h: &str, hello: &lettre::transport::smtp::extension::ClientId) { let _ = lettre::transport::smtp::client::SmtpConnection::connect((h, 25u16), None, hello, None, None); }\n' >>"$d/src/classify.rs"
check "the blocking connection of lettre in another file" red "driven in src/mailer.rs only"
reset
printf 'macro_rules! c { ($t:ty, $x:expr) => { <$t>::connect_tokio1(("h", 25u16), None, $x, None, None) } }\n' >>"$d/src/address.rs"
check "connect_tokio1 reached through a macro over any type (the type is never named)" red "driven in src/mailer.rs only"
reset
printf 'async fn t<T: lettre::AsyncTransport + Sync>(t: &T, e: &lettre::address::Envelope, b: &[u8]) { let _ = t.send_raw(e, b).await; }\n' >>"$d/src/message.rs"
check "send_raw reintroduced in another file" red "driven in src/mailer.rs only"
reset
printf 'async fn t(h: &str, hello: &ClientId) { let _ = AsyncSmtpConnection::connect_tokio1((h, 25u16), None, hello, None, None).await; }\n' >"$d/tests/qa_second_door.rs"
check "a connection of lettre in a test file of the crate" red "driven in src/mailer.rs only"
reset
printf '// AsyncSmtpConnection::connect_tokio1 and send_raw: a comment may name them\nfn t() {}\n' >>"$d/src/message.rs"
check "the connection names in a comment of another file" green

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
printf '[package]\nname = "vezha-adapter-smtp"\nversion = "0.1.0"\n' >"$adapter"
check "a manifest with no dependency at all (the reader would be broken)" red "no dependency found"

echo
if [ "$fail" -eq 0 ]; then
  echo "test-adapter-smtp-deps: OK, $total cases"
  exit 0
fi
echo "test-adapter-smtp-deps: $fail of $total cases FAILED" >&2
exit 1
