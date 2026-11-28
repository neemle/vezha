#!/usr/bin/env bash
# The dependency rule of the domain crate (VEZHA-34 D1; rulebook 201.1; layer `domain` of ci/arch/architecture.toml).
#
#   check-domain-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-domain may depend on `time`, `uuid` and `serde` and, behind the optional feature `postgres`
# (recorded exception E1: the ToSql / FromSql impls of Timestamp / Day must sit beside the types, orphan rule), on
# `postgres-types` and `bytes`; on NOTHING else (no tokio*, axum, tonic, tokio_postgres, sea-orm, sqlx, async-nats,
# redis, reqwest, lettre, anyhow). The arch gate's forbid list names the crates it knows; this is the closed list.
#
# Default mode (no cargo needed; check-ci-guards.sh runs it in every Rust job, setup-rust.sh runs that):
#   1. every dependency in a [dependencies] / [build-dependencies] / [target.*.dependencies] table of the manifest
#      is on the allowed list (a `package = ".."` rename is refused: it would hide the real name), and the two E1
#      crates are `optional = true`;
#   2. the feature `default` does not turn `postgres` (or anything else) on;
#   3. the entry of vezha-domain in rust-backend/Cargo.lock lists no dependency outside the allowed list;
#   4. the production source (not `*_tests.rs`, no comment line) has no clock read (`now_utc`, `SystemTime`, `Instant::now`,
#      `UNIX_EPOCH`), no `async fn` / `.await`, and names no tokio, anyhow, std::env / fs / net / process / thread.
# --cargo-tree (needs cargo and the locked dependency graph; for a local proof): the DIRECT dependencies reported by
#   `cargo tree -p vezha-domain -e normal --prefix none --depth 1 --locked` are the allowed ones, once without and once with
#   `--features postgres`, and the first run has no `postgres-types` / `bytes` (E1 is off by default).
# A tree that has no crates/vezha-domain (the partial copies the self-tests of the other guards run on) is skipped.
# Exit status: 0 ok or skipped, 1 a violation, 2 the script cannot do its job.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

mode=static
case "${1:-}" in
  "") ;;
  --cargo-tree) mode=cargo-tree ;;
  *) echo "usage: $0 [--cargo-tree]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "usage: $0 [--cargo-tree]" >&2; exit 2; }

root=${DOMAIN_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-domain/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"

if [ ! -f "$manifest" ]; then
  echo "check-domain-deps: SKIPPED (no rust-backend/crates/vezha-domain in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-domain-deps: $lock is missing" >&2; exit 2; }

allowed="time uuid serde postgres-types bytes"
e1="postgres-types bytes"
status=0
violation() {
  echo "check-domain-deps FAIL: $*" >&2
  status=1
}
is_allowed() {
  local name=$1 a
  for a in $allowed; do [ "$a" = "$name" ] && return 0; done
  return 1
}

if [ "$mode" = static ]; then
  # 1. the manifest: "<name> <optional 0|1> <renamed 0|1>" per dependency of a normal or build table
  deps=$(awk '
    { sub(/\r$/, "") }
    /^[[:space:]]*\[/ {
      h = $0; gsub(/[[:space:]]/, "", h)
      intable = 0; named = ""
      if (h ~ /^\[(target\.[^]]*\.)?(build-)?dependencies\]$/ || h ~ /^\[(target\.[^]]*\.)?(build_)?dependencies\]$/) { intable = 1 }
      else if (match(h, /^\[(target\.[^]]*\.)?(build-)?dependencies\.[A-Za-z0-9_-]+\]$/)) {
        n = h; sub(/^.*dependencies\./, "", n); sub(/\]$/, "", n); named = n; intable = 2
        print n, 0, 0
      }
      next
    }
    intable == 1 && /^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*(\.[a-z]+)?[[:space:]]*=/ {
      line = $0; name = line; sub(/^[[:space:]]*/, "", name); sub(/[[:space:]]*(\.[a-z]+)?[[:space:]]*=.*$/, "", name)
      opt = (line ~ /optional[[:space:]]*=[[:space:]]*true/) ? 1 : 0
      ren = (line ~ /package[[:space:]]*=/) ? 1 : 0
      print name, opt, ren
    }
    intable == 2 && /optional[[:space:]]*=[[:space:]]*true/ { print named, 1, 0 }
    intable == 2 && /package[[:space:]]*=/ { print named, 0, 1 }
  ' "$manifest")
  [ -n "$deps" ] || violation "no dependency found in $manifest: the manifest reader is broken, not the crate"
  while read -r name opt ren; do
    [ -n "$name" ] || continue
    if [ "$ren" = 1 ]; then
      violation "$manifest renames a dependency (package = \"..\" on $name): the real name would be hidden from this check"
      continue
    fi
    if ! is_allowed "$name"; then
      violation "vezha-domain depends on '$name' (allowed: $allowed; E1 = $e1 behind the optional feature postgres)"
    fi
  done <<<"$deps"
  for name in $e1; do
    # optional on EVERY line that names it (the table form can repeat the name: a non-optional one is a violation)
    if grep -qE "^[[:space:]]*$name[[:space:]]*(\.[a-z]+)?[[:space:]]*=" "$manifest" || grep -qE "^\[(target\.[^]]*\.)?(build-)?dependencies\.$name\]" "$manifest"; then
      if ! grep -E "^[[:space:]]*$name[[:space:]]*(\.[a-z]+)?[[:space:]]*=" "$manifest" | grep -q "optional[[:space:]]*=[[:space:]]*true"; then
        violation "'$name' (exception E1) must be \`optional = true\` in $manifest"
      fi
    fi
  done
  # 2. the default feature set
  if awk '
    { sub(/\r$/, "") }
    /^\[features\]/ { f = 1; next }
    /^\[/ { f = 0 }
    f && /^[[:space:]]*default[[:space:]]*=/ { if ($0 !~ /=[[:space:]]*\[[[:space:]]*\]/) bad = 1 }
    END { exit bad ? 0 : 1 }
  ' "$manifest"; then
    violation "the feature 'default' of vezha-domain is not empty: exception E1 (postgres) and test-support are opt-in"
  fi
  # 3. the lock: the dependency list of the vezha-domain package
  lockdeps=$(awk '
    { sub(/\r$/, "") }
    /^\[\[package\]\]/ { inpkg = 0; indeps = 0; next }
    /^name = "vezha-domain"$/ { inpkg = 1; found = 1; next }
    inpkg && /^dependencies = \[/ { indeps = 1; next }
    inpkg && indeps && /^\]/ { indeps = 0; next }
    inpkg && indeps { n = $0; gsub(/^[[:space:]]*"/, "", n); sub(/[ "].*$/, "", n); print n }
    END { if (!found) print "@NOPACKAGE" }
  ' "$lock")
  if [ "$lockdeps" = "@NOPACKAGE" ]; then
    violation "$lock has no package vezha-domain (commit the Cargo.lock that lists it)"
  else
    for name in $lockdeps; do
      is_allowed "$name" || violation "Cargo.lock: vezha-domain depends on '$name' (allowed: $allowed)"
    done
  fi
  # 4. the production source: no clock read, no async, no runtime or process / file / network access (the crates are
  #    refused above; this is the text of the code that the manifest cannot see). Test modules (`*_tests.rs`) and comment
  #    lines are exempt: the domain takes time as an argument (`now: Timestamp`), it never asks for it.
  srcdir="$root/rust-backend/crates/vezha-domain/src"
  if [ -d "$srcdir" ]; then
    hits=$(find "$srcdir" -name '*.rs' ! -name '*_tests.rs' -print0 | sort -z | xargs -0 awk '
      { sub(/\r$/, "") }
      /^[[:space:]]*\/\// { next }
      /now_utc|SystemTime|Instant::now|UNIX_EPOCH|async[[:space:]]+fn|\.await([^A-Za-z0-9_]|$)|tokio|anyhow|std::env|std::fs|std::net|std::process|std::thread/ {
        f = FILENAME; sub(/^.*\/src\//, "src/", f); print f ":" FNR ": " $0
      }' | head -n 5)
    if [ -n "$hits" ]; then
      violation "the domain source reads a clock, awaits or reaches the environment (the domain is pure; time is an argument): $(printf '%s' "$hits" | tr '\n' ';')"
    fi
  fi
  if [ "$status" -eq 0 ]; then
    echo "check-domain-deps: OK: vezha-domain depends on: $(printf '%s ' $lockdeps)(allowed: $allowed); no clock read, async or runtime in its source"
  fi
  exit "$status"
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-domain-deps: cargo is not on PATH" >&2; exit 2; }
direct() {
  # the package names one level below vezha-domain (the root line itself is dropped)
  (cd "$root/rust-backend" && cargo tree -p vezha-domain -e normal --prefix none --depth 1 --locked "$@") | awk 'NR > 1 { print $1 }' | sort -u
}
plain=$(direct)
with=$(direct --features postgres)
for name in $plain $with; do
  is_allowed "$name" || violation "cargo tree: vezha-domain depends on '$name' (allowed: $allowed)"
done
for name in $e1; do
  if printf '%s\n' "$plain" | grep -qx "$name"; then
    violation "cargo tree: '$name' is a dependency without the feature postgres (E1 must be opt-in)"
  fi
done
if [ "$status" -eq 0 ]; then
  echo "check-domain-deps: OK (cargo tree): without features: $(printf '%s ' $plain); with postgres: $(printf '%s ' $with)"
fi
exit "$status"
