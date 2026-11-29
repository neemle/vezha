#!/usr/bin/env bash
# The dependency rule of the domain crate (VEZHA-34 D1; rulebook 201.1; layer `domain` of ci/arch/architecture.toml).
#
#   check-domain-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-domain may depend on `time`, `uuid`, `serde`, `serde_json` and `sha2` (the last two: orchestrator
# decision of 2026-11-28 on VEZHA-34, slice D3a2: the alerting rules are pure computations over JSON and a hash; no I/O, no
# async, no random source; `serde_json` with the feature `alloc` only, `sha2` with no feature, both with default-features =
# false) and, behind the optional feature `postgres`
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
#   4. the production source (not `*_tests.rs`, no comment line) has no clock read (`now_utc`, `now_local`, `SystemTime`,
#      `Instant::now`, `UNIX_EPOCH`), no random source (`new_v4`, `rand::`, `getrandom::`), no `async fn` / async block /
#      `.await`, and names no tokio, anyhow, std::env / fs / net / process / thread (a one-line `std::{..}` group included);
#      (VEZHA-34 D4, decision of 2026-11-28 on VEZHA-34, comment 8b036787) `core::net` is NOT on that list: its `IpAddr`, `Ipv4Addr`,
#      `Ipv6Addr` and `SocketAddr` are plain value types (parse, compare, print; the very types `std::net` re-exports) and the
#      module holds no socket, so the domain may name them as `core::net::..`; `std::net` stays banned by name, because that
#      module also holds `TcpStream`, `UdpSocket` and `TcpListener`, which a text scan cannot tell from a value type in the
#      same `use` line. Spelling a value type as `std::net::IpAddr` is therefore refused: write `core::net::IpAddr` (the same type);
#      every `mod x_tests;` of lib.rs is `#[cfg(test)]` (the `*_tests.rs` exemption is only sound for test-only modules);
#      the manifest has no `path =` / `build =` key and the crate no build.rs (the scan reads src/ only).
#   5. the backend's clock facade (src/datetime.rs, mapped to the domain layer) holds only the four clock functions.
#   6. no crate asks for the feature test-support of vezha-domain outside a [dev-dependencies] table.
#   7. (D3a QA) `uuid` carries no `features` key in the workspace entry of rust-backend/Cargo.toml and, in the domain manifest,
#      the one feature `serde` (VEZHA-34 D5: the telemetry payload derives `Deserialize` over `Uuid`; `uuid/serde` brings the
#      serde crates and NO random source: `--cargo-tree` keeps `getrandom` / `rand*` out of the tree on every run): `v4` / `v7` /
#      `rng` bring getrandom (a random source), and Cargo unifies the features of the workspace, so the entry the domain
#      inherits decides. The crates that mint ids ask for `v4` themselves.
#   8. (D3a2) `serde_json` and `sha2` are declared with `default-features = false` in the domain manifest; `serde_json` asks
#      for the feature `alloc` and nothing else (no `std`, `preserve_order`, `float_roundtrip`, `arbitrary_precision`,
#      `raw_value`, `unbounded_depth`: each changes what the parser does or what the crate pulls), `sha2` for none (no `std`,
#      `asm`, `force-soft`, `oid`); and neither workspace entry in rust-backend/Cargo.toml carries a `features` key (Cargo
#      unifies the features of an inherited entry, so the workspace entry would reach the domain).
#   9. (D3a2 QA) the `[features]` table of the domain manifest has no `crate/feature` entry for a crate other than the E1
#      pair (it would switch a feature of serde_json / sha2 / uuid on in the production build, which 7. and 8. do not read);
#      the feature text of 8. is read without a trailing comment, and a `[dev-dependencies.NAME]` table counts like any other.
#  10. (VEZHA-34 D5, QA-D4-02) the source scan of 4. reads each file as ONE text (whole-line `//` comments dropped, the rest joined with
#      single spaces, the spaces around `::` removed), so a path or a `use` group that rustfmt wrapped over several lines is read like
#      the one-line form; `std::{ .. }` groups are read item by item with balanced braces (`std::{collections::{HashMap}, net::X}`).
#      This replaces the "one-line group" wording of 4. Banned in addition: `std::os` and `std::io` (process streams, raw file
#      descriptors, unix sockets), `extern crate`, `std` aliased (`use std as s`, `use ::std as s`, `std::{self as s}`) or globbed
#      (`std::*`, `std::{*}`), the print macros and `dbg!`, `.elapsed(` (reads the clock through an `Instant` it was handed), an
#      alias of `Instant` (`type C = Instant;`, so `C::now()` hides the call), `<Instant>::now`, and block comments (`std::/* */net`).
#      By design NOT banned: `std::time::Instant` and `Duration` as TYPES (`log_gate` takes an `Instant` as an argument; the rule is
#      that the domain never asks for the time). Not seen (a text scan): a macro that builds a path (`concat!`), `include!`, a path
#      through an allowed crate's re-export, a forbidden call through a function pointer received as an argument (which is the point
#      of the seam), and a string that holds `/*` (red by the block-comment rule: write the literal another way).
#  11. (VEZHA-34 D5 QA) the exemption of `*_tests.rs` is read in EVERY scanned file: a `mod x_tests;` (or `mod tests;`) of any file, and a
#      module declared with `#[path = "..._tests.rs"]` under any name, must carry `#[cfg(test)]` among the attributes above it; a
#      `#[path]` with `..` is refused. Still not read: the attributes of a declaration written over several lines, and the other
#      residuals of 10. (strings and trailing `//` comments that merely NAME a banned word are red: a false alarm, not an evasion).
#   scripts/ci/test-domain-deps.sh is the self-test (planted violations on a copy; VEZHA-34 D1 QA).
# --cargo-tree (needs cargo and the locked dependency graph; for a local proof): the DIRECT dependencies reported by
#   `cargo tree -p vezha-domain -e normal --prefix none --depth 1 --locked` are the allowed ones, once without and once with
#   `--features postgres`, and the first run has no `postgres-types` / `bytes` (E1 is off by default). The whole normal tree
#   of the first run (not only depth 1) has no `getrandom` / `rand` / `rand_core` / `rand_chacha` (D3a QA) and no `tokio*` /
#   `mio` / `socket2` (D3a2: with `serde_json` and `sha2` allowed the whole tree is what keeps the runtime out), and the
#   features cargo resolves for `serde_json` are exactly `alloc` and for `sha2` none (`cargo tree -e features`).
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

allowed="time uuid serde serde_json sha2 postgres-types bytes"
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
      h = $0; sub(/[[:space:]]#.*$/, "", h); gsub(/[[:space:]"\047]/, "", h)
      intable = 0; named = ""
      if (h ~ /^\[(target\.[^]]*\.)?(build-)?dependencies\]$/ || h ~ /^\[(target\.[^]]*\.)?(build_)?dependencies\]$/) { intable = 1 }
      else if (match(h, /^\[(target\.[^]]*\.)?(build-)?dependencies\.[A-Za-z0-9_-]+\]$/)) {
        n = h; sub(/^.*dependencies\./, "", n); sub(/\]$/, "", n); named = n; intable = 2
        print n, 0, 0
      }
      next
    }
    intable == 1 && /^[[:space:]]*["\047]?[A-Za-z0-9_-]+["\047]?[[:space:]]*(\.[a-z]+)?[[:space:]]*=/ {
      line = $0; name = line; sub(/^[[:space:]]*/, "", name); sub(/[[:space:]]*(\.[a-z]+)?[[:space:]]*=.*$/, "", name); gsub(/["\047]/, "", name)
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
  # 2b. (VEZHA-34 D1 QA) the manifest names no source path outside src/ (`[lib] path = ".."`, `[[bin]] path`) and no build
  #     script: the text scan of 4. reads src/ only, and a build.rs runs code (environment, processes) at build time
  if grep -qE '^[[:space:]]*(path|build)[[:space:]]*=' "$manifest"; then
    violation "$manifest has a 'path =' or 'build =' key: the crate has no build script and its only source is src/ (the scan of 4. reads nothing else)"
  fi
  if [ -e "$(dirname "$manifest")/build.rs" ]; then
    violation "the domain crate has a build.rs: it would run code at build time, outside the scan of its source"
  fi
  # 2c. (VEZHA-34 D3a QA) the features of `uuid`. The workspace entry has none (the crates that mint or serialise ids ask for
  #     `v4` / `serde` themselves) and the domain manifest asks for none: `v4` pulls getrandom, a random source the domain
  #     must not have, and the source scan of 4. only sees a call spelled `new_v4` (a `Uuid::from_u128(rand..)` or a later
  #     `Builder::from_random_bytes` is not a call it knows). Cargo unifies features across the workspace, so a `v4` added
  #     anywhere in the workspace entry reaches the domain too. Skipped when the tree has no workspace manifest.
  #     (VEZHA-34 D5: the DOMAIN manifest may ask for the feature `serde` and nothing else, read by 2d below with the other two
  #     crates: the telemetry payload derives `Deserialize` over `Uuid`; `uuid/serde` brings the serde crates and no random source,
  #     which `--cargo-tree` proves on every run. This check keeps reading the WORKSPACE entry: no `features` key there at all.)
  uuid_hits=
  if [ -f "$root/rust-backend/Cargo.toml" ]; then
  uuid_hits=$(awk '
    { sub(/\r$/, "") }
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*\[/ {
      h = $0; sub(/[[:space:]]#.*$/, "", h); gsub(/[[:space:]"\047]/, "", h)
      intable = (h ~ /^\[(workspace\.)?dependencies\.uuid\]$/ || h ~ /^\[target\.[^]]*\.dependencies\.uuid\]$/ || h ~ /^\[(build-)?dependencies\.uuid\]$/) ? 1 : 0
      next
    }
    intable && /(^|[^A-Za-z0-9_-])(features)[[:space:]]*=/ { print FILENAME ":" FNR ": " $0 }
    /^[[:space:]]*["\047]?uuid["\047]?[[:space:]]*(\.[a-z-]+)?[[:space:]]*=/ && /(^|[^A-Za-z0-9_-])(features)[[:space:]]*=/ { print FILENAME ":" FNR ": " $0 }
  ' "$root/rust-backend/Cargo.toml" | head -n 5)
  fi
  if [ -n "$uuid_hits" ]; then
    violation "a \`features\` key on uuid in the workspace entry (the domain gets no random source: v4 / v7 / rng are for the crates that mint ids, and the one feature the domain asks for, serde, is in its own manifest): $(printf '%s' "$uuid_hits" | tr '\n' ';')"
  fi
  # 2d. (VEZHA-34 D3a2) the features of `serde_json` and `sha2` (see 8. in the header). The text of one dependency is every
  #     line of its inline entry (continued while a `[` / `{` is open), its dotted keys and its `[dependencies.NAME]` table;
  #     a table of the workspace manifest (`[workspace.dependencies.NAME]`) counts as well.
  dep_text() {
    awk -v c="$2" '
      { sub(/\r$/, ""); sub(/[[:space:]]+#.*$/, "") }
      /^[[:space:]]*#/ { next }
      depth > 0 { print; line = $0; o = gsub(/[\[{]/, "&", line); k = gsub(/[\]}]/, "&", line); depth += o - k; next }
      /^[[:space:]]*\[/ {
        h = $0; sub(/[[:space:]]#.*$/, "", h); gsub(/[[:space:]"\047]/, "", h)
        intable = (h ~ ("^\\[(workspace\\.)?(target\\.[^]]*\\.)?((dev|build)[-_])?dependencies\\." c "\\]$")) ? 1 : 0
        next
      }
      intable { print; line = $0; o = gsub(/[\[{]/, "&", line); k = gsub(/[\]}]/, "&", line); depth += o - k; next }
      $0 ~ ("^[[:space:]]*[\"\047]?" c "[\"\047]?[[:space:]]*(\\.[A-Za-z_-]+)?[[:space:]]*=") {
        print; line = $0; o = gsub(/[\[{]/, "&", line); k = gsub(/[\]}]/, "&", line); depth += o - k
      }
    ' "$1" | tr '\n' ' '
  }
  feature_keys() { printf '%s' "$1" | grep -oE '(^|[^A-Za-z0-9_-])features[[:space:]]*=' | wc -l; }
  feature_lists() { printf '%s' "$1" | grep -oE '(^|[^A-Za-z0-9_-])features[[:space:]]*=[[:space:]]*\[[^]]*\]'; }
  for crate in serde_json sha2 uuid; do
    case $crate in serde_json) ok_features="alloc" ;; uuid) ok_features="serde" ;; *) ok_features="" ;; esac
    spec=$(dep_text "$manifest" "$crate")
    if [ -n "$spec" ]; then
      if [ "$crate" != uuid ] && ! printf '%s' "$spec" | grep -qE 'default[-_]features[[:space:]]*=[[:space:]]*false'; then
        violation "$crate in the domain manifest must say \`default-features = false\` (the domain takes the minimum feature set: no std, no asm)"
      fi
      lists=$(feature_lists "$spec" || true)
      if [ "$(feature_keys "$spec")" -ne "$(printf '%s' "$lists" | grep -c . || true)" ]; then
        violation "$crate: a \`features\` key in the domain manifest that this check cannot read (allowed: '${ok_features:-none}')"
      fi
      for f in $(printf '%s' "$lists" | grep -oE '"[^"]*"|'"'"'[^'"'"']*'"'" | tr -d "\"'" | sort -u); do
        [ "$f" = "$ok_features" ] || violation "$crate: the feature '$f' in the domain manifest (allowed: '${ok_features:-none}'; every other feature changes what the crate pulls or does: ask the architect)"
      done
    fi
    if [ -f "$root/rust-backend/Cargo.toml" ]; then
      wspec=$(dep_text "$root/rust-backend/Cargo.toml" "$crate")
      if [ -n "$wspec" ] && [ "$(feature_keys "$wspec")" -ne 0 ]; then
        violation "a \`features\` key on $crate in the workspace entry of rust-backend/Cargo.toml (the domain inherits it: the crates that need a feature ask for it themselves)"
      fi
    fi
  done
  # 2e. (VEZHA-34 D3a2 QA) the `[features]` table of the domain manifest names no feature of another crate: an entry
  #     `crate/feature` (or `crate?/feature`) switches a feature of an allowed crate on whenever the domain feature is on
  #     (`postgres = [.., "serde_json/std"]`, `test-support = ["uuid/v4"]`), which no check of 2c / 2d sees (they read the
  #     dependency entries) and `--cargo-tree` reads for the default feature set only. Only the two E1 crates may be
  #     configured there (`postgres-types/with-time-0_3` is the shape the exception may need).
  fentries=$(awk '
    { sub(/\r$/, ""); sub(/[[:space:]]+#.*$/, "") }
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*\[/ { h = $0; gsub(/[[:space:]]/, "", h); infeat = (h == "[features]"); next }
    infeat {
      s = $0
      while (match(s, /"[^"]*"|\047[^\047]*\047/)) {
        item = substr(s, RSTART + 1, RLENGTH - 2); s = substr(s, RSTART + RLENGTH)
        if (index(item, "/") > 0) print item
      }
    }
  ' "$manifest")
  for item in $fentries; do
    fcrate=${item%%/*}; fcrate=${fcrate%\?}
    case " $e1 " in
      *" $fcrate "*) ;;
      *) violation "the [features] table of $manifest turns a feature of '$fcrate' on ('$item'): only the E1 crates ($e1) may be configured there; a feature of serde_json / sha2 / uuid / time changes what the production build pulls or does" ;;
    esac
  done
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
    # (VEZHA-34 D5, QA-D4-02) the scan reads each file as ONE text, not line by line: the whole-line `//` comments go, the rest is
    # joined with single spaces and the spaces around `::` are removed, so `use std::{\n    net::TcpStream,\n};`, `std ::net`
    # and `std::\n    net` read as `std::{ net::TcpStream, };`, `std::net`. The groups `std::{..}` are read item by item with their
    # braces balanced (`std::{collections::{HashMap}, net::TcpStream}`). The report names the file and the text around the hit
    # (the joined text has no line numbers).
    scan_prog=$(cat <<'AWK'
function ctx(pos,    s) { s = pos - 25; if (s < 1) s = 1; return substr(text, s, 90) }
function report(label, pos) { printf "%s: %s: ...%s...\n", fname, label, ctx(pos) }
function check_item(item,    seg) {
  gsub(/^ +| +$/, "", item)
  seg = item; sub(/(::| ).*$/, "", seg)
  if (seg ~ /^(env|fs|net|process|thread|os|io)$/) report("std::{ " seg " .. } (a module the domain may not touch)", gpos)
  else if (seg == "self" || seg == "*") report("std::{ " seg " .. } (std itself aliased or globbed)", gpos)
}
function scan(    rest, i, k, c, depth, item, base) {
  if (fname == "") return
  gsub(/[[:space:]]+/, " ", text)
  gsub(/ ?:: ?/, "::", text)
  if (match(text, /now_utc|now_local|SystemTime|UNIX_EPOCH|Instant>?::now|Instant as |\. ?elapsed ?\(/)) report("a clock read", RSTART)
  if (match(text, /type [A-Za-z0-9_]+ ?(<[^>]*>)? ?= ?[^;]*Instant/)) report("an alias of Instant (I::now() would read the clock)", RSTART)
  if (match(text, /(^|[^A-Za-z0-9_])async ?(fn|unsafe|(move ?)?[{|])|\. ?await([^A-Za-z0-9_]|$)/)) report("async", RSTART)
  if (match(text, /tokio|anyhow/)) report("a runtime or anyhow", RSTART)
  if (match(text, /std::(env|fs|net|process|thread|os|io)/)) report("a std module the domain may not touch", RSTART)
  if (match(text, /(^|[^A-Za-z0-9_:])std as |::std as |extern crate |std::\*/)) report("std aliased, globbed or declared with extern crate", RSTART)
  if (match(text, /new_v4|new_v7|now_v7|(^|[^A-Za-z0-9_])(rand|getrandom)::/)) report("a random source", RSTART)
  if (match(text, /(^|[^A-Za-z0-9_])(e?print(ln)?|dbg) ?![({[]/)) report("a print macro (writes a process stream)", RSTART)
  if (match(text, /\/\*/)) report("a block comment (it can hide the separator of a path; write // lines)", RSTART)
  rest = text; base = 0
  while ((i = index(rest, "std::{")) > 0) {
    gpos = base + i; k = i + 5; depth = 0; item = ""
    for (; k <= length(rest); k++) {
      c = substr(rest, k, 1)
      if (c == "{") { depth++; if (depth == 1) continue }
      else if (c == "}") { depth--; if (depth == 0) { check_item(item); break } }
      else if (c == "," && depth == 1) { check_item(item); item = ""; continue }
      item = item c
    }
    base += k; rest = substr(rest, k + 1)
  }
}
FNR == 1 { scan(); fname = FILENAME; sub(/^.*\/src\//, "src/", fname); text = "" }
{ sub(/\r$/, "") }
/^[[:space:]]*\/\// { next }
{ text = text " " $0 }
END { scan() }
AWK
)
    hits=$(find "$srcdir" -name '*.rs' ! -name '*_tests.rs' -print0 | sort -z | xargs -0 awk "$scan_prog" | head -n 5)
    if [ -n "$hits" ]; then
      violation "the domain source reads a clock, a random source, awaits or reaches the environment (the domain is pure; time is an argument): $(printf '%s' "$hits" | tr '\n' ';')"
    fi
    # the `*_tests.rs` exemption above is only sound for a module that is compiled in test builds only: every `mod x_tests;`
    # of lib.rs must follow a `#[cfg(test)]` line (a `clock_tests.rs` declared without it would be production code the scan skips)
    # (VEZHA-34 D5 QA) ... in EVERY source file that is scanned, not in lib.rs only: a `mod x_tests;` of a nested module (src/sub.rs ->
    # src/sub/x_tests.rs), and a module whose `#[path = "..._tests.rs"]` gives it another name (`#[path = "evil_tests.rs"] mod evil;`),
    # put an exempt file into the production build just the same. The attributes stacked above the declaration are read together
    # (`#[cfg(test)]` and `#[path = ..]` in either order). A `#[path]` that leaves src/ (`".."`) is refused anywhere: the scan reads
    # src/ only. (An attribute written over several lines is not read: rustfmt does not write one for a short `#[path]`.)
    bad_tests=$(find "$srcdir" -name '*.rs' ! -name '*_tests.rs' -print0 | sort -z | xargs -0 awk '
      { sub(/\r$/, "") }
      FNR == 1 { attrs = "" }
      /^[[:space:]]*\/\// { next }
      /#\[[[:space:]]*path[[:space:]]*=[[:space:]]*"[^"]*\.\./ { f = FILENAME; sub(/^.*\/src\//, "src/", f); print f ":" FNR ": " $0 " (a #[path] that leaves src/)" }
      # a declaration, with the attributes written on its own line (`#[path = "x_tests.rs"] mod x;`) and the stacked ones above it
      /^[[:space:]]*(#\[[^]]*\][[:space:]]*)*(pub([(][a-z]+[)])?[[:space:]]+)?mod[[:space:]]+[A-Za-z0-9_]+[[:space:]]*;/ {
        all = attrs " " $0
        name = $0; sub(/^[[:space:]]*(#\[[^]]*\][[:space:]]*)*(pub([(][a-z]+[)])?[[:space:]]+)?mod[[:space:]]+/, "", name); sub(/[[:space:]]*;.*$/, "", name)
        testy = (name ~ /_tests$/ || name == "tests" || all ~ /#\[[[:space:]]*path[[:space:]]*=[[:space:]]*"[^"]*_tests\.rs"/)
        if (testy && all !~ /#\[[[:space:]]*cfg[[:space:]]*\([[:space:]]*test[[:space:]]*\)[[:space:]]*\]/) { f = FILENAME; sub(/^.*\/src\//, "src/", f); print f ":" FNR ": " $0 }
        attrs = ""; next
      }
      /^[[:space:]]*#\[/ { attrs = attrs " " $0; next }
      /[^[:space:]]/ { attrs = "" }
    ' 2>/dev/null || true)
    if [ -n "$bad_tests" ]; then
      violation "the domain crate declares a *_tests module without #[cfg(test)] (or a #[path] out of src/): the source scan exempts *_tests.rs, so such a file would be production code it never reads: $(printf '%s' "$bad_tests" | tr '\n' ';')"
    fi
  fi
  # 5. (VEZHA-34 D1 QA) the clock facade of the backend (src/datetime.rs). It is mapped to the `domain` layer in
  #    ci/arch/architecture.toml (so that no caller gets a layer edge) and it reads the clock, which no gate of the layer
  #    sees (the arch gate bans crates, and `time` is allowed). So it is pinned here to what it is: the four clock functions
  #    (`now`, `unix_now`, test-only `today`, `tomorrow`) and a re-export; no other function, no file / environment /
  #    network / process / thread / runtime / random access. Skipped when the tree has no such file.
  facade="$root/rust-backend/crates/vezha-backend/src/datetime.rs"
  if [ -f "$facade" ]; then
    fhits=$(awk '
      { sub(/\r$/, "") }
      /^[[:space:]]*\/\// { next }
      /(^|[^A-Za-z0-9_])fn[[:space:]]+[A-Za-z0-9_]+/ {
        n = $0; sub(/^.*(^|[^A-Za-z0-9_])fn[[:space:]]+/, "", n); sub(/[^A-Za-z0-9_].*$/, "", n)
        if (n != "now" && n != "unix_now" && n != "today" && n != "tomorrow") print FNR ": fn " n
      }
      /SystemTime|Instant::now|UNIX_EPOCH|now_local|async|\.await|tokio|anyhow|std::env|std::fs|std::net|std::process|std::thread|std::[{][^}]*(env|fs|net|process|thread)|new_v4|new_v7|now_v7|(^|[^A-Za-z0-9_])(rand|getrandom)::/ { print FNR ": " $0 }
    ' "$facade" | head -n 5)
    if [ -n "$fhits" ]; then
      violation "the clock facade rust-backend/crates/vezha-backend/src/datetime.rs holds more than the four clock functions or reaches the environment (it is mapped to the domain layer): $(printf '%s' "$fhits" | tr '\n' ';')"
    fi
  fi
  # 6. (VEZHA-34 D1 QA) the feature `test-support` (the test helpers of `datetime`, the test-only accessors of `log_gate`) is
  #    asked for in a `[dev-dependencies]` table only: a normal dependency that turned it on would compile panicking test
  #    helpers into the production binary. Line-based, like the manifest reader above.
  for m in "$root"/rust-backend/crates/*/Cargo.toml; do
    [ -f "$m" ] || continue
    ts_hits=$(awk '
      { sub(/\r$/, "") }
      /^[[:space:]]*\[/ { h = $0; sub(/[[:space:]]#.*$/, "", h); gsub(/[[:space:]]/, "", h); indev = (h ~ /dev-dependencies/) }
      /^[[:space:]]*#/ { next }
      !indev && /vezha-domain/ && /test-support/ { print FNR ": " $0 }
    ' "$m")
    if [ -n "$ts_hits" ]; then
      violation "$m turns the feature test-support of vezha-domain on outside [dev-dependencies]: $(printf '%s' "$ts_hits" | tr '\n' ';')"
    fi
  done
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
# (VEZHA-34 D3a QA) the WHOLE normal tree of the crate without features (not only its direct dependencies): no random
# source. `uuid` with `v4` brings `getrandom` one level down, which the depth-1 list above cannot see.
alltree=$(cd "$root/rust-backend" && cargo tree -p vezha-domain -e normal --prefix none --locked | awk 'NR > 1 { print $1 }' | sort -u)
for name in getrandom rand rand_core rand_chacha; do
  if printf '%s\n' "$alltree" | grep -qx "$name"; then
    violation "cargo tree: vezha-domain without features pulls '$name' into its tree (a random source: check the features of uuid, check-domain-deps.sh 2c.)"
  fi
done
# (D3a2) no runtime either: `tokio*`, `mio` and `socket2` in the whole tree would mean an allowed crate grew an async or
# socket feature
for name in $(printf '%s\n' "$alltree" | grep -E '^(tokio|mio$|socket2$)' || true); do
  violation "cargo tree: vezha-domain without features pulls '$name' into its tree (a runtime: the domain is not async)"
done
# (D3a2) the features cargo RESOLVES for the two new crates: serde_json `alloc` only, sha2 none
resolved=$(cd "$root/rust-backend" && cargo tree -p vezha-domain -e features --prefix none --locked | sort -u)
for f in $(printf '%s\n' "$resolved" | sed -n 's/^serde_json feature "\(.*\)"$/\1/p'); do
  [ "$f" = alloc ] || violation "cargo tree: serde_json resolves the feature '$f' for vezha-domain (allowed: alloc only)"
done
for f in $(printf '%s\n' "$resolved" | sed -n 's/^sha2 feature "\(.*\)"$/\1/p'); do
  violation "cargo tree: sha2 resolves the feature '$f' for vezha-domain (allowed: none)"
done
# (D3a2 QA) the same with EVERY feature of the crate on (`postgres`, `test-support`): a `[features]` entry that switches a feature
# of serde_json or uuid on shows here only. The forward tree of `cargo tree -e features --all-features` does not print those
# feature nodes, so each crate is asked INVERTED (`-i`). sha2 is not read here: with `postgres` a second sha2, 0.11, comes in
# through postgres-protocol and the specification `sha2` is ambiguous; the text check 2e covers it.
for c in serde_json uuid; do
  all_f=$(cd "$root/rust-backend" && cargo tree -p vezha-domain -e features --prefix none --locked --all-features -i "$c" | sed -n "s/^$c feature \"\(.*\)\"\( (\*)\)\{0,1\}\$/\1/p" | sort -u)
  for f in $all_f; do
    case "$c:$f" in
      serde_json:alloc | uuid:default | uuid:std | uuid:serde) ;;
      *) violation "cargo tree --all-features: $c resolves the feature '$f' for vezha-domain (allowed: $([ "$c" = serde_json ] && echo alloc || echo 'default, std, serde'); a feature of a \`[features]\` entry or another path turned it on)" ;;
    esac
  done
done
if [ "$status" -eq 0 ]; then
  echo "check-domain-deps: OK (cargo tree): without features: $(printf '%s ' $plain); with postgres: $(printf '%s ' $with); whole tree: $(printf '%s ' $alltree)"
fi
exit "$status"
