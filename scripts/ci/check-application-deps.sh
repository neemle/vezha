#!/usr/bin/env bash
# The dependency rule of the application crate (VEZHA-36 O0; rulebook 201.1; layer `application` of ci/arch/architecture.toml).
#
#   check-application-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-application may depend on `vezha-domain` (the one edge of the closed set: application -> domain),
# `async-trait` (the object-safe async traits of the ports), `bytes` and `uuid` (value types in the port signatures), on
# NOTHING else: no async runtime (not even tokio with `sync` or `time`: the in-memory doubles run on a hand-written executor,
# `testing::exec`), no database driver or ORM, no web / gRPC framework, no integration client (async-nats, redis, reqwest,
# jsonwebtoken, lettre), no adapter crate, no vezha-backend. The arch gate's forbid list names the crates it knows; this is the
# CLOSED list, and it reads what the arch gate does not (the lock entry, the features, the text of the source).
#
# Default mode (no cargo needed; check-ci-guards.sh runs it in every Rust job, setup-rust.sh runs that):
#   1. every dependency in a [dependencies] / [dev-dependencies] / [build-dependencies] table of the manifest (also the
#      [target.*.*] and [*.NAME] forms and the `name.key = ..` dotted form) is on the allowed list; a `package = ".."` rename is
#      refused (it would hide the real name); no dependency asks for a `features` list (each would widen what a crate pulls: the
#      domain's `postgres` feature is a driver); no `git` / `registry` / `path` source on any dependency (an allowed NAME could
#      be any crate: only vezha-domain by `../vezha-domain`); no [patch] / [replace] table;
#   2. the [features] table is exactly `default = []` and `test-support = []` (no optional dependency, no `crate/feature`
#      entry, no other feature: a closed set, changed on purpose together with this script);
#   3. the entry of vezha-application in rust-backend/Cargo.lock lists no dependency outside the allowed list (the lock lists
#      dev-dependencies too: the backstop for a dependency table this reader does not parse);
#   4. the workspace entries of async-trait, bytes and uuid in rust-backend/Cargo.toml carry no `features` key (Cargo unifies
#      the features of an inherited entry: `uuid` with `v4` would put a random source into the crate), and neither does the
#      manifest of the crate; neither carries a git / registry / path / package key, and the workspace root has no [patch] /
#      [replace] table (the one place cargo honours it);
#   5. no `build =` / `path =` key at the start of a line of the manifest (the scan reads the Rust directories only) and no
#      build.rs;
#   6. the CODE of src/, tests/, benches/ and examples/ (every .rs file), as the compiler's lexer sees it: comments (line, doc,
#      block, nested) and the contents of string, raw string and character literals are blanked, so a trailing comment or a
#      string that says "redis is down" is not a hit and a string that opens `/*` does not hide the rest of the file;
#      whitespace around `::` is removed (`std :: net`) and a `use` spread over lines is read as one: no runtime or client crate
#      name (tokio*, async_nats, redis, lettre, reqwest, jsonwebtoken, sea_orm, sea_query, sqlx, postgres_types, axum, tonic, diesel*, deadpool*, bb8, r2d2, rusqlite, mongodb, postgres,
#      hyper, anyhow, rustls, ...), no `extern crate`, no std::net / fs / process / env / os, no std::io::stdin / stdout /
#      stderr (a `use std::{..}` group included), no alias of std (`use std as s`), no `include!` / `include_str!` /
#      `include_bytes!` and no `#[path = ..]` (code or text from another file), no std::thread outside src/testing/exec.rs, no
#      sleep, no clock read (SystemTime, std::time::Instant, UNIX_EPOCH, now_utc, OffsetDateTime: time comes in through the
#      Clock port; a type of the crate that is merely NAMED Instant is fine), no random source (new_v4, rand::, getrandom::),
#      no `unsafe`; lib.rs says #![forbid(unsafe_code)];
#   7. no crate and not the workspace root turns the feature test-support of vezha-application on outside a [dev-dependencies]
#      table, in any spelling (inline entry, `[dependencies.NAME]` table, dotted key, a feature of another crate; the doubles
#      would be compiled into the production binary), and vezha-domain does not depend on vezha-application (the edge goes one
#      way).
#   scripts/ci/test-application-deps.sh is the self-test (planted violations on a copy).
# --cargo-tree (needs cargo and the locked dependency graph; for a local proof): the DIRECT dependencies reported by
#   `cargo tree -p vezha-application -e normal --prefix none --depth 1 --locked` are the allowed ones, with and without
#   `--all-features`, and the whole normal tree has no tokio* / mio / socket2 (a runtime) and no getrandom / rand* (a random
#   source), and names no vezha-* crate other than vezha-domain.
# A tree that has no crates/vezha-application (the partial copies the self-tests of the other guards run on) is skipped.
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

root=${APPLICATION_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-application/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"
ws_manifest="$root/rust-backend/Cargo.toml"

if [ ! -f "$manifest" ]; then
  echo "check-application-deps: SKIPPED (no rust-backend/crates/vezha-application in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-application-deps: $lock is missing" >&2; exit 2; }

allowed="vezha-domain async-trait bytes uuid"
status=0
violation() {
  echo "check-application-deps FAIL: $*" >&2
  status=1
}
is_allowed() {
  local name=$1 a
  for a in $allowed; do [ "$a" = "$name" ] && return 0; done
  return 1
}

if [ "$mode" = static ]; then
  # 1. the manifest: "<name> <renamed 0|1> <features key 0|1> <source>" per dependency of any dependency table; <source> is
  #    empty, `git` (a git / registry source) or `path:<value>`
  deps=$(awk '
    function source_of(text,    p) {
      if (text ~ /(^|[^A-Za-z0-9_-])(git|registry|registry-index)[[:space:]]*=/) return "git"
      if (match(text, /(^|[^A-Za-z0-9_-])path[[:space:]]*=[[:space:]]*["\047][^"\047]*["\047]/)) {
        p = substr(text, RSTART, RLENGTH); sub(/^[^=]*=[[:space:]]*["\047]/, "", p); sub(/["\047]$/, "", p)
        return "path:" p
      }
      return ""
    }
    { sub(/\r$/, "") }
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*\[/ {
      h = $0; sub(/[[:space:]]#.*$/, "", h); gsub(/[[:space:]"\047]/, "", h)
      intable = 0; named = ""
      if (h ~ /^\[(target\.[^]]*\.)?(((dev|build)[-_])?dependencies)\]$/) { intable = 1 }
      else if (h ~ /^\[(target\.[^]]*\.)?(((dev|build)[-_])?dependencies)\.[A-Za-z0-9_-]+\]$/) {
        n = h; sub(/^.*dependencies\./, "", n); sub(/\]$/, "", n); named = n; intable = 2
        print n, 0, 0, "-"
      }
      next
    }
    intable == 1 && /^[[:space:]]*["\047]?[A-Za-z0-9_-]+["\047]?[[:space:]]*(\.[A-Za-z_-]+)?[[:space:]]*=/ {
      line = $0; name = line; sub(/^[[:space:]]*/, "", name); sub(/[[:space:]]*(\.[A-Za-z_-]+)?[[:space:]]*=.*$/, "", name); gsub(/["\047]/, "", name)
      ren = (line ~ /package[[:space:]]*=/) ? 1 : 0
      feat = (line ~ /(^|[^A-Za-z0-9_-])features[[:space:]]*=/ || line ~ /^[[:space:]]*["\047]?[A-Za-z0-9_-]+["\047]?[[:space:]]*\.features[[:space:]]*=/) ? 1 : 0
      src = source_of(line); if (src == "") src = "-"
      print name, ren, feat, src
    }
    intable == 2 && /package[[:space:]]*=/ { print named, 1, 0, "-" }
    intable == 2 && /^[[:space:]]*features[[:space:]]*=/ { print named, 0, 1, "-" }
    intable == 2 && /^[[:space:]]*(git|registry|registry-index|path)[[:space:]]*=/ { src = source_of($0); if (src != "") print named, 0, 0, src }
  ' "$manifest")
  [ -n "$deps" ] || violation "no dependency found in $manifest: the manifest reader is broken, not the crate"
  while read -r name ren feat src; do
    [ -n "$name" ] || continue
    if [ "$ren" = 1 ]; then
      violation "$manifest renames a dependency (package = \"..\" on $name): the real name would be hidden from this check"
      continue
    fi
    is_allowed "$name" || violation "vezha-application depends on '$name' (allowed: $allowed)"
    [ "$feat" = 0 ] || violation "'$name' in $manifest asks for \`features\`: the application takes every dependency with its minimum feature set"
    # a dependency is its NAME and its SOURCE: an allowed name from a git repository, another registry or a path is another crate
    case $src in
      -) ;;
      path:../vezha-domain|path:../vezha-domain/) [ "$name" = vezha-domain ] || violation "'$name' in $manifest has the source '$src': only vezha-domain may be a path dependency (git / registry / path sources are refused)" ;;
      *) violation "'$name' in $manifest has a source key ($src): git / registry / path sources are refused (an allowed name could be any crate); only vezha-domain by its path" ;;
    esac
  done <<<"$deps"
  if grep -qE '^[[:space:]]*\[(patch|replace)([].]|$)' "$manifest" || grep -qE '^[[:space:]]*\[(patch|replace)' "$manifest"; then
    violation "$manifest has a [patch] / [replace] table"
  fi
  # 2. the [features] table
  feat_text=$(awk '
    { sub(/\r$/, ""); sub(/[[:space:]]+#.*$/, "") }
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*\[/ { h = $0; gsub(/[[:space:]]/, "", h); f = (h == "[features]"); next }
    f && /[^[:space:]]/ { print }
  ' "$manifest" | tr '\n' ' ')
  # one entry per name; the lists must be empty
  for name in default test-support; do
    if ! printf '%s' "$feat_text" | grep -qE "(^|[[:space:]])$name[[:space:]]*=[[:space:]]*\\[[[:space:]]*\\]"; then
      violation "the feature '$name' of vezha-application must be declared as \`$name = []\` (no optional dependency is turned on by it)"
    fi
  done
  other=$(printf '%s' "$feat_text" | sed -E 's/(^|[[:space:]])(default|test-support)[[:space:]]*=[[:space:]]*\[[[:space:]]*\]//g' | tr -d '[:space:]')
  if [ -n "$other" ]; then
    violation "the [features] table of vezha-application holds more than \`default = []\` and \`test-support = []\`: '$other' (a feature, an optional dependency or a crate/feature entry changes what the crate pulls: ask the architect)"
  fi
  # 3. the lock: the dependency list of the vezha-application package
  lockdeps=$(awk '
    { sub(/\r$/, "") }
    /^\[\[package\]\]/ { inpkg = 0; indeps = 0; next }
    /^name = "vezha-application"$/ { inpkg = 1; found = 1; next }
    inpkg && /^dependencies = \[/ { indeps = 1; next }
    inpkg && indeps && /^\]/ { indeps = 0; next }
    inpkg && indeps { n = $0; gsub(/^[[:space:]]*"/, "", n); sub(/[ "].*$/, "", n); print n }
    END { if (!found) print "@NOPACKAGE" }
  ' "$lock")
  if [ "$lockdeps" = "@NOPACKAGE" ]; then
    violation "$lock has no package vezha-application (commit the Cargo.lock that lists it)"
  else
    for name in $lockdeps; do
      is_allowed "$name" || violation "Cargo.lock: vezha-application depends on '$name' (allowed: $allowed)"
    done
  fi
  # 4. the workspace entries the crate inherits (no features there either)
  if [ -f "$ws_manifest" ]; then
    ws_text() {
      awk -v c="$2" '
        { sub(/\r$/, ""); sub(/[[:space:]]+#.*$/, "") }
        /^[[:space:]]*#/ { next }
        depth > 0 { print; line = $0; o = gsub(/[\[{]/, "&", line); k = gsub(/[\]}]/, "&", line); depth += o - k; next }
        /^[[:space:]]*\[/ {
          h = $0; gsub(/[[:space:]"\047]/, "", h)
          intable = (h ~ ("^\\[workspace\\.dependencies\\." c "\\]$")) ? 1 : 0
          next
        }
        intable { print; line = $0; o = gsub(/[\[{]/, "&", line); k = gsub(/[\]}]/, "&", line); depth += o - k; next }
        $0 ~ ("^[[:space:]]*[\"\047]?" c "[\"\047]?[[:space:]]*(\\.[A-Za-z_-]+)?[[:space:]]*=") {
          print; line = $0; o = gsub(/[\[{]/, "&", line); k = gsub(/[\]}]/, "&", line); depth += o - k
        }
      ' "$1" | tr '\n' ' '
    }
    for crate in async-trait bytes uuid; do
      wspec=$(ws_text "$ws_manifest" "$crate")
      if printf '%s' "$wspec" | grep -qE '(^|[^A-Za-z0-9_-])features[[:space:]]*='; then
        violation "a \`features\` key on $crate in the workspace entry of rust-backend/Cargo.toml (vezha-application inherits it: the crates that need a feature ask for it themselves)"
      fi
      if printf '%s' "$wspec" | grep -qE '(^|[^A-Za-z0-9_-])(git|path|registry|registry-index|package)[[:space:]]*='; then
        violation "a git / registry / path (or package) key on $crate in the workspace entry of rust-backend/Cargo.toml (vezha-application inherits it: the name would be an allowed one and the crate another)"
      fi
    done
    # a [patch] or [replace] in the workspace root is the one place cargo honours it: it swaps any crate of the tree,
    # an allowed one included
    if grep -qE '^[[:space:]]*\[(patch|replace)([].]|$)' "$ws_manifest"; then
      violation "$ws_manifest has a [patch] / [replace] table: it can substitute any crate the application is allowed to use (patch it on purpose together with this script)"
    fi
  fi
  # 5. no build script, no path keys outside the dependency lines
  if grep -qE '^[[:space:]]*(path|build)[[:space:]]*=' "$manifest"; then
    violation "$manifest has a 'path =' or 'build =' key: the crate has no build script and its only source is src/ (the scan of 6. reads nothing else)"
  fi
  if [ -e "$(dirname "$manifest")/build.rs" ]; then
    violation "the application crate has a build.rs: it would run code at build time, outside the scan of its source"
  fi
  # 6. the source
  srcdir="$(dirname "$manifest")/src"
  if [ -d "$srcdir" ]; then
    crates='tokio[A-Za-z0-9_]*|async_nats|async-nats|redis|lettre|reqwest|jsonwebtoken|sea_orm|sea_query|sqlx|postgres_types|axum|tonic|hyper|anyhow|rustls|diesel(_[A-Za-z0-9_]+)?|deadpool(_[A-Za-z0-9_]+)?|bb8|r2d2|rusqlite|mongodb|postgres'
    patterns=(
      "(^|[^A-Za-z0-9_])($crates)([^A-Za-z0-9_]|\$)|a runtime or integration crate"
      "(^|[^A-Za-z0-9_])extern[[:space:]]+crate([^A-Za-z0-9_]|\$)|extern crate"
      "std::(net|fs|process|env|os)([^A-Za-z0-9_]|\$)|file, network, process, operating-system or environment access"
      "std::\\{([^;]*[^A-Za-z0-9_])?(net|fs|process|env|os)([^A-Za-z0-9_])[^;]*;|file, network, process, operating-system or environment access (group use)"
      "(^|[^A-Za-z0-9_])io::(stdin|stdout|stderr)([^A-Za-z0-9_]|\$)|io::\\{[^;}]*(stdin|stdout|stderr)|standard input / output"
      "std::\\*|a glob import of std (it hides net / fs / process)"
      "(^|[^A-Za-z0-9_])use[[:space:]]+(::)?std[[:space:]]+as([^A-Za-z0-9_]|\$)|std::\\{[^;]*self[[:space:]]+as([^A-Za-z0-9_]|\$)|std::time[[:space:]]+as([^A-Za-z0-9_]|\$)|an alias of std (it hides net / fs / process behind another name)"
      "(^|[^A-Za-z0-9_])include(_str|_bytes)?[[:space:]]*!|include! (the text of another file, outside this scan)"
      "#[[:space:]]*!?\\[[[:space:]]*path[[:space:]]*=|cfg_attr\\([^]]*path[[:space:]]*=|a #[path] attribute (a module from another file, outside this scan)"
      "SystemTime|(^|[^A-Za-z0-9_])time::Instant([^A-Za-z0-9_]|\$)|(^|[^A-Za-z0-9_])time::\\{[^;]*[^A-Za-z0-9_]Instant([^A-Za-z0-9_]|\$)|(^|[^A-Za-z0-9_])time::\\*|UNIX_EPOCH|now_utc|now_local|OffsetDateTime|a clock read (time comes in through the Clock port)"
      "new_v4|new_v7|now_v7|(^|[^A-Za-z0-9_])(rand|getrandom)::|a random source"
      "(^|[^A-Za-z0-9_])sleep([^A-Za-z0-9_]|\$)|a sleep"
      "(^|[^A-Za-z0-9_])unsafe([^A-Za-z0-9_]|\$)|unsafe code"
    )
    thread_pattern="std::thread|std::\\{([^;]*[^A-Za-z0-9_])?thread([^A-Za-z0-9_])[^;]*;|(^|[^A-Za-z0-9_])thread::"
    all_pat=""
    for entry in "${patterns[@]}"; do all_pat="${all_pat:+$all_pat|}(${entry%|*})"; done
    crate_dir_path="$(dirname "$manifest")"
    # every directory cargo builds Rust from for a crate: its library (src/), the integration tests, benches and examples
    scan_dirs=("$srcdir")
    for extra in tests benches examples; do [ -d "$crate_dir_path/$extra" ] && scan_dirs+=("$crate_dir_path/$extra"); done
    while IFS= read -r -d '' file; do
      rel=${file#"$crate_dir_path"/}
      # The text as the compiler's lexer sees the CODE: comments (line, doc, block with its nesting) and the CONTENTS of
      # string, raw string and character literals are blanked (a string that says "redis is down" or opens `/*` is not code, and a
      # `/*` inside a string does not hide the rest of the file), the lines are joined, and whitespace around `::` is removed
      # (`std :: net`, a path spread over two lines). LC_ALL=C: byte-wise, so a multi-byte character literal is read as bytes.
      flat=$(LC_ALL=C awk '
        BEGIN { state = 0; depth = 0; raw = 0 }
        { sub(/\r$/, ""); line = $0; out = ""
          while (length(line) > 0) {
            if (state == 0) {
              m = match(line, /["\047\/]/)
              if (m == 0) { out = out line; break }
              out = out substr(line, 1, m - 1); c = substr(line, m, 1); rest = substr(line, m + 1)
              if (c == "/") {
                n = substr(rest, 1, 1)
                if (n == "/") break
                if (n == "*") { state = 1; depth = 1; out = out " "; line = substr(rest, 2); continue }
                out = out "/"; line = rest; continue
              }
              if (c == "\"") {
                if (match(out, /(^|[^A-Za-z0-9_])b?r#*$/)) {
                  tail = substr(out, RSTART); gsub(/[^#]/, "", tail); raw = length(tail); state = 3
                } else state = 2
                out = out "\""; line = rest; continue
              }
              if (substr(rest, 1, 1) == "\\") {
                e = index(substr(rest, 3), "\047")
                if (e > 0) { out = out "\047 \047"; line = substr(rest, e + 3); continue }
              } else if (match(rest, /^[^\047\\]\047/)) {
                out = out "\047 \047"; line = substr(rest, 3); continue
              } else if (match(rest, /^[\200-\377]+\047/)) {
                out = out "\047 \047"; line = substr(rest, RLENGTH + 1); continue
              }
              out = out "\047"; line = rest; continue
            }
            if (state == 1) {
              o = index(line, "/*"); e = index(line, "*/")
              if (o == 0 && e == 0) break
              if (o > 0 && (e == 0 || o < e)) { depth++; line = substr(line, o + 2) }
              else { depth--; line = substr(line, e + 2); if (depth == 0) state = 0 }
              continue
            }
            if (state == 2) {
              m = match(line, /["\\]/)
              if (m == 0) break
              if (substr(line, m, 1) == "\\") line = substr(line, m + 2)
              else { out = out "\""; line = substr(line, m + 1); state = 0 }
              continue
            }
            closer = "\""; for (i = 0; i < raw; i++) closer = closer "#"
            e = index(line, closer)
            if (e == 0) break
            out = out "\""; line = substr(line, e + length(closer)); state = 0
          }
          print out }
      ' "$file" | tr '\n' ' ' | sed -E 's/[[:space:]]*::[[:space:]]*/::/g')
      # one grep for every pattern (a clean file costs one); the per-pattern pass below only runs on a file that has a hit
      gate=$all_pat
      [ "$rel" = "src/testing/exec.rs" ] || gate="$all_pat|($thread_pattern)"
      if grep -qE -- "$gate" <<<"$flat"; then
        for entry in "${patterns[@]}"; do
          pat=${entry%|*}; why=${entry##*|}
          hit=$(printf '%s' "$flat" | grep -oE -- "$pat" | head -n 1 || true)
          [ -z "$hit" ] || violation "$rel has $why: '$(printf '%s' "$hit" | cut -c1-60)' (the application is pure: ports are traits, adapters do the I/O)"
        done
        if [ "$rel" != "src/testing/exec.rs" ]; then
          hit=$(printf '%s' "$flat" | grep -oE -- "$thread_pattern" | head -n 1 || true)
          [ -z "$hit" ] || violation "$rel uses std::thread ('$(printf '%s' "$hit" | cut -c1-60)'): only src/testing/exec.rs (the test executor) may"
        fi
      fi
    done < <(find "${scan_dirs[@]}" -name '*.rs' -print0 | sort -z)
    if ! grep -qE '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "$srcdir/lib.rs" 2>/dev/null; then
      violation "src/lib.rs does not say #![forbid(unsafe_code)]"
    fi
  else
    violation "$srcdir is missing"
  fi
  # 7. test-support in [dev-dependencies] only; who may depend on the crate at all
  # The manifest is read as ENTRIES, not lines: an inline entry (also when its value spreads over lines), a `[dependencies.NAME]`
  # table (every line of it belongs to NAME; `package = "vezha-application"` under another name is caught by its body), a
  # dotted key, a feature of another crate (`x = ["vezha-application/test-support"]`). The workspace root is read the same way:
  # a `test-support` on the workspace entry reaches every crate that inherits it as a normal dependency.
  test_support_hits() {
    awk '
      function flush() {
        if (named && !dev && sec ~ /vezha-application/ && sec ~ /test-support/) print secline ": " sec
        sec = ""
      }
      { sub(/\r$/, "") }
      /^[[:space:]]*#/ { next }
      /^[[:space:]]*\[/ {
        flush(); ent = ""; depth = 0
        h = $0; sub(/[[:space:]]#.*$/, "", h); gsub(/[[:space:]"\047]/, "", h)
        dev = (h ~ /dev[-_]dependencies/)
        named = (h ~ /dependencies\.[^]]+\]$/) ? 1 : 0
        secline = FNR; sec = h
        next
      }
      {
        line = $0; sub(/[[:space:]]#.*$/, "", line)
        if (named) { sec = sec " " line; next }
        if (depth > 0 || line ~ /vezha-application/) {
          ent = ent " " line
          c = line; o = gsub(/[\[{]/, "", c); c = line; k = gsub(/[\]}]/, "", c)
          depth += o - k
          if (depth <= 0) { depth = 0; if (!dev && ent ~ /test-support/) print FNR ": " ent; ent = "" }
        }
      }
      END { flush() }
    ' "$1"
  }
  ws_hits=""
  [ -f "$ws_manifest" ] && ws_hits=$(test_support_hits "$ws_manifest")
  if [ -n "$ws_hits" ]; then
    violation "$ws_manifest turns the feature test-support of vezha-application on outside [dev-dependencies] (the workspace entry is inherited by every crate): $(printf '%s' "$ws_hits" | tr '\n' ';')"
  fi
  for m in "$root"/rust-backend/crates/*/Cargo.toml; do
    [ -f "$m" ] || continue
    crate_dir=$(basename "$(dirname "$m")")
    ts_hits=$(test_support_hits "$m")
    if [ -n "$ts_hits" ]; then
      violation "$m turns the feature test-support of vezha-application on outside [dev-dependencies]: $(printf '%s' "$ts_hits" | tr '\n' ';')"
    fi
    case $crate_dir in
      vezha-domain)
        if grep -qE '^[[:space:]]*vezha-application' "$m"; then
          violation "$m depends on vezha-application: the domain depends on nothing of the workspace (edge application -> domain, never the reverse)"
        fi ;;
    esac
  done
  if [ "$status" -eq 0 ]; then
    echo "check-application-deps: OK: vezha-application depends on: $(printf '%s ' $lockdeps)(allowed: $allowed); no runtime, client crate, file / network access, clock read or random source in its source"
  fi
  exit "$status"
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-application-deps: cargo is not on PATH" >&2; exit 2; }
direct() {
  (cd "$root/rust-backend" && cargo tree -p vezha-application -e normal --prefix none --depth 1 --locked "$@") | awk 'NR > 1 { print $1 }' | sort -u
}
plain=$(direct)
with=$(direct --all-features)
for name in $plain $with; do
  is_allowed "$name" || violation "cargo tree: vezha-application depends on '$name' (allowed: $allowed)"
done
alltree=$(cd "$root/rust-backend" && cargo tree -p vezha-application -e normal --prefix none --locked --all-features | awk 'NR > 1 { print $1 }' | sort -u)
for name in $(printf '%s\n' "$alltree" | grep -E '^(tokio|mio$|socket2$)' || true); do
  violation "cargo tree: vezha-application pulls '$name' into its tree (a runtime: the application is not tied to one)"
done
for name in getrandom rand rand_core rand_chacha; do
  if printf '%s\n' "$alltree" | grep -qx "$name"; then
    violation "cargo tree: vezha-application pulls '$name' into its tree (a random source: check the features of uuid)"
  fi
done
for name in $(printf '%s\n' "$alltree" | grep -E '^(vezha-|mock-agent)' || true); do
  [ "$name" = vezha-domain ] || violation "cargo tree: vezha-application pulls the workspace crate '$name' into its tree (application -> domain only)"
done
if [ "$status" -eq 0 ]; then
  echo "check-application-deps: OK (cargo tree): direct: $(printf '%s ' $plain); with all features: $(printf '%s ' $with); whole tree: $(printf '%s ' $alltree)"
fi
exit "$status"
