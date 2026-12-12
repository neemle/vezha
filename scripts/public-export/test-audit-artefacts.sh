#!/usr/bin/env bash
# Checks the committed audit artefacts of the public client repository and proves each check can fail
# (pre-publication audit: licence artefacts and report files). No network, no cargo needed for the default run.
#
#   test-audit-artefacts.sh [options] [ROOT]
#
# Options
#   --no-selftest   check the artefacts only; skip the planted failures
#   --no-regen      skip the regeneration of the notice even when cargo-about is available
#   --checklist     also run gen-scrub-checklist.sh --check (exports HEAD: needs git, about a minute)
#   --cargo         also run `cargo deny check licenses bans sources` on agent/ and a planted GPL dependency
#                   (needs cargo-deny, found on PATH, in $CARGO_DENY or in /target/r8p60/tools/bin, and the
#                   cargo registry; use the build container)
#   ROOT            tree to check (default: the repository this script lives in)
#
# What is checked (each message starts with FAIL):
#   N  ci/public-export/THIRD_PARTY_NOTICES.md exists, is large enough, carries copyright lines, the MPL-2.0
#      and CDLA-Permissive-2.0 texts, and names EVERY crate of agent/Cargo.lock (name and version) except the
#      workspace crate and the lock-only crates of ci/public-export/notice-lock-only.txt (whose entries must
#      still exist in the lock: no stale exemption). The crates the notice names must be EXACTLY that set (an
#      extra crate, e.g. zerocopy-derive, fails), its blocks must be in the canonical order of notice_sort.py,
#      and, when cargo-about 0.9.3 is found (CARGO_ABOUT or PATH; otherwise a note says the check is skipped), a
#      fresh generation (gen-notices.sh) must be byte-identical to the committed file and to a second generation.
#      Every I06 (e-mail) finding of the notice must be covered by a hash-bound entry of scan-exceptions.txt and no
#      such entry may be stale (a regenerated notice that moves a line fails: gen-notices.sh --update-exceptions)
#   D  deny.toml: parses (python3 >= 3.11), has [graph] [licenses] [bans] [sources], no [advisories], the five
#      reviewed exceptions (option-ext, webpki-roots, ring, aws-lc-rs, aws-lc-sys), every crate of
#      ci/baselines/banned-crates.txt in [bans], unknown registries and git sources denied, no copyleft
#      identifier anywhere in an allow list
#   C  consistency: deny.toml allow == licence-policy.toml allow; the exception crates and versions are the
#      same; the identifiers of a policy exception are inside the deny.toml exception; about.toml accepted ==
#      deny allow + exception identifiers
#   R  the `## VEZHA-60 ...` sections of rust-backend/TESTING.md (pre-publication audit, QA-fix batch) exist and,
#      together with the committed licence files and scrub-checklist.txt, pass the secret-shape rules of scan.sh
#      (C01..C09 token, key, JWT, credential assignment, URL credential; I01/I03/I05 org names, hosts, private
#      IPs) and the identity rules I06 (any non-placeholder e-mail; the notice is exempt from I06 only), I07 and
#      I08 (git author addresses and domains; only when this is a git checkout)
#   C  (also) scrub-checklist.txt: after the header only `RULE path:line` or `RULE 0` lines, no token-like path,
#      every rule family named in the header has an entry or an explicit 0 line (a deleted block fails)
#   D  (also) deny.toml has wildcards = "deny"
#
# The planted failures copy the artefacts to a scratch directory (removed on exit), break ONE thing each and
# require the check to turn red with the expected message.
#
# Exit 0 = every check green and every planted failure red, 1 = a check failed or a planted failure stayed
# green, 2 = usage/setup error. Needs bash, awk, sed, grep, sort, comm, tar-free copies (cp).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
root=$repo
selftest=1
cargo=0
regen=1
checklist=0

while [ $# -gt 0 ]; do
  case "$1" in
    --no-selftest) selftest=0 ;;
    --cargo) cargo=1 ;;
    --no-regen) regen=0 ;;
    --checklist) checklist=1 ;;
    -h | --help) sed -n '2,/^# Exit 0/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    -*) echo "test-audit-artefacts.sh: unknown option: $1" >&2; exit 2 ;;
    *) root=$1 ;;
  esac
  shift
done
[ -d "$root" ] || { echo "test-audit-artefacts.sh: not a directory: $root" >&2; exit 2; }
[ -f "$here/scan.sh" ] || { echo "test-audit-artefacts.sh: scan.sh not found next to this script" >&2; exit 2; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pub=ci/public-export

# the history the identity rules I07/I08 derive their addresses from: this repository when it is a git checkout
# (a container fed by `git archive` has none: then only I06 runs and a note says so)
idrepo=""
if command -v git >/dev/null 2>&1 && [ "$root" = "$repo" ] && git -C "$repo" log -1 --format=%H >/dev/null 2>&1; then idrepo=$repo; fi
idrepo_default=$idrepo
[ -n "$idrepo" ] || echo "  note  no git history here: the identity rules I07/I08 are not applied to the report files (I06 is)" >&2

# a fresh generation of the notice, when cargo-about is available and ROOT is this repository
if [ "$regen" = 1 ] && [ "$root" = "$repo" ]; then
  ca=${CARGO_ABOUT:-}
  [ -n "$ca" ] || ca=$(command -v cargo-about 2>/dev/null || true)
  if [ -n "$ca" ]; then
    rc=0
    CARGO_ABOUT=$ca bash "$here/gen-notices.sh" --out "$tmp/fresh-notice.md" >"$tmp/gen.log" 2>&1 || rc=$?
    if [ "$rc" != 0 ]; then
      echo "  note  fresh generation of the notice FAILED (exit $rc): $(tail -2 "$tmp/gen.log" | tr '\n' ' ')" >&2
      rm -f "$tmp/fresh-notice.md"
      regen_failed=1
    fi
  else
    echo "  note  cargo-about not found (set CARGO_ABOUT): the regeneration check of THIRD_PARTY_NOTICES.md is skipped (the offline order and crate-list checks still run)" >&2
  fi
fi
regen_failed=${regen_failed:-0}
have_toml() { command -v python3 >/dev/null 2>&1 && python3 -c 'import tomllib' >/dev/null 2>&1; }

# ---- tiny TOML readers (awk; the files are written in a fixed, simple layout) ---------------------------

# arr FILE SECTION KEY: the quoted strings of a (multi-line) array `KEY = [ ... ]` that sits in [SECTION]
# (SECTION empty = before the first table). Comments are ignored.
arr() {
  awk -v sec="$2" -v key="$3" '
    BEGIN { insec = (sec == "") }
    /^\[/ { s = $0; sub(/[ \t]*(#.*)?$/, "", s); insec = (s == "[" sec "]"); inarr = 0; next }
    insec {
      line = $0
      if (!inarr) { if (line !~ ("^" key "[ \t]*=[ \t]*\\[")) next; inarr = 1; sub(/^[^\[]*\[/, "", line) }
      sub(/#.*/, "", line)
      closed = (line ~ /\]/)
      while (match(line, /"[^"]*"/)) { print substr(line, RSTART + 1, RLENGTH - 2); line = substr(line, RSTART + RLENGTH) }
      if (closed) inarr = 0
    }' "$1" | sort -u
}

# policy_exceptions FILE: "crate@version<TAB>id,id" per [[exceptions]] block of licence-policy.toml
policy_exceptions() {
  awk '
    function flush() { if (c != "") print c "@" v "\t" a; c = ""; v = ""; a = "" }
    /^\[\[exceptions\]\]/ { flush(); inx = 1; next }
    /^\[/ { flush(); inx = 0; next }
    inx && /^crate[ \t]*=/ { s = $0; sub(/^[^"]*"/, "", s); sub(/".*/, "", s); c = s }
    inx && /^version[ \t]*=/ { s = $0; sub(/^[^"]*"/, "", s); sub(/".*/, "", s); v = s }
    inx && /^allow[ \t]*=/ { s = $0; sub(/#.*/, "", s); out = ""
      while (match(s, /"[^"]*"/)) { out = out (out == "" ? "" : ",") substr(s, RSTART + 1, RLENGTH - 2); s = substr(s, RSTART + RLENGTH) }
      a = out }
    END { flush() }' "$1" | sort
}

# deny_exceptions FILE: "crate@version<TAB>id,id" per inline-table exception of deny.toml
deny_exceptions() {
  awk '
    /^[ \t]*#/ { next }
    /^[ \t]*\{[ \t]*crate[ \t]*=.*allow[ \t]*=/ {
      s = $0; c = s; sub(/^[^"]*"/, "", c); sub(/".*/, "", c)
      a = s; sub(/^.*allow[ \t]*=[ \t]*\[/, "", a); sub(/\].*/, "", a)
      out = ""
      while (match(a, /"[^"]*"/)) { out = out (out == "" ? "" : ",") substr(a, RSTART + 1, RLENGTH - 2); a = substr(a, RSTART + RLENGTH) }
      print c "\t" out
    }' "$1" | sort
}

# lock_crates FILE: "name version" of every [[package]] of a Cargo.lock
lock_crates() {
  awk '
    /^\[\[package\]\]/ { n = ""; next }
    /^name = / { n = $3; gsub(/"/, "", n); next }
    /^version = / { if (n != "") { v = $3; gsub(/"/, "", v); print n " " v; n = "" } }' "$1" | sort -u
}

# ---- the checks ------------------------------------------------------------------------------------------

failures=()
fail() { failures+=("$1"); }

check_notices() {
  local r=$1 n="$1/$pub/THIRD_PARTY_NOTICES.md" lock="$1/agent/Cargo.lock" ex="$1/$pub/notice-lock-only.txt"
  if [ ! -s "$n" ]; then fail "N: $pub/THIRD_PARTY_NOTICES.md is missing or empty"; return; fi
  local size
  size=$(wc -c <"$n" | tr -d ' ')
  [ "$size" -gt 100000 ] || fail "N: THIRD_PARTY_NOTICES.md is only $size bytes (a notice with real licence texts is far larger)"
  local cr
  cr=$(grep -c 'Copyright' "$n" || true)
  [ "$cr" -ge 100 ] || fail "N: THIRD_PARTY_NOTICES.md has only $cr copyright lines (real licence texts carry them)"
  grep -q 'Mozilla Public License Version 2.0' "$n" || fail "N: the MPL-2.0 text is missing from THIRD_PARTY_NOTICES.md (option-ext)"
  grep -q 'Community Data License Agreement' "$n" || fail "N: the CDLA-Permissive-2.0 text is missing from THIRD_PARTY_NOTICES.md (webpki-roots)"
  grep -q 'Apache License' "$n" || fail "N: the Apache-2.0 text is missing from THIRD_PARTY_NOTICES.md"
  [ -f "$lock" ] || { fail "N: agent/Cargo.lock not found"; return; }
  lock_crates "$lock" | awk '$1 != "vezha-agent"' >"$tmp/lock.txt"
  if [ -f "$ex" ]; then
    grep -v '^[[:space:]]*#' "$ex" | grep -v '^[[:space:]]*$' | sort -u >"$tmp/lockonly.txt"
  else
    : >"$tmp/lockonly.txt"
    fail "N: $pub/notice-lock-only.txt is missing"
  fi
  # stale exemptions: a lock-only entry must still be in the lock
  local line
  while IFS= read -r line; do
    grep -qxF "$line" "$tmp/lock.txt" || fail "N: stale entry in notice-lock-only.txt (not in agent/Cargo.lock): $line"
  done <"$tmp/lockonly.txt"
  # the crates the notice names must be EXACTLY the lock minus the workspace crate and the lock-only crates:
  # the "Used by" lists of its licence blocks (notice_sort.py --crates), not a loose grep of the text
  comm -23 "$tmp/lock.txt" "$tmp/lockonly.txt" >"$tmp/expected.txt"
  if command -v python3 >/dev/null 2>&1; then
    python3 -I "$here/notice_sort.py" --crates "$n" 2>/dev/null | sort -u >"$tmp/noticed.txt" || true
    [ -s "$tmp/noticed.txt" ] || fail "N: cannot read the licence blocks of THIRD_PARTY_NOTICES.md (not the output of about.hbs?)"
    # canonical block order: two generations are byte-identical only when the order is fixed (gen-notices.sh)
    python3 -I "$here/notice_sort.py" --check "$n" 2>/dev/null ||
      fail "N: THIRD_PARTY_NOTICES.md is not in the canonical block order (regenerate it with scripts/public-export/gen-notices.sh)"
  else
    echo "  note  python3 not available: the exact crate list and the canonical order of the notice are not checked" >&2
    sed -n 's/^- \([^ ]*\) \([^ ]*\) .*/\1 \2/p; s/^- \([^ ]*\) \([^ ]*\)$/\1 \2/p' "$n" | sort -u >"$tmp/noticed.txt"
  fi
  comm -23 "$tmp/expected.txt" "$tmp/noticed.txt" >"$tmp/missing.txt"
  while IFS= read -r line; do
    [ -n "$line" ] && fail "N: crate missing from THIRD_PARTY_NOTICES.md: $line"
  done <"$tmp/missing.txt"
  if command -v python3 >/dev/null 2>&1; then
    comm -13 "$tmp/expected.txt" "$tmp/noticed.txt" >"$tmp/extra.txt"
    while IFS= read -r line; do
      [ -n "$line" ] && fail "N: THIRD_PARTY_NOTICES.md names a crate that is not in the build (lock-only or gone from agent/Cargo.lock): $line"
    done <"$tmp/extra.txt"
  fi
  grep -q '^- option-ext 0\.2\.0 (https://' "$n" || fail "N: option-ext has no source pointer line (MPL-2.0 duty)"
  # a fresh generation (cargo-about) must reproduce the committed bytes; $tmp/fresh-notice.md exists only when
  # cargo-about was found and ROOT is this repository
  if [ -s "$tmp/fresh-notice.md" ] && ! cmp -s "$tmp/fresh-notice.md" "$n"; then
    fail "N: THIRD_PARTY_NOTICES.md differs from a fresh generation (cargo-about 0.9.3 + notice_sort.py): regenerate it with scripts/public-export/gen-notices.sh"
  fi
}

# the e-mail addresses of third-party authors in the notice are excepted by hash-bound entries of
# scan-exceptions.txt: every I06 finding of the notice must be covered, and no entry may be left over
check_notice_exceptions() {
  local r=$1 n="$1/$pub/THIRD_PARTY_NOTICES.md" ex="$1/$pub/scan-exceptions.txt" d="$tmp/exc-scan" out line entries excepted
  [ -f "$n" ] || return 0
  [ -f "$ex" ] || { fail "N: $pub/scan-exceptions.txt is missing"; return; }
  rm -rf "$d"; mkdir -p "$d/$pub"
  cp "$n" "$d/$pub/THIRD_PARTY_NOTICES.md"
  out=$(bash "$here/scan.sh" --allow-unfilled-denylist --denylist /nonexistent --exceptions "$ex" --known /nonexistent "$d" 2>&1) || true
  while IFS= read -r line; do
    case "$line" in
      "FAIL  I06"*) fail "N: e-mail finding on the notice not covered by $pub/scan-exceptions.txt (a regenerated notice moved a line: run scripts/public-export/gen-notices.sh --update-exceptions after review): $line" ;;
      "excepted line changed"*) fail "N: $line" ;;
    esac
  done <<<"$out"
  entries=$(grep -c "^I06[[:space:]][[:space:]]*$pub/THIRD_PARTY_NOTICES\.md[[:space:]]" "$ex" || true)
  excepted=$(awk '$1 == "I06" && NF >= 6 { print $5 }' <<<"$out")
  [ "${excepted:-0}" = "$entries" ] ||
    fail "N: scan-exceptions.txt has $entries I06 entries for the notice but ${excepted:-0} still apply (stale entries: run scripts/public-export/gen-notices.sh --update-exceptions)"
}

check_deny() {
  local r=$1 d="$1/$pub/deny.toml" p="$1/$pub/licence-policy.toml" a="$1/$pub/about.toml" b="$1/ci/baselines/banned-crates.txt"
  [ -f "$d" ] || { fail "D: $pub/deny.toml is missing"; return; }
  [ -f "$p" ] || { fail "D: $pub/licence-policy.toml is missing"; return; }
  [ -f "$a" ] || { fail "D: $pub/about.toml is missing"; return; }
  if have_toml; then
    local f
    for f in "$d" "$a" "$p"; do
      python3 -I -B -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "$f" 2>/dev/null ||
        fail "D: $(basename "$f") does not parse as TOML"
    done
  else
    echo "  note  python3 >= 3.11 not available: TOML parse check skipped" >&2
  fi
  local s
  for s in graph licenses bans sources; do
    grep -q "^\[$s\]" "$d" || fail "D: deny.toml has no [$s] table"
  done
  ! grep -q '^\[advisories' "$d" || fail "D: deny.toml configures advisories (the RustSec gate is audit-gate.sh; one policy only)"
  grep -Eq '^unknown-registry[[:space:]]*=[[:space:]]*"deny"' "$d" || fail "D: deny.toml does not deny unknown registries"
  grep -Eq '^unknown-git[[:space:]]*=[[:space:]]*"deny"' "$d" || fail "D: deny.toml does not deny unknown git sources"
  grep -Eq '^all-features[[:space:]]*=[[:space:]]*true' "$d" || fail "D: deny.toml does not check all features"
  grep -Eq '^wildcards[[:space:]]*=[[:space:]]*"deny"' "$d" || fail "D: deny.toml does not deny wildcard (*) version requirements"
  deny_exceptions "$d" >"$tmp/deny-exc.txt"
  local c
  for c in option-ext@0.2.0 webpki-roots@1.0.12 ring@0.17.14 aws-lc-rs@1.19.0 aws-lc-sys@0.47.0; do
    grep -q "^$c"$'	' "$tmp/deny-exc.txt" || fail "D: deny.toml lacks the reviewed exception for $c"
  done
  if [ -f "$b" ]; then
    local name
    while IFS= read -r name; do
      grep -Eq "crate[[:space:]]*=[[:space:]]*\"$name\"" "$d" || fail "D: banned crate '$name' (ci/baselines/banned-crates.txt) is not in deny.toml [bans]"
    done < <(grep -v '^[[:space:]]*#' "$b" | grep -v '^[[:space:]]*$' | awk '{print $1}')
  else
    fail "D: ci/baselines/banned-crates.txt not found"
  fi

  # ---- consistency with the single source of truth ----
  arr "$p" policy allow >"$tmp/pol-allow.txt"
  arr "$d" licenses allow >"$tmp/deny-allow.txt"
  arr "$a" "" accepted >"$tmp/about-acc.txt"
  [ -s "$tmp/pol-allow.txt" ] || fail "C: could not read [policy] allow of licence-policy.toml"
  [ -s "$tmp/deny-allow.txt" ] || fail "C: could not read [licenses] allow of deny.toml"
  [ -s "$tmp/about-acc.txt" ] || fail "C: could not read accepted of about.toml"
  if ! cmp -s "$tmp/pol-allow.txt" "$tmp/deny-allow.txt"; then
    fail "C: deny.toml allow list differs from licence-policy.toml allow list: $(diff "$tmp/pol-allow.txt" "$tmp/deny-allow.txt" | grep '^[<>]' | tr '\n' ' ')"
  fi
  policy_exceptions "$p" >"$tmp/pol-exc.txt"
  if ! cmp -s <(cut -f1 "$tmp/pol-exc.txt") <(cut -f1 "$tmp/deny-exc.txt"); then
    fail "C: exception crates differ between licence-policy.toml and deny.toml: $(diff <(cut -f1 "$tmp/pol-exc.txt") <(cut -f1 "$tmp/deny-exc.txt") | grep '^[<>]' | tr '\n' ' ')"
  fi
  local ids ids2 crate id
  while IFS="$(printf '\t')" read -r crate ids; do
    ids2=$(awk -F'\t' -v c="$crate" '$1 == c { print $2 }' "$tmp/deny-exc.txt")
    for id in $(printf '%s' "$ids" | tr ',' ' '); do
      case ",$ids2," in *",$id,"*) ;; *) fail "C: policy exception $crate allows $id but deny.toml does not" ;; esac
    done
  done <"$tmp/pol-exc.txt"
  { cat "$tmp/deny-allow.txt"; cut -f2 "$tmp/deny-exc.txt" | tr ',' '\n'; } | grep -v '^$' | sort -u >"$tmp/deny-all-ids.txt"
  if ! cmp -s "$tmp/about-acc.txt" "$tmp/deny-all-ids.txt"; then
    fail "C: about.toml accepted differs from deny.toml allow + exception identifiers: $(diff "$tmp/about-acc.txt" "$tmp/deny-all-ids.txt" | grep '^[<>]' | tr '\n' ' ')"
  fi
  # copyleft identifiers (the deny globs of the policy) must not be allowed anywhere
  arr "$p" policy deny >"$tmp/pol-deny.txt"
  local g
  shopt -s nocasematch
  for id in $(cat "$tmp/deny-all-ids.txt" "$tmp/about-acc.txt" "$tmp/pol-allow.txt"); do
    while IFS= read -r g; do
      # shellcheck disable=SC2254
      case "$id" in $g) fail "D: copyleft/denied identifier '$id' (policy deny '$g') is allowed in deny.toml, about.toml or the policy allow list" ;; esac
    done <"$tmp/pol-deny.txt"
  done
  shopt -u nocasematch
  grep -q '{{{text}}}' "$1/$pub/about.hbs" 2>/dev/null || fail "D: about.hbs does not print the licence text unescaped ({{{text}}})"
}

# report files: every VEZHA-60 section of TESTING.md and the committed licence files and lists go through scan.sh:
# the secret-shape rules (C01..C09), the org/host/IP rules (I01/I03/I05) and the identity rules I06 (any
# non-placeholder e-mail address), I07 and I08 (git author addresses and domains, derived from the history of
# $idrepo when it has one). The generated notice is exempt from I06 ONLY: it carries third-party authors'
# addresses, covered by check_notice_exceptions.
check_report() {
  local r=$1 t="$1/rust-backend/TESTING.md" dir="$tmp/report-scan"
  rm -rf "$dir"; mkdir -p "$dir/$pub"
  if [ ! -f "$t" ]; then fail "R: rust-backend/TESTING.md not found"; return; fi
  awk '/^## / { on = ($0 ~ /^## VEZHA-60/) } on { print }' "$t" >"$dir/audit-section.md"
  grep -q '^## VEZHA-60 pre-publication audit' "$dir/audit-section.md" || { fail "R: TESTING.md has no '## VEZHA-60 pre-publication audit' section"; return; }
  grep -q '^## VEZHA-60 QA-fix batch' "$dir/audit-section.md" || fail "R: TESTING.md has no '## VEZHA-60 QA-fix batch' section"
  local f
  for f in deny.toml about.toml about.hbs THIRD_PARTY_NOTICES.md notice-lock-only.txt scrub-checklist.txt; do
    [ -f "$r/$pub/$f" ] && cp "$r/$pub/$f" "$dir/$pub/$f"
  done
  local out line path idargs=()
  [ -z "$idrepo" ] || idargs=(--git-identities "$idrepo")
  out=$(bash "$here/scan.sh" --allow-unfilled-denylist ${idargs[@]+"${idargs[@]}"} "$dir" 2>&1) || true
  while IFS= read -r line; do
    case "$line" in
      "FAIL  C0"* | "WARN  C0"* | "FAIL  I01"* | "FAIL  I03"* | "FAIL  I05"* | "FAIL  DENY"*)
        fail "R: secret-shaped or identity finding in the report files: $line" ;;
      "FAIL  I06"* | "FAIL  I07"* | "FAIL  I08"*)
        path=${line#FAIL  I0? }
        path=${path# }
        path=${path%:*}
        if [ "$path" = "$pub/THIRD_PARTY_NOTICES.md" ] && [ "${line:6:3}" = I06 ]; then continue; fi
        fail "R: identity finding (${line:6:3}: personal or private e-mail address, git author address or domain) in the report files: $line" ;;
    esac
  done <<<"$out"
}

# scrub-checklist.txt: nothing but `RULE path:line` (or `RULE 0`) after the header, no value, and every rule family
# the header names still has at least one entry or an explicit 0 line. The secret-shape and identity rules run
# over the file in check_report.
#
# The "token-like path" heuristic (AUDIT-3): a path is token-like when it holds a run of 32 or more characters of
# `[A-Za-z0-9_+=-]` (a path component or the part of one between dots), EXCEPT a run that is a snake_case NAME: only
# lowercase letters, digits and underscores, no `_`-separated word longer than 20 characters (so a run of 32 or more
# without an underscore, a digest or a pasted value, is never a name) and no word that looks like a hex token (12 or
# more characters of `[0-9a-f]` that hold both a digit and a letter). A
# test file named after what it checks (`container_sweep_qa2_socket_tests.rs`, 32 characters) is a name, not a value;
# a digest, a value-sized word, anything with a capital, a dash, a plus or an equals sign, or a hex run still is
# flagged. The program text is shared by `check_checklist` and by the self-test of the heuristic below.
longrun_awk='
    function hexish(w) { return length(w) >= 12 && w ~ /^[0-9a-f]+$/ && w ~ /[0-9]/ && w ~ /[a-f]/ }
    function snake_name(r,   n, i, w) {
      if (r !~ /^[a-z0-9_]+$/) return 0
      n = split(r, w, "_")
      for (i = 1; i <= n; i++) if (length(w[i]) > 20 || hexish(w[i])) return 0
      return 1
    }
    function longrun(s,   r) {
      while (match(s, /[A-Za-z0-9_+=-]+/)) {
        r = substr(s, RSTART, RLENGTH)
        if (RLENGTH >= 32 && !snake_name(r)) return 1
        s = substr(s, RSTART + RLENGTH)
      }
      return 0
    }'
check_checklist() {
  local f="$1/$pub/scrub-checklist.txt" res kind arg
  [ -f "$f" ] || { fail "C: $pub/scrub-checklist.txt is missing"; return; }
  res=$(awk "$longrun_awk"'
    /^#/ { if ($0 ~ /^#   [A-Z][A-Z0-9]*  /) { fam = substr($0, 5); sub(/  .*/, "", fam); if (!(fam in fams)) { fams[fam] = 1; nf++ } } next }
    /^[ \t]*$/ { next }
    $0 ~ /^[A-Z][A-Z0-9]+ [^ :]+:[0-9]+$/ { if (longrun($2)) { print "TOKEN " NR; next } cnt[$1]++; next }
    $0 ~ /^[A-Z][A-Z0-9]+ 0$/ { zero[$1] = 1; next }
    { print "FORMAT " NR }
    END {
      for (k in fams) { if (!cnt[k] && !zero[k]) print "FAMILY " k }
      for (k in cnt) { if (!(k in fams)) print "UNNAMED " k }
      for (k in zero) { if (cnt[k]) print "ZEROWITH " k }
      if (nf == 0) print "NOFAMILY x"
    }' "$f")
  while read -r kind arg; do
    case "$kind" in
      FORMAT) fail "C: scrub-checklist.txt line $arg is not 'RULE path:line' (a value, free text or a stray token? the content is not printed)" ;;
      TOKEN) fail "C: scrub-checklist.txt line $arg has a token-like path (32+ characters of one run)" ;;
      FAMILY) fail "C: scrub-checklist.txt: rule family $arg is named in the header but has no entry and no explicit '$arg 0' line (a deleted block?)" ;;
      UNNAMED) fail "C: scrub-checklist.txt: rule $arg has entries but is not named in the header" ;;
      ZEROWITH) fail "C: scrub-checklist.txt: rule $arg has an explicit 0 line and entries" ;;
      NOFAMILY) fail "C: scrub-checklist.txt: no rule family ('#   RULE  text') found in the header" ;;
    esac
  done <<<"$res"
}

check_all() { # check_all ROOT -> failures[]
  failures=()
  check_notices "$1"
  check_notice_exceptions "$1"
  check_deny "$1"
  check_checklist "$1"
  check_report "$1"
}

pass=0
bad=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
no() { bad=$((bad + 1)); printf '  FAIL  %s\n' "$1"; }

echo "== artefact checks on $root"
check_all "$root"
if [ "${#failures[@]}" -eq 0 ]; then
  ok "THIRD_PARTY_NOTICES, deny.toml, about.toml, policy consistency and report files are green"
else
  for m in "${failures[@]}"; do no "$m"; done
fi
[ "$regen_failed" = 0 ] || no "N: cargo-about is present but the fresh generation of the notice failed (see the note above)"
if [ -s "$tmp/fresh-notice.md" ]; then
  # determinism: a second generation must be byte-identical to the first (the order of cargo-about's hash maps must not show)
  if CARGO_ABOUT=$ca bash "$here/gen-notices.sh" --out "$tmp/fresh-notice2.md" >/dev/null 2>&1 && cmp -s "$tmp/fresh-notice.md" "$tmp/fresh-notice2.md"; then
    ok "two consecutive generations of the notice are byte-identical"
  else
    no "N: two consecutive generations of the notice differ (the generation is not byte-stable)"
  fi
fi
if [ "$checklist" = 1 ]; then
  if bash "$here/gen-scrub-checklist.sh" --check >"$tmp/chk.log" 2>&1; then
    ok "scrub-checklist.txt is reproduced exactly by gen-scrub-checklist.sh from the real export tree"
  else
    no "scrub-checklist.txt is not what gen-scrub-checklist.sh produces: $(tail -1 "$tmp/chk.log")"
  fi
fi

# ---- planted failures --------------------------------------------------------------------------------------
copy_tree() { # copy_tree DEST: the files the checks read
  local d=$1 f
  mkdir -p "$d/$pub" "$d/ci/baselines" "$d/agent" "$d/rust-backend"
  for f in deny.toml about.toml about.hbs THIRD_PARTY_NOTICES.md licence-policy.toml notice-lock-only.txt scrub-checklist.txt scan-exceptions.txt; do
    cp "$root/$pub/$f" "$d/$pub/$f"
  done
  cp "$root/ci/baselines/banned-crates.txt" "$d/ci/baselines/banned-crates.txt"
  cp "$root/agent/Cargo.lock" "$d/agent/Cargo.lock"
  cp "$root/rust-backend/TESTING.md" "$d/rust-backend/TESTING.md"
}

# planted NAME EXPECTED-REGEX MUTATION-FUNCTION: break one thing in a scratch copy; the check must go red
# and one message must match EXPECTED-REGEX
planted() {
  local name=$1 want=$2 mut=$3 d
  # a counter, never $RANDOM: a collision would plant the next defect in the copy of an earlier case
  plant_n=$((${plant_n:-0} + 1)); d="$tmp/plant-$plant_n"
  copy_tree "$d"
  idrepo=$idrepo_default
  "$mut" "$d"
  check_all "$d"
  idrepo=$idrepo_default
  local m hit=0
  for m in ${failures[@]+"${failures[@]}"}; do
    if printf '%s' "$m" | grep -Eq -- "$want"; then hit=1; break; fi
  done
  if [ "${#failures[@]}" -gt 0 ] && [ "$hit" = 1 ]; then
    ok "planted: $name -> red"
  elif [ "${#failures[@]}" -eq 0 ]; then
    no "planted: $name stayed GREEN"
  else
    no "planted: $name went red but not with /$want/ (got: ${failures[0]})"
  fi
}

# tokens are assembled at run time: this file carries no secret-shaped literal
tg() { printf '%s:%s' 123456789 "$(printf 'A%.0s' $(seq 1 35))"; }
ghtok() { printf 'ghp_%s' "$(printf 'a1%.0s' $(seq 1 18))"; }
pk() { printf -- '-----BEGIN %s %s-----' RSA 'PRIVATE KEY'; }

m_gpl_allowed() { sed -i 's/^    "Zlib",/    "Zlib",\n    "GPL-3.0-only",/' "$1/$pub/deny.toml"; }
m_gpl_crate_in_lock() { printf '\n[[package]]\nname = "planted-gpl"\nversion = "0.1.0"\n' >>"$1/agent/Cargo.lock"; }
m_notice_missing_crate() { sed -i '/^- ring 0\.17\.14 /d' "$1/$pub/THIRD_PARTY_NOTICES.md"; }
m_notice_missing_all_of_one() { sed -i '/^- option-ext 0\.2\.0 /d' "$1/$pub/THIRD_PARTY_NOTICES.md"; }
# in_audit FILE TEXT: TEXT on its own line directly below the heading of the VEZHA-60 audit section. (The report check
# reads the `## VEZHA-60` sections only, so a line appended at the END of TESTING.md is outside them as soon as another
# section is appended after the audit: the planted cases below would stay green for the wrong reason.)
in_audit() { T="$2" awk '{ print } /^## VEZHA-60 pre-publication audit/ { print ""; print ENVIRON["T"] }' "$1" >"$1.new" && mv "$1.new" "$1"; }
m_secret_in_report() { in_audit "$1/rust-backend/TESTING.md" "bot token for the record: $(tg)"; }
m_secret_gh_in_report() { in_audit "$1/rust-backend/TESTING.md" "Secret: $(ghtok)"; }
m_key_in_notice() { printf '\n%s\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n' "$(pk)" >>"$1/$pub/THIRD_PARTY_NOTICES.md"; }
m_exception_removed() { sed -i '/crate = "option-ext@0.2.0"/d' "$1/$pub/deny.toml"; }
m_policy_drift() { sed -i 's/^    "Zlib",/    "Zlib",\n    "MPL-1.1",/' "$1/$pub/licence-policy.toml"; }
m_deny_allow_dropped() { sed -i '0,/^    "ISC",/{/^    "ISC",/d}' "$1/$pub/deny.toml"; }
m_ban_removed() { sed -i '/crate = "chrono"/d' "$1/$pub/deny.toml"; }
m_about_cdla_dropped() { sed -i '/^    "CDLA-Permissive-2.0",/d' "$1/$pub/about.toml"; }
m_notice_mpl_text_gone() { sed -i 's/Mozilla Public License Version 2\.0/Some other text/g' "$1/$pub/THIRD_PARTY_NOTICES.md"; }
m_stale_exemption() { printf 'planted-crate-that-left 9.9.9\n' >>"$1/$pub/notice-lock-only.txt"; }
m_section_deleted() { sed -i 's/^## VEZHA-60 pre-publication audit/## renamed section/' "$1/rust-backend/TESTING.md"; }
m_toml_broken() { printf '\n[licenses\nallow = \n' >>"$1/$pub/deny.toml"; }
m_wildcards_allowed() { sed -i 's/^wildcards = "deny"/wildcards = "allow"/' "$1/$pub/deny.toml"; }
# notice: block order, a crate that is not in the build, an edited text, a moved line (exceptions), a stale exception
m_notice_table_reordered() { awk '/^\|---/ { print; inrows = 1; next } inrows && /^\| / { rows[++n] = $0; next } inrows { for (i = n; i >= 1; i--) print rows[i]; inrows = 0 } { print }' "$1/$pub/THIRD_PARTY_NOTICES.md" >"$1/n.tmp" && mv "$1/n.tmp" "$1/$pub/THIRD_PARTY_NOTICES.md"; }
m_notice_zerocopy_derive_back() { sed -i '0,/^Used by:$/s//Used by:\n- zerocopy-derive 0.8.63 (https:\/\/example.invalid)/' "$1/$pub/THIRD_PARTY_NOTICES.md"; }
m_notice_text_edited() { sed -i '0,/Permission is hereby granted/s//Permission is hereby denied/' "$1/$pub/THIRD_PARTY_NOTICES.md"; }
m_notice_line_moved() { sed -i '1s/^/a new first line\n/' "$1/$pub/THIRD_PARTY_NOTICES.md"; }
m_notice_exception_stale() {
  local n
  n=$(grep -m1 "^I06  $pub/THIRD_PARTY_NOTICES.md" "$1/$pub/scan-exceptions.txt" | awk '{ print $3 }')
  sed -i "${n}s/.*/Copyright (c) the authors/" "$1/$pub/THIRD_PARTY_NOTICES.md"
}
# scrub-checklist.txt and the report files
m_chk_password_appended() { sed -i '0,/^C09 /s/^\(C09 .*\)$/\1 hunter2correcthorse/' "$1/$pub/scrub-checklist.txt"; }
m_chk_value_only() { printf '%s\n' "$(tg)" >>"$1/$pub/scrub-checklist.txt"; }
m_chk_value_in_path() { printf 'T01 agent/%s:12\n' "$(printf 'x7%.0s' $(seq 1 20))" >>"$1/$pub/scrub-checklist.txt"; }
m_chk_email_comment() { printf '# reviewed by %s@%s\n' jane.doe private-corp.net >>"$1/$pub/scrub-checklist.txt"; }
m_chk_family_deleted() { sed -i '/^T01 /d' "$1/$pub/scrub-checklist.txt"; }
m_chk_family_zero_and_entries() { printf 'T01 0\n' >>"$1/$pub/scrub-checklist.txt"; }
m_report_private_email() { in_audit "$1/rust-backend/TESTING.md" "Contact for the employer question: jane.doe@private-corp.net"; }
mkidrepo() { # mkidrepo DEST ADDRESS: a git repository whose only commit is authored by ADDRESS
  git init -q "$1" >/dev/null 2>&1
  git -C "$1" -c user.name=planted -c user.email="$2" commit -q --allow-empty -m planted >/dev/null 2>&1
}
m_report_git_address() { mkidrepo "$1/idrepo" "ci-dev@internal-corp.test" && idrepo="$1/idrepo"; in_audit "$1/rust-backend/TESTING.md" "written by ci-dev@internal-corp.test"; }
m_report_git_domain() { mkidrepo "$1/idrepo" "ci-dev@internal-corp.test" && idrepo="$1/idrepo"; in_audit "$1/rust-backend/TESTING.md" "mailbox domain internal-corp.test noted"; }
m_policy_version_drift() { sed -i 's/crate = "webpki-roots@1.0.12"/crate = "webpki-roots@1.0.99"/' "$1/$pub/deny.toml"; }

if [ "$selftest" = 1 ]; then
  echo "== planted failures (each must turn the check red)"
  planted "GPL identifier added to the deny.toml allow list" "copyleft/denied identifier 'GPL-3.0-only'" m_gpl_allowed
  planted "GPL crate appears in Cargo.lock without a notice" "crate missing from THIRD_PARTY_NOTICES.md: planted-gpl 0.1.0" m_gpl_crate_in_lock
  planted "notice loses ring" "crate missing from THIRD_PARTY_NOTICES.md: ring 0.17.14" m_notice_missing_crate
  planted "notice loses option-ext (MPL source pointer)" "option-ext" m_notice_missing_all_of_one
  planted "Telegram-shaped token in the report" "R: secret-shaped.*C02" m_secret_in_report
  planted "GitHub-token-shaped string in the report" "R: secret-shaped.*C03" m_secret_gh_in_report
  planted "private key header in the notice file" "R: secret-shaped.*C01" m_key_in_notice
  planted "option-ext exception removed from deny.toml" "lacks the reviewed exception for option-ext@0.2.0" m_exception_removed
  planted "policy allow list drifts from deny.toml" "allow list differs" m_policy_drift
  planted "deny.toml drops ISC" "allow list differs" m_deny_allow_dropped
  planted "chrono ban removed from deny.toml" "banned crate 'chrono'" m_ban_removed
  planted "about.toml loses CDLA-Permissive-2.0" "about.toml accepted differs" m_about_cdla_dropped
  planted "MPL-2.0 text missing from the notice" "MPL-2.0 text is missing" m_notice_mpl_text_gone
  planted "stale lock-only exemption" "stale entry in notice-lock-only" m_stale_exemption
  planted "audit section missing from TESTING.md" "no '## VEZHA-60 pre-publication audit' section" m_section_deleted
  planted "webpki-roots pin drifts between policy and deny.toml" "exception crates differ" m_policy_version_drift
  planted "deny.toml allows wildcard requirements again" "does not deny wildcard" m_wildcards_allowed
  planted "notice summary table loses the canonical order" "not in the canonical block order" m_notice_table_reordered
  planted "zerocopy-derive (lock-only, cfg(any())) is named in the notice again" "not in the build.*zerocopy-derive" m_notice_zerocopy_derive_back
  planted "notice line moves (regenerated notice): the e-mail exceptions stop applying" "e-mail finding on the notice not covered" m_notice_line_moved
  planted "an e-mail exception is left over after its line changed" "still apply \(stale entries" m_notice_exception_stale
  if [ -s "$tmp/fresh-notice.md" ]; then
    planted "a licence text of the notice is edited by hand" "differs from a fresh generation" m_notice_text_edited
  else
    echo "  skip  planted: hand-edited licence text (no cargo-about: the regeneration comparison did not run)"
  fi
  planted "password appended to a checklist entry" "scrub-checklist.txt line [0-9]+ is not" m_chk_password_appended
  planted "checklist line that is only a value" "scrub-checklist.txt line [0-9]+ is not" m_chk_value_only
  planted "value-sized token as a checklist path" "token-like path" m_chk_value_in_path
  planted "private e-mail address in a checklist comment" "R: identity finding.*I06" m_chk_email_comment
  planted "a whole rule block deleted from the checklist" "rule family T01 is named in the header" m_chk_family_deleted
  planted "checklist rule with an explicit 0 line AND entries" "T01 has an explicit 0 line and entries" m_chk_family_zero_and_entries
  planted "private e-mail address in the audit report section" "R: identity finding.*I06" m_report_private_email
  if command -v git >/dev/null 2>&1; then
    planted "git author address in the audit report section" "R: identity finding.*I07" m_report_git_address
    planted "git author domain in the audit report section" "R: identity finding.*I08" m_report_git_domain
  else
    echo "  skip  planted: git author address and domain in the report (git not available)"
  fi
  if have_toml; then
    planted "deny.toml is not valid TOML" "deny.toml does not parse" m_toml_broken
  else
    echo "  skip  planted: invalid TOML (python3 >= 3.11 not available)"
  fi

  # the heuristic of check C on its own (AUDIT-3): which paths it calls token-like. `flag` runs the program text that
  # check_checklist uses on ONE path.
  echo "== self-test of the token-like path heuristic (check C)"
  flag() { printf '%s\n' "$1" | awk "$longrun_awk"' { print (longrun($0) ? "flagged" : "clean") }'; }
  heur() { # heur EXPECTED PATH WHY
    local got
    got=$(flag "$2")
    if [ "$got" = "$1" ]; then ok "heuristic: $3 -> $1"; else no "heuristic: $3: expected $1, got $got ($2)"; fi
  }
  # true positives: the shapes of a pasted value
  heur flagged "agent/src/0123456789abcdef0123456789abcdef.rs" "a 32-digit hex digest as a file stem"
  heur flagged "agent/src/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.rs" "a SHA-256 hex digest"
  heur flagged "agent/x7x7x7x7x7x7x7x7x7x7x7x7x7x7x7x7x7x7x7x7:12" "the value-sized lowercase run of the planted check (no underscore)"
  heur flagged "agent/src/token_0123456789abcdef0123_89abcdef01234567.rs" "hex words joined by underscores"
  heur flagged "agent/src/aaaa_bbbbbbbbbbbbbbbbbbbbbbbbb_cccc.rs" "one 25-character word inside an underscore name"
  heur flagged "agent/src/ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789.rs" "a mixed-case token with one long word"
  heur flagged "agent/src/Ab1Cd2Ef3Gh4_Ij5Kl6Mn7Op8_Qr9St0Uv1Wx2.rs" "a mixed-case token in short words joined by underscores"
  heur flagged "agent/src/QWxhZGRpbjpvcGVuIHNlc2FtZQ+QWxhZGRpbjpvcGVuIHNlc2FtZQ==.rs" "a base64 text (+ and =)"
  heur flagged "agent/src/a-name-with-dashes-that-is-quite-long-indeed.rs" "a dashed run of 32 or more (not an underscore name)"
  heur flagged "agent/src/a-name-with-dashes_that-is-quite-long_indeed.rs" "dashed words joined by underscores"
  # false positives seen: names of test files and snapshots made of lowercase words, digits and underscores
  heur clean "agent/src/process/container_sweep_qa2_socket_tests.rs" "the 32-character stem that tripped check C (E-CONT-2 QA)"
  heur clean "rust-backend/crates/vezha-adapter-smtp/tests/qa_audit3_group_name_in_mail.rs" "a 32-plus-character QA test name with qa3 in it"
  heur clean "agent/src/vnc/rdp_host/qa_p521_ecdsa_windows_graph_tests.rs" "a long snake_case test name with digits"
  heur clean "rust-backend/crates/vezha-backend/snapshots/alerts/create_group_accepts_an_empty_name_and_a_negative_cooldown.snap" "a snapshot named after its case"
  heur clean "agent/src/short.rs" "a short path"
  heur clean "agent/src/a1b2c3d4_e5f6a7b8_c9d0e1f2_deadbeef.rs" "hex words of 8 characters in an underscore name stay a name"
  # the boundaries of every limit (AUDIT-3 QA: eight mutants of the program text survived the cases above, each limit moved by a few characters)
  heur clean "agent/src/abcdefghijklmnopqrst_abcdefghijklmnopqrst.rs" "two words of exactly 20 characters are the largest a name has"
  heur flagged "agent/src/abcdefghijklmnopqrstu_abcdefghijklmnopqrstu.rs" "two words of 21 characters"
  heur flagged "agent/src/abcdefghijklmnopqrstuvwx_a_b_c_d_e.rs" "a word of 24 characters"
  heur flagged "agent/src/aaa_0123456789ab_cccccccccccccccccc.rs" "a 12-character hex word with digits and letters"
  heur clean "agent/src/aaaa_0123456789a_cccccccccccccccccc_x.rs" "an 11-character word that looks like hex is not one"
  heur clean "agent/src/abcdefabcdefabcd_wordy_names_here_ok.rs" "a 16-character word of the letters a-f with no digit is a word"
  heur clean "agent/src/0123456789abcdef0123456789abcde.rs" "31 characters: below the length at which a run is looked at"
  heur clean "agent/src/snapshot_20261212153045_run_results_for_x.snap" "a 14-digit word (a timestamp) in a name"
  heur flagged "agent/src/abcdefgh+ijklmnop_qrstuvwx=yz012345_67890abcd.rs" "lowercase words with a plus and an equals sign"
fi

# ---- optional: the real cargo-deny run and a planted GPL dependency --------------------------------------------
if [ "$cargo" = 1 ]; then
  echo "== cargo-deny on agent/"
  deny=${CARGO_DENY:-}
  [ -n "$deny" ] || deny=$(command -v cargo-deny 2>/dev/null || true)
  [ -n "$deny" ] || { [ -x /target/r8p60/tools/bin/cargo-deny ] && deny=/target/r8p60/tools/bin/cargo-deny; }
  if [ -z "$deny" ]; then
    no "--cargo given but cargo-deny was not found (set CARGO_DENY)"
  else
    echo "  using $("$deny" --version)"
    if (cd "$root" && "$deny" --manifest-path agent/Cargo.toml --config $pub/deny.toml --locked check licenses bans sources >/dev/null 2>&1); then
      ok "cargo deny check licenses bans sources passes on agent/ with the committed deny.toml"
    else
      no "cargo deny check licenses bans sources FAILS on agent/"
    fi
    pl="$tmp/cargo-plant"
    mkdir -p "$pl/gplcrate/src" "$pl/$pub"
    cp -r "$root/agent" "$pl/agent"
    [ ! -d "$root/proto" ] || cp -r "$root/proto" "$pl/proto"
    cp "$root/$pub/deny.toml" "$pl/$pub/deny.toml"
    printf '[package]\nname = "planted-gpl"\nversion = "0.1.0"\nedition = "2021"\nlicense = "GPL-3.0-only"\n' >"$pl/gplcrate/Cargo.toml"
    echo 'pub fn x() {}' >"$pl/gplcrate/src/lib.rs"
    sed -i 's#^\[dependencies\]#[dependencies]\nplanted-gpl = { path = "../gplcrate" }#' "$pl/agent/Cargo.toml"
    if (cd "$pl" && "$deny" --manifest-path agent/Cargo.toml --config $pub/deny.toml check licenses >/dev/null 2>&1); then
      no "planted GPL-3.0-only dependency was ACCEPTED by cargo deny"
    else
      ok "planted: GPL-3.0-only path dependency -> cargo deny check licenses red"
    fi
    sed -i '/^planted-gpl/d' "$pl/agent/Cargo.toml"
    sed -i 's#^\[dependencies\]#[dependencies]\nchrono = "0.4"#' "$pl/agent/Cargo.toml"
    if (cd "$pl" && "$deny" --manifest-path agent/Cargo.toml --config $pub/deny.toml check bans >/dev/null 2>&1); then
      no "planted banned crate (chrono) was ACCEPTED by cargo deny"
    else
      ok "planted: banned crate chrono -> cargo deny check bans red"
    fi
  fi
fi

echo
echo "== $pass passed, $bad failed"
[ "$bad" -eq 0 ]
