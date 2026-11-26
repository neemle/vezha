#!/usr/bin/env bash
# Checks the committed audit artefacts of the public client repository and proves each check can fail
# (pre-publication audit: licence artefacts and report files). No network, no cargo needed for the default run.
#
#   test-audit-artefacts.sh [options] [ROOT]
#
# Options
#   --no-selftest   check the artefacts only; skip the planted failures
#   --cargo         also run `cargo deny check licenses bans sources` on agent/ and a planted GPL dependency
#                   (needs cargo-deny, found on PATH, in $CARGO_DENY or in /target/r8p60/tools/bin, and the
#                   cargo registry; use the build container)
#   ROOT            tree to check (default: the repository this script lives in)
#
# What is checked (each message starts with FAIL):
#   N  ci/public-export/THIRD_PARTY_NOTICES.md exists, is large enough, carries copyright lines, the MPL-2.0
#      and CDLA-Permissive-2.0 texts, and names EVERY crate of agent/Cargo.lock (name and version) except the
#      workspace crate and the lock-only crates of ci/public-export/notice-lock-only.txt (whose entries must
#      still exist in the lock: no stale exemption)
#   D  deny.toml: parses (python3 >= 3.11), has [graph] [licenses] [bans] [sources], no [advisories], the five
#      reviewed exceptions (option-ext, webpki-roots, ring, aws-lc-rs, aws-lc-sys), every crate of
#      ci/baselines/banned-crates.txt in [bans], unknown registries and git sources denied, no copyleft
#      identifier anywhere in an allow list
#   C  consistency: deny.toml allow == licence-policy.toml allow; the exception crates and versions are the
#      same; the identifiers of a policy exception are inside the deny.toml exception; about.toml accepted ==
#      deny allow + exception identifiers
#   R  the `## VEZHA-60 pre-publication audit` section of rust-backend/TESTING.md exists and, together with
#      the committed licence files, passes the secret-shape rules of scan.sh (C01..C09 token, key, JWT,
#      credential assignment, URL credential; I01/I03/I05 org names, hosts, private IPs)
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

while [ $# -gt 0 ]; do
  case "$1" in
    --no-selftest) selftest=0 ;;
    --cargo) cargo=1 ;;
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
  # every other crate must have a notice line "- name version ..."
  sed -n 's/^- \([^ ]*\) \([^ ]*\) .*/\1 \2/p; s/^- \([^ ]*\) \([^ ]*\)$/\1 \2/p' "$n" | sort -u >"$tmp/noticed.txt"
  comm -23 "$tmp/lock.txt" "$tmp/lockonly.txt" | comm -23 - "$tmp/noticed.txt" >"$tmp/missing.txt"
  while IFS= read -r line; do
    [ -n "$line" ] && fail "N: crate missing from THIRD_PARTY_NOTICES.md: $line"
  done <"$tmp/missing.txt"
  grep -q '^- option-ext 0\.2\.0 (https://' "$n" || fail "N: option-ext has no source pointer line (MPL-2.0 duty)"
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

# report files: the VEZHA-60 section of TESTING.md and the committed licence files go through scan.sh
check_report() {
  local r=$1 t="$1/rust-backend/TESTING.md" dir="$tmp/report-scan"
  rm -rf "$dir"; mkdir -p "$dir/$pub"
  if [ ! -f "$t" ]; then fail "R: rust-backend/TESTING.md not found"; return; fi
  awk '/^## VEZHA-60 pre-publication audit/ { on = 1; print; next } on && /^## / { exit } on { print }' "$t" >"$dir/audit-section.md"
  [ -s "$dir/audit-section.md" ] || { fail "R: TESTING.md has no '## VEZHA-60 pre-publication audit' section"; return; }
  local f
  for f in deny.toml about.toml about.hbs THIRD_PARTY_NOTICES.md notice-lock-only.txt scrub-checklist.txt; do
    [ -f "$r/$pub/$f" ] && cp "$r/$pub/$f" "$dir/$pub/$f"
  done
  local out line
  out=$(bash "$here/scan.sh" --allow-unfilled-denylist "$dir" 2>&1) || true
  while IFS= read -r line; do
    case "$line" in
      "FAIL  C0"* | "WARN  C0"* | "FAIL  I01"* | "FAIL  I03"* | "FAIL  I05"* | "FAIL  DENY"*)
        fail "R: secret-shaped or identity finding in the report files: $line" ;;
    esac
  done <<<"$out"
}

check_all() { # check_all ROOT -> failures[]
  failures=()
  check_notices "$1"
  check_deny "$1"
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

# ---- planted failures --------------------------------------------------------------------------------------
copy_tree() { # copy_tree DEST: the files the checks read
  local d=$1 f
  mkdir -p "$d/$pub" "$d/ci/baselines" "$d/agent" "$d/rust-backend"
  for f in deny.toml about.toml about.hbs THIRD_PARTY_NOTICES.md licence-policy.toml notice-lock-only.txt scrub-checklist.txt; do
    cp "$root/$pub/$f" "$d/$pub/$f"
  done
  cp "$root/ci/baselines/banned-crates.txt" "$d/ci/baselines/banned-crates.txt"
  cp "$root/agent/Cargo.lock" "$d/agent/Cargo.lock"
  cp "$root/rust-backend/TESTING.md" "$d/rust-backend/TESTING.md"
}

# planted NAME EXPECTED-REGEX MUTATION-FUNCTION: break one thing in a scratch copy; the check must go red
# and one message must match EXPECTED-REGEX
planted() {
  local name=$1 want=$2 mut=$3 d="$tmp/plant-$RANDOM"
  copy_tree "$d"
  "$mut" "$d"
  check_all "$d"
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
m_secret_in_report() { printf '\nbot token for the record: %s\n' "$(tg)" >>"$1/rust-backend/TESTING.md"; }
m_secret_gh_in_report() { printf '\nSecret: %s\n' "$(ghtok)" >>"$1/rust-backend/TESTING.md"; }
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
  if have_toml; then
    planted "deny.toml is not valid TOML" "deny.toml does not parse" m_toml_broken
  else
    echo "  skip  planted: invalid TOML (python3 >= 3.11 not available)"
  fi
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
