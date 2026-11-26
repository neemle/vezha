#!/usr/bin/env bash
# Regenerates the body of ci/public-export/scrub-checklist.txt from the REAL export tree (pre-publication audit
# VEZHA-60). Private-side tooling: NOT exported (the checklist is not either).
#
#   gen-scrub-checklist.sh [--rev REV] [--tree DIR] [--file FILE] [--check]
#
#   --rev REV    revision to export (default HEAD); needs git and the working-tree allow-list, like export.sh
#   --tree DIR   use an export tree that already exists instead of exporting (no git needed)
#   --file FILE  the checklist (default ci/public-export/scrub-checklist.txt). Its leading comment block (the
#                header with the rule families) is kept as it is; everything below it is regenerated.
#   --check      do not write: exit 1 when the committed body differs from a fresh generation
#
# The body is `RULE path:line` per finding (NEVER a matched value), sorted by rule, path and line, plus a
# `RULE 0` line for a family named in the header that has no finding. Two runs on the same tree are
# byte-identical. The rules are the scan.sh rules (scan-derived: C09 D01 D02 D03 I02 I05 R01 T01, with the
# test-fixture private IPs I05 listed as I05T) and targeted greps (below). A finding that moves shows up as a diff.
#
# Needs bash, git (unless --tree), grep, awk, sed, sort.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
rev=HEAD
tree=""
file="$root/ci/public-export/scrub-checklist.txt"
check=0

die() { echo "gen-scrub-checklist.sh: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --rev) shift; [ $# -gt 0 ] || die "--rev needs a revision"; rev=$1 ;;
    --tree) shift; [ $# -gt 0 ] || die "--tree needs a directory"; tree=$1 ;;
    --file) shift; [ $# -gt 0 ] || die "--file needs a file"; file=$1 ;;
    --check) check=1 ;;
    -h | --help) sed -n '2,/^# Needs bash/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
[ -f "$file" ] || die "not a file: $file"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
T=$(printf '\t')

if [ -z "$tree" ]; then
  tree="$tmp/export"
  bash "$here/export.sh" --rev "$rev" --no-scan --no-identities "$tree" >"$tmp/export.log" 2>&1 || { tail -5 "$tmp/export.log" >&2; die "export failed"; }
fi
[ -d "$tree" ] || die "not a directory: $tree"

# header = the leading comment block of the checklist
awk '/^#/ { print; next } { exit }' "$file" >"$tmp/header.txt"
sed -n 's/^#   \([A-Z][A-Z0-9]*\)  .*/\1/p' "$tmp/header.txt" | sort -u >"$tmp/families.txt"
[ -s "$tmp/families.txt" ] || die "no rule family found in the header of $file (lines like '#   T01  text')"

raw="$tmp/raw.tsv" # rule, path, line
: >"$raw"

# 1. scan-derived rules (scan.sh -v over the export tree: no exceptions, no ratchet, nothing held back)
bash "$here/scan.sh" -v --allow-unfilled-denylist --denylist /nonexistent --exceptions /nonexistent --known /nonexistent "$tree" >"$tmp/scan.txt" 2>&1 || true
grep -qE '^RESULT: ' "$tmp/scan.txt" || { tail -5 "$tmp/scan.txt" >&2; die "scan.sh did not finish"; }
for r in C09 D01 D02 D03 I02 I05 R01 T01; do
  name=$r
  [ "$r" != I05 ] || name=I05T
  grep -E "^(FAIL|WARN)  $r  " "$tmp/scan.txt" | awk -v n="$name" '{ split($3, a, ":"); print n "\t" a[1] "\t" a[2] }' >>"$raw" || true
done

# 2. targeted greps over the tree (the generated notice is third-party text and not part of these lists)
g() { # g RULE DIR ERE [grep options]: every matching line as RULE, path, line
  local rule=$1 dir=$2 re=$3
  shift 3
  (cd "$tree" && [ -d "$dir" ] && grep -rnIE "$@" --exclude=THIRD_PARTY_NOTICES.md -e "$re" "$dir" 2>/dev/null || true) |
    awk -F: -v r="$rule" '{ p = $1; sub(/^\.\//, "", p); print r "\t" p "\t" $2 }' >>"$raw"
}
g H01 . '[A-Za-z0-9-]+\.vezha\.io'
g K01 . 'SIGNING_PUBKEY_HEX'
g M01 . '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]*(example|noreply)[A-Za-z0-9.-]*'
g O01 .github 'XSFX_REPO:'
g P01 proto 'legacy|admission' -i
g P02 . 'csharp_namespace'
g X01 . '(^|[^A-Za-z])task\.md'
g H02 . 'io\.vezha\.'
g X02 . '/home/[A-Za-z_-]+'
# C10: a URL whose user part carries a password (scheme://user:pw@host) that rule C09 does not list
g C10x . '[a-z][a-z0-9+.-]*://[^/[:space:]"@]+:[^/[:space:]"@]*@'
awk -F'\t' '$1 == "C10x" { print $2 "\t" $3 > "'"$tmp"'/c10all.tsv" }' "$raw"
awk -F'\t' '$1 == "C09" { print $2 "\t" $3 }' "$raw" | sort -u >"$tmp/c09.tsv"
sort -u "$tmp/c10all.tsv" 2>/dev/null | { grep -vxF -f "$tmp/c09.tsv" || true; } | awk -F'\t' '{ print "C10\t" $1 "\t" $2 }' >>"$raw"
awk -F'\t' '$1 != "C10x"' "$raw" >"$raw.2"

# 3. every emitted rule must be named in the header; a family without a finding gets an explicit 0 line
cut -f1 "$raw.2" | sort -u >"$tmp/emitted.txt"
while IFS= read -r r; do
  grep -qxF "$r" "$tmp/families.txt" || die "rule $r has findings but is not named in the header of $file: add a '#   $r  text' line"
done <"$tmp/emitted.txt"
{ cat "$raw.2"; comm -13 "$tmp/emitted.txt" "$tmp/families.txt" | awk '{ print $1 "\t\t0" }'; } |
  LC_ALL=C sort -u -t "$T" -k1,1 -k2,2 -k3,3n |
  awk -F'\t' '{ if ($2 == "") print $1 " 0"; else print $1 " " $2 ":" $3 }' >"$tmp/body.txt"

new="$tmp/new.txt"
{ cat "$tmp/header.txt"; cat "$tmp/body.txt"; } >"$new"
if [ "$check" = 1 ]; then
  if cmp -s "$new" "$file"; then
    echo "gen-scrub-checklist.sh: $file is reproduced exactly ($(wc -l <"$tmp/body.txt" | tr -d ' ') entry lines)"
  else
    echo "gen-scrub-checklist.sh: FAIL $file differs from a fresh generation ($(diff "$new" "$file" | grep -c '^[<>]') differing lines): regenerate it with gen-scrub-checklist.sh" >&2
    exit 1
  fi
else
  cp "$new" "$file"
  echo "gen-scrub-checklist.sh: wrote $file ($(wc -l <"$tmp/body.txt" | tr -d ' ') entry lines)"
fi
