#!/usr/bin/env bash
# A careless re-recording cannot hide a wire change (VEZHA-59 M5b, finding F5 of the M5 QA).
#
#   check-conformance-changes.sh [--repo DIR] [--base REV]
#
# The frames of proto/conformance are evidence of what an agent in the field sends or accepts. Adding a frame is free;
# a frame whose bytes CHANGED, or that was REMOVED, is a wire change. This script compares proto/conformance with the base
# of the change and fails when an existing *.frame.hex changed or disappeared without BOTH
#   1. a different proto/CONTRACT_VERSION than the base has, and
#   2. one row for the frame in proto/conformance/CHANGES.md that this change adds (not one that the base already has),
#      `| <frame name> | <the new CONTRACT_VERSION> | <reason> |`.
# A frame that is new needs no row. Carriage returns are not bytes of a frame (a CRLF checkout is no change).
#
# The base is, in this order: --base REV; the merge base of $BASE_REF (default origin/main) and HEAD; the merge base of
# `main` and HEAD; and, when HEAD is that base itself (a commit on the main branch), the previous commit. The comparison is
# base against the WORKING TREE, so an uncommitted edit is checked as well. When there is no base to compare with (not a
# git work tree, a shallow clone without history, a first commit, no proto/conformance) the script says SKIPPED and
# exits 0: the pull request job `baseline-guard` has the full history and runs it through baseline-guard.sh, which is
# where it cannot skip; a shallow Rust job (check-ci-guards.sh runs it too) skips.
#
# Exit 0 = nothing changed, only additions, or every change is accounted for (or SKIPPED); 1 = an unaccounted change
# (one line per frame); 2 = usage error. Needs bash, git, sed, awk, tr, cmp (no GNU-only option; bash 3.2 compatible).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

repo=$(cd "$(dirname "$0")/../.." && pwd)
base=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) [ $# -ge 2 ] || { echo "check-conformance-changes: --repo needs a directory" >&2; exit 2; }; repo=$2; shift ;;
    --base) [ $# -ge 2 ] || { echo "check-conformance-changes: --base needs a revision" >&2; exit 2; }; base=$2; shift ;;
    -h | --help) sed -n '2,/^# Exit 0/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    *) echo "check-conformance-changes: unknown argument '$1'" >&2; exit 2 ;;
  esac
  shift
done

skip() { echo "check-conformance-changes: SKIPPED: $*"; exit 0; }

[ -d "$repo" ] || { echo "check-conformance-changes: '$repo' is not a directory" >&2; exit 2; }
cd "$repo"
dir=proto/conformance
changes=$dir/CHANGES.md
version_file=proto/CONTRACT_VERSION

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || skip "not a git work tree (no base to compare with)"
[ -d "$dir" ] || skip "no $dir in this tree"

if [ -z "$base" ]; then
  head_commit=$(git rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null) || skip "no commit yet"
  for ref in "${BASE_REF:-origin/main}" main; do
    git rev-parse --verify --quiet "${ref}^{commit}" >/dev/null 2>&1 || continue
    mb=$(git merge-base "$ref" HEAD 2>/dev/null) || continue
    if [ "$mb" != "$head_commit" ]; then
      base=$mb
      break
    fi
  done
  if [ -z "$base" ]; then
    # HEAD is on the main branch itself (or no main branch is known): the previous commit is the base
    base=$(git rev-parse --verify --quiet 'HEAD~1^{commit}' 2>/dev/null) || skip "no merge base with the main branch and no previous commit (a shallow clone? fetch the history)"
  fi
else
  git rev-parse --verify --quiet "${base}^{commit}" >/dev/null 2>&1 || { echo "check-conformance-changes: --base '$base' is not a commit here" >&2; exit 2; }
  base=$(git rev-parse --verify "${base}^{commit}")
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export base

# the frames of the base and of the tree, by name: the status of each frame the base had
git ls-tree --name-only "$base" -- "$dir/" | sed -n 's#^.*/\([^/]*\)\.frame\.hex$#\1#p' | sort >"$work/base-frames"
[ -s "$work/base-frames" ] || skip "the base ${base:0:12} has no frame in $dir (this change introduces them)"

: >"$work/changed"
while IFS= read -r name; do
  [ -n "$name" ] || continue
  path="$dir/$name.frame.hex"
  if [ ! -e "$path" ]; then
    echo "$name removed" >>"$work/changed"
    continue
  fi
  git show "$base:$path" 2>/dev/null | tr -d '\r' >"$work/old" || true
  tr -d '\r' <"$path" >"$work/new"
  if ! cmp -s "$work/old" "$work/new"; then
    echo "$name changed" >>"$work/changed"
  fi
done <"$work/base-frames"

if [ ! -s "$work/changed" ]; then
  echo "check-conformance-changes: OK: no frame of $dir changed or disappeared since ${base:0:12} ($(wc -l <"$work/base-frames" | tr -d ' ') frames of the base)"
  exit 0
fi

status=0
report() { echo "check-conformance-changes: FAIL: $*" >&2; status=1; }

version_base=$(git show "$base:$version_file" 2>/dev/null | tr -d '\r\n ' || true)
version_now=$(tr -d '\r\n ' <"$version_file" 2>/dev/null || true)
if [ -z "$version_now" ]; then
  report "$version_file cannot be read"
elif [ "$version_now" = "$version_base" ]; then
  report "frames changed but $version_file is still $version_now (the contract moved: move its version)"
fi

# the rows this change adds to CHANGES.md: lines of the tree that the base does not have
if [ -f "$changes" ]; then
  git show "$base:$changes" 2>/dev/null | tr -d '\r' | sort -u >"$work/rows-base" || : >"$work/rows-base"
  tr -d '\r' <"$changes" | grep '^|' | sort -u >"$work/rows-now" || : >"$work/rows-now"
  comm -13 "$work/rows-base" "$work/rows-now" >"$work/rows-new"
else
  : >"$work/rows-new"
fi

while read -r name what; do
  # a new row: | `name` | version | reason |  (backticks around the name are optional)
  row=$(awk -F'|' -v n="$name" '
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); gsub(/`/, "", s); return s }
    trim($2) == n { print trim($3) "\t" trim($4); exit }' "$work/rows-new")
  if [ -z "$row" ]; then
    report "frame $name $what: CHANGES.md has no NEW row for it (add: | $name | ${version_now:-<contract version>} | <why the wire moved> |)"
    continue
  fi
  row_version=${row%%$'\t'*}
  row_reason=${row#*$'\t'}
  if [ "$row_version" != "$version_now" ]; then
    report "frame $name $what: its CHANGES.md row says contract version '$row_version', the tree is $version_now"
  fi
  if [ -z "$(printf '%s' "$row_reason" | tr -d ' \t')" ]; then
    report "frame $name $what: its CHANGES.md row gives no reason"
  fi
done <"$work/changed"

if [ "$status" -ne 0 ]; then
  echo "check-conformance-changes: FAILED ($(wc -l <"$work/changed" | tr -d ' ') existing frame(s) of $dir changed or removed since ${base:0:12}; see $changes)" >&2
  exit 1
fi
echo "check-conformance-changes: OK: $(wc -l <"$work/changed" | tr -d ' ') changed frame(s), each with a new CHANGES.md row, contract version $version_base -> $version_now"
