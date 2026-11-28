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
# `main` and HEAD; and, when HEAD is that base itself (a commit on the main branch of a COMPLETE history), the previous
# commit. In a shallow clone the previous commit is no base (it sees the last commit of a pull request only), so a shallow
# clone without a merge base has no base at all. The comparison is base against the WORKING TREE, so an uncommitted edit is
# checked as well.
#
# Deleting the whole proto/conformance directory (or every frame in it) is the biggest wire change there is, so it is a
# failure, not a skip: when the base has frames and the tree has none, every frame is "removed". The rows of CHANGES.md live
# in the directory, so a tree without the directory cannot account for the removal at all (a failure that no row can
# cure); to retire the frames, keep proto/conformance/CHANGES.md with one row per retired frame.
#
# No base to compare with (git is not installed or does not work here, not a git work tree, a first commit, a shallow clone
# without history): the script says SKIPPED on stderr, with the reason, and exits 0 on a developer machine. When the
# environment variable CI is set (and not 0 or false) the same situations FAIL (exit 1): a pipeline that cannot compare must
# not pass blind. VEZHA_CONFORMANCE_BASE_SKIP_OK=1 turns that failure back into the visible skip; check-ci-guards.sh sets it
# for the shallow Rust jobs, because the pull request job `baseline-guard` (full history, --base given explicitly, run
# through baseline-guard.sh) is where the comparison is enforced. A base that has no frame yet (the change that introduces
# them) is not a missing base: that is a plain skip everywhere.
#
# Exit 0 = nothing changed, only additions, or every change is accounted for (or SKIPPED); 1 = an unaccounted change
# (one line per frame) or no base in CI; 2 = usage error. Needs bash, git, sed, awk, tr, cmp (no GNU-only option; bash 3.2
# compatible). Frame names are read with `ls-tree -z`, so a name that git would quote is compared like any other.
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

# a skip that is legitimate everywhere: there is nothing to compare (the base has no frame yet)
skip() { echo "check-conformance-changes: SKIPPED: $*"; exit 0; }

# CI is "set" when it is not empty, 0 or false (GitHub Actions sets CI=true)
in_ci() {
  case "${CI:-}" in "" | 0 | false | False | FALSE) return 1 ;; *) return 0 ;; esac
}
# no base to compare with: loud on stderr, a failure in CI unless VEZHA_CONFORMANCE_BASE_SKIP_OK=1 says the skip is wanted
no_base() {
  if in_ci && [ "${VEZHA_CONFORMANCE_BASE_SKIP_OK:-}" != "1" ]; then
    echo "check-conformance-changes: FAIL: cannot compare proto/conformance with a base: $* (CI is set: a pipeline that cannot compare must not pass blind; fetch the history (actions/checkout fetch-depth: 0), or set VEZHA_CONFORMANCE_BASE_SKIP_OK=1 where another job enforces the comparison)" >&2
    exit 1
  fi
  echo "check-conformance-changes: SKIPPED: $* (NOTHING WAS CHECKED: there is no base to compare proto/conformance with)" >&2
  exit 0
}

[ -d "$repo" ] || { echo "check-conformance-changes: '$repo' is not a directory" >&2; exit 2; }
cd "$repo"
dir=proto/conformance
changes=$dir/CHANGES.md
version_file=proto/CONTRACT_VERSION

command -v git >/dev/null 2>&1 || no_base "git is not installed"
git_err=$(git rev-parse --is-inside-work-tree 2>&1 >/dev/null) || no_base "not a git work tree, or git does not work here (git says: $(printf '%s' "$git_err" | tr '\n' ' '))"

if [ -z "$base" ]; then
  head_commit=$(git rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null) || no_base "no commit yet"
  for ref in "${BASE_REF:-origin/main}" main; do
    git rev-parse --verify --quiet "${ref}^{commit}" >/dev/null 2>&1 || continue
    mb=$(git merge-base "$ref" HEAD 2>/dev/null) || continue
    if [ "$mb" != "$head_commit" ]; then
      base=$mb
      break
    fi
  done
  if [ -z "$base" ]; then
    # HEAD is on the main branch itself (or no main branch is known): the previous commit is the base, but only where the
    # history is complete; a shallow clone's previous commit is the last commit of a pull request, not its base
    if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = "true" ]; then
      no_base "the history is shallow and has no merge base with the main branch (the previous commit is not the base of a pull request); fetch the full history"
    fi
    base=$(git rev-parse --verify --quiet 'HEAD~1^{commit}' 2>/dev/null) || no_base "no merge base with the main branch and no previous commit"
  fi
else
  git rev-parse --verify --quiet "${base}^{commit}" >/dev/null 2>&1 || { echo "check-conformance-changes: --base '$base' is not a commit here" >&2; exit 2; }
  base=$(git rev-parse --verify "${base}^{commit}")
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export base

# the frames of the base and of the tree, by name: the status of each frame the base had
# (-z: the names come out verbatim, NUL-terminated; without it git quotes a name with non-ASCII characters and the
# frame would silently drop out of the list, which is how a deleted frame could go unseen)
git ls-tree -z --name-only "$base" -- "$dir/" >"$work/base-tree" || no_base "git cannot list $dir at the base ${base:0:12}"
: >"$work/base-frames"
while IFS= read -r -d '' entry; do
  case "$entry" in
    "$dir"/*.frame.hex)
      name=${entry#"$dir"/}
      name=${name%.frame.hex}
      case "$name" in */*) continue ;; esac
      printf '%s\n' "$name" >>"$work/base-frames"
      ;;
  esac
done <"$work/base-tree"
[ -s "$work/base-frames" ] || skip "the base ${base:0:12} has no frame in $dir (this change introduces them)"

# one line per unaccounted frame: <what> TAB <name> (a TAB cannot split a name with a space)
: >"$work/changed"
while IFS= read -r name; do
  [ -n "$name" ] || continue
  path="$dir/$name.frame.hex"
  if [ ! -e "$path" ]; then
    printf 'removed\t%s\n' "$name" >>"$work/changed"
    continue
  fi
  git show "$base:$path" 2>/dev/null | tr -d '\r' >"$work/old" || true
  tr -d '\r' <"$path" >"$work/new"
  if ! cmp -s "$work/old" "$work/new"; then
    printf 'changed\t%s\n' "$name" >>"$work/changed"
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

if [ ! -d "$dir" ]; then
  report "the whole directory $dir is gone while the base has $(wc -l <"$work/base-frames" | tr -d ' ') frames: the largest wire change there is, and no $changes is left to carry the rows (keep the directory with $changes and one row per retired frame, or put the frames back)"
fi

while IFS=$'\t' read -r what name; do
  # a new row: | `name` | version | reason |  (backticks around the name are optional); the name goes in through the
  # environment, because awk -v would read the escape sequences of a name
  row=$(NAME="$name" awk -F'|' '
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); gsub(/`/, "", s); return s }
    trim($2) == ENVIRON["NAME"] { print trim($3) "\t" trim($4); exit }' "$work/rows-new")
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
