#!/usr/bin/env bash
# Builds the public-export tree from the allow-list and scans it (VEZHA-58, slice S1).
#
#   export.sh [options] OUTDIR          export into OUTDIR (must not exist, or be an empty directory)
#   export.sh --list [options]          print the paths the allow-list selects, copy nothing
#
# Options
#   --rev REV          revision to export (default HEAD). Only COMMITTED files of that revision are
#                      exported: the working tree and untracked files are never read, there is no .git
#                      in the output (`git archive` of the allow-listed tracked paths).
#   --allowlist FILE   allow-list (default ci/public-export/allowlist.txt, read from the working tree)
#   --repo DIR         repository to export (default: the repository this script lives in)
#   --denylist FILE    owner pattern file handed to scan.sh
#   --exceptions FILE  reviewed scan exceptions handed to scan.sh
#   --policy FILE      scan policy (git hosts, binary allow-list, topology words) handed to scan.sh
#   --known FILE       ratchet of accepted findings handed to scan.sh
#   --allow-unfilled-denylist  accept a missing, empty or placeholder-only owner denylist. WITHOUT this option the
#                      export exits 1 when the denylist is unfilled (the DENY-* rules would not have run)
#   --strict           the scan fails on WARN findings too (tracker tags, internal references)
#   --no-identities    do not derive the author e-mails of the history for the scan
#   --no-scan          export only (never publish a tree that was not scanned)
#
# Deny by default: a tracked path is exported only if an allow-list line includes it and no `!` line
# excludes it (see the header of the allow-list). After the export scan.sh runs over OUTDIR; the exit
# code is the scan's: 0 = no FAIL finding, 1 = findings (the tree stays in OUTDIR for review and must
# not be published), 2 = usage or setup error. Nothing is pushed, committed or published by this script.
#
# Needs bash, git, tar, awk, sed. No network.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

rev=HEAD
allowlist="$root/ci/public-export/allowlist.txt"
repo=$root
denylist=""
exceptions=""
policy=""
known=""
allow_unfilled=0
strict=0
identities=1
scan=1
list=0
out=""

die() { echo "export.sh: $*" >&2; exit 2; }
usage() { sed -n '2,/^# Needs bash/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --rev) shift; [ $# -gt 0 ] || die "--rev needs a revision"; rev=$1 ;;
    --allowlist) shift; [ $# -gt 0 ] || die "--allowlist needs a file"; allowlist=$1 ;;
    --repo) shift; [ $# -gt 0 ] || die "--repo needs a directory"; repo=$1 ;;
    --denylist) shift; [ $# -gt 0 ] || die "--denylist needs a file"; denylist=$1 ;;
    --exceptions) shift; [ $# -gt 0 ] || die "--exceptions needs a file"; exceptions=$1 ;;
    --policy) shift; [ $# -gt 0 ] || die "--policy needs a file"; policy=$1 ;;
    --known) shift; [ $# -gt 0 ] || die "--known needs a file"; known=$1 ;;
    --allow-unfilled-denylist) allow_unfilled=1 ;;
    --strict) strict=1 ;;
    --no-identities) identities=0 ;;
    --no-scan) scan=0 ;;
    --list) list=1 ;;
    -h | --help) usage ;;
    -*) die "unknown option: $1" ;;
    *) [ -z "$out" ] || die "one output directory only"; out=$1 ;;
  esac
  shift
done

[ -f "$allowlist" ] || die "allow-list not found: $allowlist"
repo=$(cd "$repo" && git rev-parse --show-toplevel 2>/dev/null) || die "not a git repository: $repo"
git -C "$repo" rev-parse --verify --quiet "$rev^{commit}" >/dev/null || die "unknown revision: $rev"
if [ "$list" = 0 ]; then
  [ -n "$out" ] || usage
  if [ -e "$out" ]; then
    [ -d "$out" ] || die "$out exists and is not a directory"
    [ -z "$(ls -A "$out")" ] || die "$out is not empty (the export needs an EMPTY directory: nothing is overwritten or merged)"
  fi
fi

tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT

# --- the allow-list -> git pathspecs ---------------------------------------------------------------
# Every entry is normalised (`./x`, `a//b`, `a/./b` -> `a/b`) and refused when it could reach outside the
# tracked agent subset: a `..` anywhere, an absolute path, a backslash, a leading `:` (pathspec magic of
# its own) or a literal prefix inside a tree that never goes public. The same trees are checked again on
# the SELECTED paths below, which also catches a glob such as `**` or `*/stack/**` that resolves into them.
denied_trees='^(stack|docs|rust-backend|frontend|agent-downloads|\.claude|\.git)(/|$)|^docker/(geoip|keycloak)(/|$)|^tests/e2e(/|$)'
norm_entry() { # norm_entry ENTRY -> prints the normalised entry; returns 1 (and says why on stdout) for a refused one
  local e=$1 prev
  case "$e" in
    *..*) echo "contains '..'"; return 1 ;;
    /*) echo "is an absolute path"; return 1 ;;
    :*) echo "starts with ':' (pathspec magic)"; return 1 ;;
    *\\*) echo "contains a backslash"; return 1 ;;
  esac
  prev=""
  while [ "$prev" != "$e" ]; do
    prev=$e
    e=${e//\/\//\/}
    e=${e//\/.\//\/}
    e=${e#./}
  done
  if [ -z "$e" ] || [ "$e" = "." ]; then echo "is empty after normalisation"; return 1; fi
  printf '%s' "$e"
}
includes=()
excludes=()
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'}
  line=${line#"${line%%[![:space:]]*}"}
  line=${line%"${line##*[![:space:]]}"}
  case "$line" in
    '' | '#'*) continue ;;
    '!'*)
      e=$(norm_entry "${line#!}") || die "allow-list exclude entry '$line' $e"
      excludes+=(":(exclude,glob)$e") ;;
    *)
      e=$(norm_entry "$line") || die "allow-list entry '$line' $e"
      # the literal part before the first glob character must not start inside a denied tree
      lit=${e%%[*?[{]*}
      if grep -Eq "$denied_trees" <<<"$lit" || grep -Eq "$denied_trees" <<<"${lit%/}"; then
        die "allow-list entry '$line' resolves into a tree that is never exported (stack, docs, rust-backend, frontend, .claude ...)"
      fi
      includes+=(":(glob)$e") ;;
  esac
done <"$allowlist"
[ "${#includes[@]}" -gt 0 ] || die "the allow-list has no include line: nothing would be exported"

# --- the tracked files of REV (a private index: the real index and the working tree stay untouched) --
export GIT_INDEX_FILE="$tmp/index"
git -C "$repo" read-tree "$rev"
sel="$tmp/selected"
git -C "$repo" ls-files -z -s -- "${includes[@]}" ${excludes[@]+"${excludes[@]}"} >"$sel"

paths=()
while IFS= read -r -d '' entry; do
  mode=${entry%% *}
  p=${entry#*$'\t'}
  case "$mode" in
    160000) die "refusing a submodule in the allow-list selection: $p" ;;
    120000) die "refusing a symlink in the allow-list selection: $p" ;;
  esac
  if grep -Eq "$denied_trees" <<<"$p"; then
    die "the allow-list selects a path inside a tree that is never exported: $p"
  fi
  paths+=("$p")
done <"$sel"
[ "${#paths[@]}" -gt 0 ] || die "the allow-list selects no tracked file at $rev"

# entries that match nothing are typos or stale lines: say so (the export is deny-by-default, so a typo
# silently drops a file instead of leaking one)
for spec in "${includes[@]}"; do
  n=$(git -C "$repo" ls-files -- "$spec" | wc -l | tr -d ' ')
  [ "$n" -gt 0 ] || echo "export.sh: warning: allow-list entry matches no tracked file: ${spec#:(glob)}" >&2
done

if [ "$list" = 1 ]; then
  printf '%s\n' "${paths[@]}" | LC_ALL=C sort
  exit 0
fi

# --- export ----------------------------------------------------------------------------------------
mkdir -p "$out"
chunk=()
flush() {
  [ "${#chunk[@]}" -gt 0 ] || return 0
  git -C "$repo" archive --format=tar "$rev" -- "${chunk[@]/#/:(literal)}" | tar -x -C "$out"
  chunk=()
}
for p in "${paths[@]}"; do
  chunk+=("$p")
  [ "${#chunk[@]}" -lt 100 ] || flush
done
flush
unset GIT_INDEX_FILE

# every selected path must exist in the output, and nothing else may
want="$tmp/want.txt"
have="$tmp/have.txt"
printf '%s\n' "${paths[@]}" | LC_ALL=C sort >"$want"
(cd "$out" && find . -type f -print | sed 's#^\./##' | LC_ALL=C sort) >"$have"
if ! cmp -s "$want" "$have"; then
  echo "export.sh: the exported file set differs from the allow-list selection:" >&2
  diff "$want" "$have" | head -20 >&2 || true
  exit 2
fi
printf 'export: %s files from %s (%s) into %s\n' "${#paths[@]}" "$rev" "$(git -C "$repo" rev-parse --short "$rev")" "$out"

[ "$scan" = 1 ] || { echo "export: --no-scan given: the tree was NOT scanned and must not be published"; exit 0; }

args=()
[ "$strict" = 0 ] || args+=(--strict)
[ -z "$denylist" ] || args+=(--denylist "$denylist")
[ -z "$exceptions" ] || args+=(--exceptions "$exceptions")
[ -z "$policy" ] || args+=(--policy "$policy")
[ -z "$known" ] || args+=(--known "$known")
if [ "$allow_unfilled" = 1 ]; then args+=(--allow-unfilled-denylist); else args+=(--require-denylist); fi
[ "$identities" = 0 ] || args+=(--git-identities "$repo" --rev "$rev")
rc=0
bash "$here/scan.sh" ${args[@]+"${args[@]}"} "$out" || rc=$?
if [ "$rc" != 0 ]; then
  echo "export: the scan reported findings (exit $rc): the tree in $out must NOT be published" >&2
fi
exit "$rc"
