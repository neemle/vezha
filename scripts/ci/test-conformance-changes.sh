#!/usr/bin/env bash
# Self-test of check-conformance-changes.sh (VEZHA-59 M5b, F5): throwaway git repositories, planted cases.
#
#   test-conformance-changes.sh
#
# Every case builds a small repository (a base commit on `main` with two frames, CHANGES.md and a contract version), then a
# branch that changes something, and runs the guard on it. "red" cases must exit 1, controls 0. Needs bash and git.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/../.." && pwd)
guard="$root/scripts/ci/check-conformance-changes.sh"
[ -f "$guard" ] || { echo "test-conformance-changes: $guard is missing" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cases=0
planted=0
failures=0
out=""
rc=0

g() { git -C "$tmp/r" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c core.autocrlf=false "$@"; }

HEADER='# Changed frames

| Frame (file name without `.frame.hex`) | Contract version | Reason |
|---|---|---|'

# a repository: main with the base commit, then a branch `feature` checked out
fresh() {
  rm -rf "$tmp/r"
  mkdir -p "$tmp/r/proto/conformance"
  git init -q -b main "$tmp/r" 2>/dev/null || { git init -q "$tmp/r"; g checkout -q -b main; }
  printf '1.3.0\n' >"$tmp/r/proto/CONTRACT_VERSION"
  printf '000000000208010a\n' >"$tmp/r/proto/conformance/a.frame.hex"
  printf '000000000208020b\n' >"$tmp/r/proto/conformance/b.frame.hex"
  printf '%s\n' "$HEADER" >"$tmp/r/proto/conformance/CHANGES.md"
  printf '# readme\n' >"$tmp/r/proto/conformance/README.md"
  g add -A
  g commit -q -m base
  g checkout -q -b feature
}
commit() { g add -A; g commit -q -m "$1"; }
bump() { printf '%s\n' "$1" >"$tmp/r/proto/CONTRACT_VERSION"; }
row() { printf '%s\n' "$1" >>"$tmp/r/proto/conformance/CHANGES.md"; }
change_a() { printf '000000000208010b\n' >"$tmp/r/proto/conformance/a.frame.hex"; }
run() {
  rc=0
  out=$(bash "$guard" --repo "$tmp/r" "$@" 2>&1) || rc=$?
}
check() { # check NAME EXPECTED-EXIT [PATTERN]
  local name=$1 want=$2 pattern=${3:-}
  cases=$((cases + 1))
  if [ "$rc" -ne "$want" ]; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc, expected $want"
    printf '%s\n' "$out" | sed 's/^/    | /'
  elif [ -n "$pattern" ] && ! printf '%s\n' "$out" | grep -Eq -- "$pattern"; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc as expected, but the output does not match /$pattern/"
    printf '%s\n' "$out" | sed 's/^/    | /'
  elif [ "$want" -eq 1 ]; then
    planted=$((planted + 1))
    echo "ok (red as planted, exit $rc): $name"
  else
    echo "ok (exit $rc): $name"
  fi
}

fresh; printf 'other work\n' >"$tmp/r/proto/conformance/README.md"; commit other; run
check "control: nothing changed" 0 'OK: no frame'

fresh; printf '000000000208030c\n' >"$tmp/r/proto/conformance/c.frame.hex"; commit add
run
check "a NEW frame needs no row and no version change" 0 'OK: no frame'

fresh; printf 'changed text\n' >"$tmp/r/proto/conformance/README.md"; printf 'junk\n' >"$tmp/r/proto/conformance/pins.txt"; commit docs
run
check "a changed README and a new pin file are not frames" 0 'OK: no frame'

fresh; change_a; commit rerecord
run
check "PLANTED a frame changed: no version change, no row" 1 'frames changed but proto/CONTRACT_VERSION is still 1.3.0'
printf '%s' "$out" | grep -q 'CHANGES.md has no NEW row' || { failures=$((failures + 1)); echo "FAIL: the message for the missing row is missing"; }

fresh; change_a; bump 1.4.0; commit rerecord
run
check "PLANTED a frame changed with a version bump but no row" 1 'CHANGES.md has no NEW row'

fresh; change_a; row '| a | 1.3.0 | a re-recording |'; commit rerecord
run
check "PLANTED a frame changed with a row but no version bump" 1 'still 1.3.0'

fresh; change_a; bump 1.4.0; row '| a | 1.3.0 | the version of the row is the old one |'; commit rerecord
run
check "PLANTED a row that names another contract version than the tree" 1 "row says contract version '1.3.0', the tree is 1.4.0"

fresh; change_a; bump 1.4.0; row '| a | 1.4.0 |  |'; commit rerecord
run
check "PLANTED a row without a reason" 1 'gives no reason'

fresh; change_a; bump 1.4.0; row '| b | 1.4.0 | the row is for another frame |'; commit rerecord
run
check "PLANTED a row for another frame (b), the changed one is a" 1 'frame a changed: CHANGES.md has no NEW row'

fresh; change_a; bump 1.4.0; row '| a | 1.4.0 | the field 4 moved to field 5 |'; commit rerecord
run
check "a changed frame with the version bump and its row (committed)" 0 'OK: 1 changed frame'

fresh; change_a; bump 1.4.0; row '| `a` | 1.4.0 | backticks around the name are accepted |'; commit rerecord
run
check "the row may carry backticks around the frame name" 0 'OK: 1 changed frame'

fresh; printf 'other work\n' >"$tmp/r/proto/conformance/README.md"; commit other
change_a; bump 1.4.0; row '| a | 1.4.0 | uncommitted, in the working tree only |'
run
check "an UNCOMMITTED change with its bump and row is read from the working tree" 0 'OK: 1 changed frame'

fresh; printf 'other work\n' >"$tmp/r/proto/conformance/README.md"; commit other; change_a
run
check "PLANTED an UNCOMMITTED change of a frame is red too" 1 'frame a changed'

fresh; change_a; bump 1.4.0; row '| a | 1.4.0 | first change |'; commit first
printf '000000000208010c\n' >"$tmp/r/proto/conformance/a.frame.hex"; commit second
run
check "a frame changed twice on the branch: one row of this change covers it (compared with the base)" 0 'OK: 1 changed frame'

# the row of an EARLIER change cannot cover a later one: the base already has the row
fresh; change_a; bump 1.4.0; row '| a | 1.4.0 | first change |'; commit first
g checkout -q main; g merge -q --ff-only feature; g checkout -q -b feature2
printf '000000000208010c\n' >"$tmp/r/proto/conformance/a.frame.hex"; bump 1.5.0; commit second
run
check "PLANTED a second change of the same frame that only repeats the OLD row (the base has it)" 1 'CHANGES.md has no NEW row'

fresh; rm "$tmp/r/proto/conformance/b.frame.hex"; commit remove
run
check "PLANTED a frame REMOVED: no version change, no row" 1 'frame b removed'

fresh; rm "$tmp/r/proto/conformance/b.frame.hex"; bump 1.4.0; row '| b | 1.4.0 | the frame is retired |'; commit remove
run
check "a frame removed with its bump and row" 0 'OK: 1 changed frame'

fresh; g mv proto/conformance/a.frame.hex proto/conformance/a2.frame.hex; commit rename
run
check "PLANTED a frame RENAMED (the old name is gone: a removal)" 1 'frame a removed'

fresh; sed -i 's/$/\r/' "$tmp/r/proto/conformance/a.frame.hex" "$tmp/r/proto/conformance/b.frame.hex"; commit crlf
run
check "a CRLF checkout of every frame is no change" 0 'OK: no frame'

fresh; printf '000000000208010a\n' >"$tmp/r/proto/conformance/a.frame.hex"; printf 'x\n' >"$tmp/r/proto/conformance/README.md"; commit same
run
check "a frame rewritten with the same bytes is no change" 0 'OK: no frame'

fresh; change_a; commit rerecord; run --base HEAD
check "--base HEAD: nothing to compare (control)" 0 'OK: no frame'
run --base "$(git -C "$tmp/r" rev-parse main)"
check "PLANTED --base names the base commit explicitly" 1 'frame a changed'

fresh; run --base no-such-revision
check "PLANTED a --base that is not a commit is a usage error" 2 'not a commit'
run --bogus
check "PLANTED an unknown argument is a usage error" 2 'unknown argument'
run --repo
check "PLANTED --repo without a value is a usage error" 2 'needs a directory'

# on the main branch itself the previous commit is the base
fresh; g checkout -q main; change_a; commit rerecord-on-main
run
check "PLANTED a frame changed in a commit ON main (the previous commit is the base)" 1 'frame a changed'
g checkout -q -b other; printf '000000000208010a\n' >"$tmp/r/proto/conformance/a.frame.hex"; bump 1.4.0; row '| a | 1.4.0 | back |'; commit back
run
check "main's previous commit as the base: a covered change passes" 0 'OK: 1 changed frame'

# no base to compare with: skipped, not failed
rm -rf "$tmp/r"; mkdir -p "$tmp/r/proto/conformance"; git init -q "$tmp/r"
printf '000000000208010a\n' >"$tmp/r/proto/conformance/a.frame.hex"; printf '1.3.0\n' >"$tmp/r/proto/CONTRACT_VERSION"; g add -A; g commit -q -m only
run
check "a repository with one commit has no base: SKIPPED" 0 'SKIPPED: no merge base'
rm -rf "$tmp/r"; mkdir -p "$tmp/r/proto/conformance"
run
check "not a git work tree: SKIPPED" 0 'SKIPPED: not a git work tree'
fresh; rm -rf "$tmp/r/.git/refs/heads/main"; run
check "no main branch and no merge base: falls back to the previous commit (control, nothing changed)" 0 'OK: no frame|SKIPPED'
fresh; g mv proto/conformance proto/conf2; commit moved
run
check "a tree without proto/conformance: SKIPPED" 0 'SKIPPED: no proto/conformance'

echo
echo "test-conformance-changes: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-conformance-changes: FAILED" >&2
  exit 1
fi
echo "test-conformance-changes: OK"
