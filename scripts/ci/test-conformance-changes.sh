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
# the pipeline sets CI; every case states its own environment (RUNENV) so that the result does not depend on where it runs
unset CI VEZHA_CONFORMANCE_BASE_SKIP_OK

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
ENVBIN=$(command -v env)
RUNENV=""
RUNPATH=""
run() {
  rc=0
  # RUNENV: extra `NAME=value` words for env (word-split on purpose; the values hold no space); RUNPATH: the PATH of the
  # run (it may hold spaces, and it may leave out git or env, hence the absolute paths of env and bash)
  # shellcheck disable=SC2086
  out=$( (if [ -n "$RUNPATH" ]; then PATH=$RUNPATH; export PATH; fi; exec "$ENVBIN" ${RUNENV:-} "$BASH" "$guard" --repo "$tmp/r" "$@") 2>&1) || rc=$?
  RUNENV=""
  RUNPATH=""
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

# no base to compare with: skipped on a developer machine (loudly, on stderr), a failure in CI (VEZHA-59 M5c, Q9)
rm -rf "$tmp/r"; mkdir -p "$tmp/r/proto/conformance"; git init -q "$tmp/r"
printf '000000000208010a\n' >"$tmp/r/proto/conformance/a.frame.hex"; printf '1.3.0\n' >"$tmp/r/proto/CONTRACT_VERSION"; g add -A; g commit -q -m only
run
check "a repository with one commit has no base: SKIPPED" 0 'SKIPPED: no merge base'
out=$(env "$BASH" "$guard" --repo "$tmp/r" 2>&1 >/dev/null) && rc=0 || rc=$?
check "the skip is printed on STDERR (stdout is discarded here)" 0 'NOTHING WAS CHECKED'
RUNENV="CI=true"; run
check "PLANTED a repository with one commit in CI: no base is a FAILURE (CI=true)" 1 'FAIL: cannot compare proto/conformance with a base'
RUNENV="CI=true VEZHA_CONFORMANCE_BASE_SKIP_OK=1"; run
check "CI=true with VEZHA_CONFORMANCE_BASE_SKIP_OK=1: the visible skip again" 0 'SKIPPED: no merge base'
RUNENV="CI=false"; run
check "CI=false is not CI: the skip" 0 'SKIPPED: no merge base'
RUNENV="CI=true VEZHA_CONFORMANCE_BASE_SKIP_OK=yes"; run
check "PLANTED VEZHA_CONFORMANCE_BASE_SKIP_OK=yes is not the override (only 1 is)" 1 'FAIL: cannot compare'

rm -rf "$tmp/r"; mkdir -p "$tmp/r/proto/conformance"
run
check "not a git work tree: SKIPPED" 0 'SKIPPED: not a git work tree'
RUNENV="CI=true"; run
check "PLANTED not a git work tree in CI is a FAILURE" 1 'FAIL: cannot compare'
RUNENV="CI=true VEZHA_CONFORMANCE_BASE_SKIP_OK=1"; run
check "not a git work tree in CI with the override: skipped, visibly" 0 'SKIPPED: not a git work tree'

# a broken git environment is not "no change": a wrong GIT_DIR, and a git that does not run
fresh; RUNENV="GIT_DIR=$tmp/no-such-dir"; run
check "a wrong GIT_DIR is a broken git environment: SKIPPED with git's own message (not in CI)" 0 'SKIPPED: not a git work tree, or git does not work here \(git says: fatal'
fresh; RUNENV="GIT_DIR=$tmp/no-such-dir CI=true"; run
check "PLANTED a wrong GIT_DIR in CI is a FAILURE" 1 'FAIL: cannot compare'
mkdir -p "$tmp/badgit"
printf '#!/bin/sh\necho "fatal: detected dubious ownership in repository (simulated)" >&2\nexit 128\n' >"$tmp/badgit/git"
chmod +x "$tmp/badgit/git"
fresh; RUNPATH="$tmp/badgit:$PATH"; run
check "a git that fails (dubious ownership): SKIPPED with a visible warning (not in CI)" 0 'SKIPPED: not a git work tree, or git does not work here \(git says: fatal: detected dubious'
fresh; RUNPATH="$tmp/badgit:$PATH" RUNENV="CI=true"; run
check "PLANTED a git that fails in CI is a FAILURE" 1 'FAIL: cannot compare'
# git not installed at all: a PATH with `dirname` (the guard needs it first) and no git
mkdir -p "$tmp/nogit"
if cp "$(command -v dirname)" "$tmp/nogit/dirname" 2>/dev/null && [ "$(PATH="$tmp/nogit" dirname /a/b 2>/dev/null)" = "/a" ]; then
  fresh; RUNPATH="$tmp/nogit"; run
  check "git is not installed: SKIPPED with a visible warning (not in CI)" 0 'SKIPPED: git is not installed'
  fresh; RUNPATH="$tmp/nogit" RUNENV="CI=true"; run
  check "PLANTED git is not installed, in CI: a FAILURE" 1 'FAIL: cannot compare proto/conformance with a base: git is not installed'
else
  echo "note: the PATH without git could not be built here (no standalone dirname): the 'git is not installed' cases are not run on this host"
fi

# a shallow clone: the previous commit is not the base of a pull request (a change in commit 1, a harmless commit 2)
fresh; g checkout -q main
change_a; commit c1-changes-a; printf 'harmless\n' >"$tmp/r/proto/conformance/README.md"; commit c2-harmless
rm -rf "$tmp/s"
rurl=$(cd "$tmp/r" && { pwd -W 2>/dev/null || pwd; })
case "$rurl" in [A-Za-z]:*) rurl="file:///$rurl" ;; *) rurl="file://$rurl" ;; esac
if git clone -q --depth 2 "$rurl" "$tmp/s" 2>/dev/null && [ "$(git -C "$tmp/s" rev-parse --is-shallow-repository)" = "true" ]; then
  out=$(env "$BASH" "$guard" --repo "$tmp/s" 2>&1) && rc=0 || rc=$?
  check "a SHALLOW clone (depth 2) of main: the previous commit is no base; SKIPPED, says why (not in CI)" 0 'SKIPPED: the history is shallow'
  out=$(env CI=true "$BASH" "$guard" --repo "$tmp/s" 2>&1) && rc=0 || rc=$?
  check "PLANTED a shallow clone in CI (the E08c hole: the change is in commit 1 only): a FAILURE, not rc 0" 1 'FAIL: cannot compare proto/conformance with a base: the history is shallow'
  out=$(env CI=true VEZHA_CONFORMANCE_BASE_SKIP_OK=1 "$BASH" "$guard" --repo "$tmp/s" 2>&1) && rc=0 || rc=$?
  check "a shallow clone in CI with the override: the visible skip" 0 'SKIPPED: the history is shallow'
  out=$(env CI=true "$BASH" "$guard" --repo "$tmp/s" --base HEAD~1 2>&1) && rc=0 || rc=$?
  check "an explicit --base is used in a shallow clone, also in CI (the pull request job's way; control)" 0 'OK: no frame'
  # a complete clone of the same history is fine: the previous commit is the base on main
  rm -rf "$tmp/s"; git clone -q "$rurl" "$tmp/s"
  out=$(env CI=true "$BASH" "$guard" --repo "$tmp/s" 2>&1) && rc=0 || rc=$?
  check "a COMPLETE clone in CI: HEAD~1 is still the base on main (control; the harmless commit 2 changes no frame)" 0 'OK: no frame'
else
  echo "note: a depth-limited clone could not be made here: the shallow cases are not run on this host"
fi
rm -rf "$tmp/s"

fresh; rm -rf "$tmp/r/.git/refs/heads/main"; run
check "no main branch and no merge base: falls back to the previous commit (control, nothing changed)" 0 'OK: no frame|SKIPPED'
fresh; RUNENV="CI=true"; run --base HEAD
check "CI=true changes nothing where the base is known (--base given, control)" 0 'OK: no frame'
fresh; change_a; bump 1.4.0; row '| a | 1.4.0 | covered |'; commit rerecord; RUNENV="CI=true"; run
check "CI=true, a covered change on a branch: OK as without CI (control)" 0 'OK: 1 changed frame'
fresh; change_a; commit rerecord; RUNENV="CI=true"; run
check "PLANTED CI=true, an unaccounted change: red as without CI" 1 'frame a changed'

# the whole proto/conformance directory (VEZHA-59 M5c, Q4): the biggest wire change there is
fresh; g mv proto/conformance proto/conf2; commit moved
run
check "PLANTED the whole proto/conformance directory MOVED away: a failure, not a skip" 1 'the whole directory proto/conformance is gone'
printf '%s' "$out" | grep -q 'frame a removed' || { failures=$((failures + 1)); echo "FAIL: the removed frames are not named"; }
fresh; g rm -q -r proto/conformance; bump 1.4.0; commit deleted
run
check "PLANTED the directory deleted WITH a contract version bump: still red (no CHANGES.md left for the rows)" 1 'no proto/conformance/CHANGES.md is left'
fresh; g rm -q -r proto/conformance; commit deleted; RUNENV="CI=true"; run
check "PLANTED the directory deleted, in CI" 1 'the whole directory proto/conformance is gone'
fresh; printf 'other work\n' >"$tmp/r/proto/conformance/README.md"; commit other; rm -rf "$tmp/r/proto/conformance"; run
check "PLANTED the directory deleted in the WORKING TREE only (uncommitted)" 1 'the whole directory proto/conformance is gone'
fresh; g rm -q proto/conformance/a.frame.hex proto/conformance/b.frame.hex; commit empty
run
check "PLANTED every frame deleted, the directory stays (README and CHANGES.md): red, no version, no rows" 1 'frame a removed'
fresh; g rm -q proto/conformance/a.frame.hex proto/conformance/b.frame.hex; bump 1.4.0; row '| a | 1.4.0 | retired |'; commit partial-rows
run
check "PLANTED every frame deleted with a row for one of them only" 1 'frame b removed: CHANGES.md has no NEW row'
fresh; g rm -q proto/conformance/a.frame.hex proto/conformance/b.frame.hex; bump 1.4.0; row '| a | 1.4.0 | retired |'; row '| b | 1.4.0 | retired |'; commit retire
run
check "every frame retired, the directory kept with CHANGES.md, a bump and one row per frame: accounted for" 0 'OK: 2 changed frame'
# the introduction of the frames is not a removal
fresh; g checkout -q main; g rm -q -r proto/conformance; commit no-frames-on-main; g checkout -q -b intro
mkdir -p "$tmp/r/proto/conformance"; printf '000000000208010a\n' >"$tmp/r/proto/conformance/a.frame.hex"; commit introduce; run
check "a base without any frame: this change introduces them (a plain skip)" 0 'SKIPPED: the base .* has no frame'
fresh; g checkout -q main; g rm -q -r proto/conformance; commit no-frames-on-main; g checkout -q -b intro; printf 'x\n' >"$tmp/r/other.txt"; commit unrelated
RUNENV="CI=true"; run
check "a base without frames and a tree without the directory: nothing to compare, also in CI" 0 'SKIPPED: the base .* has no frame'

# names that git quotes (VEZHA-59 M5c, Q8): a non-ASCII name and a name with a space
UNI=$(printf 'caf\303\251')
extra_frame() { # extra_frame NAME : a frame of the BASE (main), then a new branch
  g checkout -q main
  printf '00000000020803ff\n' >"$tmp/r/proto/conformance/$1.frame.hex"
  commit "base-frame-$$"
  g checkout -q -b feature2
}
fresh; extra_frame "$UNI"
if [ "$(g -c core.quotepath=true ls-tree --name-only HEAD proto/conformance/ | grep -c '^"')" -ge 1 ]; then
  echo "precondition ok: git quotes the name of the non-ASCII frame (the cases below test what the quoting used to hide)"
else
  echo "note: git does not quote the non-ASCII name on this host (the cases below still run)"
fi
run
check "a base with a non-ASCII frame, nothing changed (control)" 0 'OK: no frame'
fresh; extra_frame "$UNI"; g rm -q "proto/conformance/$UNI.frame.hex"; commit delete-unicode
run
check "PLANTED a non-ASCII-named frame DELETED (git quotes its name: E16 of the M5b QA)" 1 "frame $UNI removed"
fresh; extra_frame "$UNI"; g mv "proto/conformance/$UNI.frame.hex" proto/conformance/cafe.frame.hex; commit rename-unicode
run
check "PLANTED a non-ASCII-named frame RENAMED" 1 "frame $UNI removed"
fresh; extra_frame "$UNI"; printf '00000000020803fe\n' >"$tmp/r/proto/conformance/$UNI.frame.hex"; commit change-unicode
run
check "PLANTED a non-ASCII-named frame CHANGED" 1 "frame $UNI changed"
fresh; extra_frame "$UNI"; g rm -q "proto/conformance/$UNI.frame.hex"; bump 1.4.0; row "| $UNI | 1.4.0 | retired |"; commit delete-unicode
run
check "a non-ASCII-named frame deleted with its bump and its row" 0 'OK: 1 changed frame'
fresh; extra_frame "my frame"; g rm -q "proto/conformance/my frame.frame.hex"; commit delete-space
run
check "PLANTED a frame whose name has a space DELETED: the whole name is reported" 1 'frame my frame removed'
fresh; extra_frame "my frame"; g rm -q "proto/conformance/my frame.frame.hex"; bump 1.4.0; row '| my frame | 1.4.0 | retired |'; commit delete-space
run
check "a frame whose name has a space, deleted with its row (the name is not cut at the space)" 0 'OK: 1 changed frame'

echo
echo "test-conformance-changes: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-conformance-changes: FAILED" >&2
  exit 1
fi
echo "test-conformance-changes: OK"
