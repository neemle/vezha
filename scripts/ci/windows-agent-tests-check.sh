#!/usr/bin/env bash
# The checks of ONE set of the `Agent tests (Windows)` job of ci.yml (VEZHA-26 R1; the floor is VEZHA-26 R1
# QA-fix; the sets are VEZHA-26 R1 slice run8-ci-r1), on the log of the `cargo test` run that
# scripts/ci/windows-agent-tests.sh tees to a file.
#
#   windows-agent-tests-check.sh SET LOG [FLOOR_FILE [SETS_FILE]]
#
# SET is a set name of ci/windows-test-sets.txt (SETS_FILE); its allow-list is the lines `SET <entry>` of that
# file (an entry is a module path ending in `::`, or one full test name), its floor is the single line
# `agent-windows-SET <n>` of ci/baselines/test-floor.txt (FLOOR_FILE). The step is only green when tests really ran,
# the Windows-only code was among them, and NOTHING else ran (the VEZHA-54 failure class was a green job that ran
# nothing; the opposite class is a job that runs the whole agent suite on a runner, where a test could reach the
# machine's own RDP settings: the filters of a run are an explicit allow-list, and this script proves the log
# agrees):
#   1. a `test result:` line exists;
#   2. no `test result:` line reports a failure, and no `test ... FAILED` line exists;
#   3. every test line (`test NAME ... ok|FAILED|ignored`) names a test INSIDE the allow-list (a module entry is a
#      prefix of the name, a full-name entry is the name): a test outside it means a filter matched more than the
#      list says (cargo's filter is a substring match), and fails;
#   4. every entry of the allow-list has at least one passing test (a mistyped or deleted module would otherwise
#      be dropped without a sound);
#   5. the number of passing tests reaches the floor. A count above the floor only prints the line to raise it to.
#      Below it fails: tests went missing (a cfg that compiles them out, a deleted module). If they were removed
#      ON PURPOSE, lower the floor in the same commit.
# Self-test: scripts/ci/test-agent-tests.sh (fake cargo output, no Windows needed).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
  echo "usage: $0 SET LOG [FLOOR_FILE [SETS_FILE]]" >&2
  exit 2
fi
set_name=$1
log=$2
root=$(cd "$(dirname "$0")/../.." && pwd)
floor_file=${3:-$root/ci/baselines/test-floor.txt}
sets_file=${4:-$root/ci/windows-test-sets.txt}
tier=agent-windows-$set_name

case "$set_name" in
  '' | *[!a-z0-9-]*)
    echo "FAIL: the set name '${set_name}' must be lower case letters, digits and '-'" >&2
    exit 2
    ;;
esac
for f in "$log" "$floor_file" "$sets_file"; do
  if [ ! -f "$f" ]; then
    echo "FAIL: ${f} does not exist" >&2
    exit 1
  fi
done

# Exactly one '<tier> <number>' line, 1 to 9 digits (two lines would make the comparison below fail
# with status 2, which `if` reads as false: the floor would be skipped).
if ! floor=$(awk -v tier="$tier" '$1 == tier { n++; v = $2 } END { if (n == 1 && v ~ /^[0-9]+$/ && length(v) <= 9) { print v; exit 0 } exit 1 }' "$floor_file"); then
  echo "FAIL: no '${tier} <number>' line (exactly one, 1 to 9 digits) in ${floor_file}" >&2
  exit 1
fi

# The allow-list of the set: `SET ENTRY` lines, an entry a Rust path, with `::` at the end for a module.
entries=$(tr -d '\r' <"$sets_file" | awk -v s="$set_name" '!/^[[:space:]]*(#.*)?$/ && $1 == s { print $2 }')
if [ -z "$entries" ]; then
  echo "FAIL: the set '${set_name}' has no entry in ${sets_file}: it would run no test (or, as a bare filter, all of them)" >&2
  exit 1
fi
bad=$(printf '%s\n' "$entries" | grep -Ev '^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+(::)?$' || true)
if [ -n "$bad" ]; then
  echo "FAIL: an entry of the set '${set_name}' is not a module path or a test name of at least two segments: ${bad}" >&2
  exit 1
fi

# A Windows runner may end lines with CR; read the log without it.
clean=$(mktemp)
trap 'rm -f "$clean"' EXIT
tr -d '\r' <"$log" >"$clean"

grep -q '^test result:' "$clean" || { echo "FAIL: no 'test result:' line: no test ran (set ${set_name})" >&2; exit 1; }
if grep -E '^test result:.* [1-9][0-9]* failed' "$clean"; then
  echo "FAIL: a test failed (set ${set_name})" >&2
  exit 1
fi
if grep -E '^test .* \.\.\. FAILED$' "$clean"; then
  echo "FAIL: a test failed (set ${set_name})" >&2
  exit 1
fi

# One pass over the test lines: how many passed, which names are outside the allow-list, how many passed per entry.
entries_one_line=$(printf '%s ' $entries) # no entry has a blank (checked above), and awk -v takes no portable newline
report=$(awk -v entries="$entries_one_line" '
  BEGIN { n = split(entries, e, " ") }
  /^test .* \.\.\. (ok|FAILED|ignored)$/ {
    name = $2; status = $NF
    inside = 0
    for (i = 1; i <= n; i++) {
      if (e[i] ~ /::$/) { if (index(name, e[i]) == 1) { inside = 1; if (status == "ok") per[i]++ } }
      else if (name == e[i]) { inside = 1; if (status == "ok") per[i]++ }
    }
    if (!inside) { out++; if (out <= 5) print "OUTSIDE " name }
    else if (status == "ok") passed++
  }
  END {
    print "PASSED " passed + 0
    print "OUTSIDECOUNT " out + 0
    for (i = 1; i <= n; i++) print "ENTRY " per[i] + 0 " " e[i]
  }' "$clean")

outside=$(printf '%s\n' "$report" | awk '$1 == "OUTSIDECOUNT" { print $2 }')
if [ "$outside" -gt 0 ]; then
  echo "FAIL: ${outside} test(s) outside the allow-list of the set '${set_name}' ran; the first ones:" >&2
  printf '%s\n' "$report" | awk '$1 == "OUTSIDE" { print "  " $2 }' >&2
  echo "  A filter matched more than the allow-list names (cargo filters match substrings). Nothing outside ci/windows-test-sets.txt may run on a runner." >&2
  exit 1
fi
missing=$(printf '%s\n' "$report" | awk '$1 == "ENTRY" && $2 == 0 { print "  " $3 }')
if [ -n "$missing" ]; then
  echo "FAIL: no passing test for these entries of the set '${set_name}' (a mistyped or deleted module, or a cfg that compiles it out):" >&2
  printf '%s\n' "$missing" >&2
  exit 1
fi

passed=$(printf '%s\n' "$report" | awk '$1 == "PASSED" { print $2 }')
if [ "$passed" -lt "$floor" ]; then
  echo "FAIL: ${passed} tests of the set '${set_name}' passed, below the committed floor of ${floor} (ci/baselines/test-floor.txt, '${tier}')." >&2
  echo "  Tests went missing. If they were removed ON PURPOSE, lower '${tier} ${floor}' in the same commit." >&2
  exit 1
fi
if [ "$passed" -gt "$floor" ]; then
  echo "NOTICE: ${passed} tests of the set '${set_name}' passed, above the floor of ${floor}; raise it: set '${tier} ${passed}' in ci/baselines/test-floor.txt."
fi
echo "agent tests (Windows) set ${set_name}: ${passed} tests passed (floor ${floor}), none outside the allow-list"
