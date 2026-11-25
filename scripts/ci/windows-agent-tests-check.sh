#!/usr/bin/env bash
# The checks of the `Agent tests (Windows)` job of ci.yml (VEZHA-26 R1; the floor is VEZHA-26 R1 QA-fix),
# on the log of `cargo test --locked` that the job tees to a file.
#
#   windows-agent-tests-check.sh LOG [FLOOR_FILE]
#
# The step is only green when tests really ran and the Windows-only code was among them (the VEZHA-54
# failure class was a green job that ran nothing):
#   1. a `test result:` line exists;
#   2. no `test result:` line reports a failure;
#   3. at least one passing test of each RDP module (`vnc::rdp::wire_tests::`, `vnc::rdp_host::tests::`);
#   4. the number of passing tests of `vnc::rdp::` and `vnc::rdp_host::` reaches the `agent-windows-rdp`
#      floor in ci/baselines/test-floor.txt (exactly one such line). A count above the floor only prints
#      the line to raise it to. Below it fails: RDP tests went missing (a cfg that compiles them out, a
#      deleted module). If they were removed ON PURPOSE, lower the floor in the same commit.
# Self-test: scripts/ci/test-agent-tests.sh (fake cargo output, no Windows needed).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 LOG [FLOOR_FILE]" >&2
  exit 2
fi
log=$1
root=$(cd "$(dirname "$0")/../.." && pwd)
floor_file=${2:-$root/ci/baselines/test-floor.txt}
tier=agent-windows-rdp

if [ ! -f "$log" ]; then
  echo "FAIL: the test log ${log} does not exist" >&2
  exit 1
fi
if [ ! -f "$floor_file" ]; then
  echo "FAIL: ${floor_file} is missing (the floor of the Windows RDP tests)" >&2
  exit 1
fi

# Exactly one '<tier> <number>' line, 1 to 9 digits (two lines would make the comparison below fail
# with status 2, which `if` reads as false: the floor would be skipped).
if ! floor=$(awk -v tier="$tier" '$1 == tier { n++; v = $2 } END { if (n == 1 && v ~ /^[0-9]+$/ && length(v) <= 9) { print v; exit 0 } exit 1 }' "$floor_file"); then
  echo "FAIL: no '${tier} <number>' line (exactly one, 1 to 9 digits) in ${floor_file}" >&2
  exit 1
fi

# A Windows runner may end lines with CR; read the log without it.
clean=$(mktemp)
trap 'rm -f "$clean"' EXIT
tr -d '\r' <"$log" >"$clean"

grep -q '^test result:' "$clean" || { echo "FAIL: no 'test result:' line: no test ran" >&2; exit 1; }
if grep -E '^test result:.* [1-9][0-9]* failed' "$clean"; then
  echo "FAIL: a test failed" >&2
  exit 1
fi
for module in 'vnc::rdp::wire_tests::' 'vnc::rdp_host::tests::'; do
  grep -q "^test ${module}.* ok$" "$clean" || { echo "FAIL: no passing test of ${module}: the Windows RDP code was not exercised" >&2; exit 1; }
done

# `test vnc::rdp::wire_tests::name ... ok` and `test vnc::rdp_host::tests::name ... ok` (the module
# paths end in `::`, so `vnc::rdp::` does not match `vnc::rdp_host::`).
rdp=$(grep -Ec '^test vnc::(rdp|rdp_host)::.* \.\.\. ok$' "$clean" || true)
if [ "$rdp" -lt "$floor" ]; then
  echo "FAIL: ${rdp} RDP tests passed (vnc::rdp:: and vnc::rdp_host::), below the committed floor of ${floor} (ci/baselines/test-floor.txt, '${tier}')." >&2
  echo "  RDP tests went missing. If they were removed ON PURPOSE, lower '${tier} ${floor}' in the same commit." >&2
  exit 1
fi
if [ "$rdp" -gt "$floor" ]; then
  echo "NOTICE: ${rdp} RDP tests passed, above the floor of ${floor}; raise it: set '${tier} ${rdp}' in ci/baselines/test-floor.txt."
fi
echo "agent tests (Windows): $(grep -c '^test .* ok$' "$clean") tests passed, ${rdp} of them RDP (floor ${floor})"
