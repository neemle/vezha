#!/usr/bin/env bash
# Self-test of the call check in check-ci-guards.sh (VEZHA-184, coordinator item): ci.yml must CALL
# scripts/ci/audit-gate.sh and check-waiver-scope.sh (job audit-rust) and test-waiver-scope.sh (job lint-rust),
# unconditionally and fatally. The real tree passes; each PLANTED edit of a copy of ci.yml (continue-on-error, an
# `if:`, `|| true`, a renamed script, a commented-out call, `set +e`, a `shell:` key, a job-level continue-on-error)
# makes check-ci-guards.sh fail naming the script and the job.
#
#   test-ci-guard-calls.sh
#
# The copy lives in a mktemp directory; the tree is never touched. Needs bash, sed (GNU), grep, awk.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failures=0
cases=0
planted=0
rc=0
out=""

check() { # check NAME EXPECTED-RC PATTERN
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
  elif [ "$want" -ne 0 ]; then
    planted=$((planted + 1))
    echo "ok (red as planted, exit $rc): $name"
  else
    echo "ok (exit 0): $name"
  fi
}

fresh() {
  rm -rf "$tmp/g"
  mkdir -p "$tmp/g/ci" "$tmp/g/scripts/ci" "$tmp/g/docker" "$tmp/g/.github" "$tmp/g/rust-backend/crates/vezha-backend/tests" "$tmp/g/agent/tests"
  cp "$root/ci/RUST_VERSION" "$tmp/g/ci/"
  cp "$root/scripts/ci/"*.sh "$tmp/g/scripts/ci/"
  cp -R "$root/.github/." "$tmp/g/.github/"
  cp "$root/Dockerfile.production" "$root/Dockerfile.tests" "$tmp/g/"
  cp "$root/docker/Dockerfile.agent-linux" "$tmp/g/docker/"
  cp "$root/rust-backend/clippy.toml" "$tmp/g/rust-backend/"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$tmp/g/rust-backend/crates/vezha-backend/"
  cp "$root/rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs" "$tmp/g/rust-backend/crates/vezha-backend/tests/"
  cp "$root/agent/clippy.toml" "$root/agent/Cargo.toml" "$tmp/g/agent/"
  cp "$root/agent/tests/clippy_threshold_canary.rs" "$tmp/g/agent/tests/"
}
wf() { echo "$tmp/g/.github/workflows/ci.yml"; }
edit() { # edit SED-EXPRESSION on the copy's ci.yml; fails loudly when nothing changed
  local before after
  before=$(cat "$(wf)")
  sed -i -E "$1" "$(wf)"
  after=$(cat "$(wf)")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$1' changed nothing in ci.yml (the workflow format moved?)"
    exit 2
  fi
}
guards() {
  rc=0
  out=$(cd "$tmp/g" && bash scripts/ci/check-ci-guards.sh 2>&1) || rc=$?
}

fresh; guards
check "PASS the real tree: 3 audit / waiver-scope calls found" 0 '3 audit / waiver-scope calls'

fresh; edit 's#bash scripts/ci/audit-gate\.sh all#bash scripts/ci/audit-gate.sh backend#'; guards
check "PASS a call with another plain argument (backend) still counts" 0 'OK:'

fresh; edit '/name: cargo audit against the committed baselines/a\        continue-on-error: true'; guards
check "PLANTED continue-on-error on the audit-gate.sh step" 1 'audit-gate\.sh in job audit-rust'

fresh; edit 's#(run: bash scripts/ci/audit-gate\.sh all)#\1 || true#'; guards
check "PLANTED '|| true' after audit-gate.sh" 1 'audit-gate\.sh in job audit-rust'

fresh; edit 's#bash scripts/ci/audit-gate\.sh all#bash scripts/ci/audit-gate-x.sh all#'; guards
check "PLANTED the audit-gate.sh call renamed away (the gate is not called any more)" 1 'no step of job audit-rust calls `bash scripts/ci/audit-gate\.sh`'

fresh; edit '/name: Waiver scope against cargo tree/a\        if: always()'; guards
check "PLANTED an if: on the check-waiver-scope.sh step" 1 'check-waiver-scope\.sh in job audit-rust'

fresh; edit '/name: Waiver scope against cargo tree/a\        shell: bash {0}'; guards
check "PLANTED a shell: key on the check-waiver-scope.sh step (errexit can be dropped)" 1 'check-waiver-scope\.sh in job audit-rust'

fresh; edit 's#^(    timeout-minutes: 30)$#\1\n    continue-on-error: true#'; guards
check "PLANTED continue-on-error on the whole audit-rust job" 1 'job audit-rust has a job-level continue-on-error'

fresh; edit 's#^(    timeout-minutes: 30)$#\1\n    if: ${{ github.ref == '"'refs/heads/never'"' }}#'; guards
check "PLANTED a job-level if: on the whole audit-rust job" 1 'job audit-rust has a job-level if'

fresh; edit 's#^( +)bash scripts/ci/test-waiver-scope\.sh$#\1set +e\n\1bash scripts/ci/test-waiver-scope.sh#'; guards
check "PLANTED 'set +e' before test-waiver-scope.sh in its run block" 1 'test-waiver-scope\.sh in job lint-rust'

fresh; edit 's#^( +)bash scripts/ci/test-waiver-scope\.sh$#\1exit 0\n\1bash scripts/ci/test-waiver-scope.sh#'; guards
check "PLANTED 'exit 0' before test-waiver-scope.sh in its run block (QA mutant K06)" 1 'test-waiver-scope\.sh in job lint-rust'

fresh; edit 's#^( +)bash scripts/ci/test-waiver-scope\.sh$#\1\# bash scripts/ci/test-waiver-scope.sh#'; guards
check "PLANTED the test-waiver-scope.sh line commented out" 1 'no step of job lint-rust calls `bash scripts/ci/test-waiver-scope\.sh`'

fresh; edit 's#^( +)bash scripts/ci/test-waiver-scope\.sh$#\1bash scripts/ci/test-waiver-scope.sh || true#'; guards
check "PLANTED '|| true' after test-waiver-scope.sh in a run block" 1 'test-waiver-scope\.sh in job lint-rust'

fresh; edit '/name: Audit gate self-test/a\        continue-on-error: true'; guards
check "PLANTED continue-on-error on the step that runs test-waiver-scope.sh" 1 'test-waiver-scope\.sh in job lint-rust'

echo
echo "test-ci-guard-calls: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-ci-guard-calls: FAILED" >&2
  exit 1
fi
echo "test-ci-guard-calls: OK"
