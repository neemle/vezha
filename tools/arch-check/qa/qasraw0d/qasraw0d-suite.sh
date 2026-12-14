#!/usr/bin/env bash
# qasraw0d-suite.sh S1|S2|S3|S4|S5|S6: the gates measured on the pristine tree /pristine (run in the worker)
set -u
cd /pristine || exit 1
export CARGO_TARGET_DIR=/ct/pri
t() { local s=$SECONDS; echo "### $*"; "$@"; local rc=$?; echo "### exit=$rc in $((SECONDS - s)) s: $*"; }
case "$1" in
  S1) # the scan: unit tests, gate, the self-tests
    (cd tools/arch-check && t cargo test --locked 2>&1 | grep -E "^test result|FAILED|### " )
    t bash scripts/ci/arch-gate.sh 2>&1 | tail -4
    export ARCH_CHECK_BIN=/ct/pri/release/arch-check
    t bash scripts/ci/test-arch-gate.sh 2>&1 | tail -4
    t bash scripts/ci/test-arch-gate-tl.sh 2>&1 | tail -3
    t bash scripts/ci/test-arch-gate-qa.sh 2>&1 | tail -3
    t bash scripts/ci/test-arch-gate-qa2.sh 2>&1 | tail -3
    ;;
  S2) # the compiler guard's self-test and the PR guard
    t bash scripts/ci/test-check-sql-lint.sh 2>&1 | tail -4
    t bash scripts/ci/test-baseline-guard.sh 2>&1 | tail -4
    t bash scripts/ci/check-ci-guards.sh 2>&1 | tail -3
    t bash scripts/ci/test-ci-guard-calls.sh 2>&1 | tail -3
    t bash scripts/ci/test-toolchain-pin.sh 2>&1 | tail -3
    ;;
  S3) # evasion acceptance (456 ids)
    t bash scripts/ci/test-evasion-acceptance.sh /qa/evasion-run 2>&1 | tail -12
    ;;
  S4) # sql-lint mutants (51) then mine
    t bash scripts/ci/test-check-sql-lint-mutants.sh 2>&1 | tail -60
    t bash scripts/ci/qasraw0d-mutants.sh 2>&1 | tail -50
    ;;
  S5) # export and scrub, gawk then mawk
    for impl in gawk mawk; do
      mkdir -p /qa/bin-$impl; ln -sf "$(command -v $impl)" /qa/bin-$impl/awk
      echo "=== awk = $impl"
      PATH=/qa/bin-$impl:$PATH t bash scripts/public-export/export-standalone.sh --check-only 2>&1 | tail -4
      PATH=/qa/bin-$impl:$PATH t bash scripts/public-export/gen-scrub-checklist.sh --check 2>&1 | tail -4
    done
    ;;
esac
echo "### $1 done"
