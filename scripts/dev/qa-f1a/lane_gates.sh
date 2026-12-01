#!/bin/bash
# the gates on the final tree (no network container): fmt, clippy (no slack), arch (+ self-tests), check-ci-guards x3, the dep
# guards and every self-test, cargo check --workspace --all-targets --locked, export-standalone --check-only
export CARGO_TARGET_DIR=/target/r8f1aq/full CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
cd /target/r8f1aq/fin
L=/out/fin-gates.txt
: > $L
run() { # name, command...
  n=$1; shift
  s=$(date +%s)
  "$@" > /out/fg-$n.out 2>&1
  rc=$?
  echo "$n rc=$rc secs=$(( $(date +%s)-s )) :: $(grep -E 'OK|nothing new|groups now|FAIL|error' /out/fg-$n.out | tail -2 | tr '\n' ' ' | cut -c1-230)" >> $L
}
run fmt bash scripts/ci/fmt-gate.sh backend
run clippy bash scripts/ci/clippy-gate.sh backend
run arch bash scripts/ci/arch-gate.sh
run test-arch-gate bash scripts/ci/test-arch-gate.sh
run test-arch-gate-qa2 bash scripts/ci/test-arch-gate-qa2.sh
for i in 1 2 3; do run check-ci-guards-$i bash scripts/ci/check-ci-guards.sh; done
for d in domain application adapter-postgres adapter-nats adapter-redis adapter-keycloak adapter-smtp; do
  run check-$d-deps bash scripts/ci/check-$d-deps.sh
  run test-$d-deps bash scripts/ci/test-$d-deps.sh
done
for t in test-backend-tests test-toolchain-pin test-check-rust-version test-ci-guard-calls test-baseline-guard test-waiver-scope test-conformance-changes test-ci-paths; do
  if [ -f scripts/ci/$t.sh ]; then run $t bash scripts/ci/$t.sh; fi
done
run check-toolchain-pin bash scripts/ci/check-toolchain-pin.sh
run check-rust-version bash scripts/ci/check-rust-version.sh
run check-waiver-scope bash scripts/ci/check-waiver-scope.sh
run export-standalone bash scripts/ci/export-standalone.sh --check-only
cd /target/r8f1aq/fin/rust-backend
run cargo-check cargo check --workspace --all-targets --locked --offline
echo GATESDONE >> $L
