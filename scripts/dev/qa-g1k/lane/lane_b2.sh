#!/bin/bash
# lane B on the floor-commit tree /t/fin: plain at slack 0, then the gates; every step one line in /out/laneb2.txt
export CARGO_TARGET_DIR=/target/r8g1kq-np CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true VEZHA_CI_PLAIN_TIMEOUT=3600
L=/out/laneb2.txt
: > $L
echo "net: $(cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')  VEZHA_TEST vars: $(env | grep -c '^VEZHA_TEST')" >> $L
cd /t/fin
step() { # name, command...
  local n=$1; shift
  local s=$(date +%s)
  "$@" > /out/b2-$n.log 2>&1
  echo "$n rc=$? secs=$(( $(date +%s)-s )) :: $(grep -v '^test ' /out/b2-$n.log | grep -E 'OK|FAIL|passed|ratchet|clippy|error' | tail -2 | tr '\n' '|' | cut -c1-300)" >> $L
}
FLOOR_SLACK=0 step plain0 bash scripts/ci/backend-tests.sh plain
step fmt bash scripts/ci/fmt-gate.sh backend
step arch bash scripts/ci/arch-gate.sh
step clippy bash scripts/ci/clippy-gate.sh backend
step check bash -c 'cd rust-backend && cargo check --workspace --all-targets --locked --offline'
step ciguards1 bash scripts/ci/check-ci-guards.sh
for i in 2 3 4 5; do step ciguards$i bash scripts/ci/check-ci-guards.sh; done
for g in check-domain-deps check-application-deps check-adapter-postgres-deps check-adapter-nats-deps check-adapter-redis-deps check-adapter-keycloak-deps check-adapter-smtp-deps; do step $g bash scripts/ci/$g.sh; done
for t in test-domain-deps test-application-deps test-adapter-postgres-deps test-adapter-nats-deps test-adapter-redis-deps test-adapter-keycloak-deps test-adapter-smtp-deps test-backend-tests test-arch-gate test-arch-gate-qa2 test-toolchain-pin test-check-rust-version test-ci-guard-calls; do step $t bash scripts/ci/$t.sh; done
step exportcheck bash scripts/ci/export-standalone.sh --check-only
echo LANEB2DONE >> $L
