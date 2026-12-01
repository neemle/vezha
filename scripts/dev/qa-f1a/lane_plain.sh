#!/bin/bash
# the plain tier of the WHOLE workspace on the final tree: no network, no VEZHA_TEST_* variable, FLOOR_SLACK=0
export CARGO_TARGET_DIR=/target/r8f1aq/full CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true VEZHA_CI_PLAIN_TIMEOUT=3600
L=/out/lane_plain.sum
: > $L
echo "net: $(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')  VEZHA_TEST vars: $(env | grep -c '^VEZHA_TEST')" >> $L
cd /target/r8f1aq/fin
s=$(date +%s)
FLOOR_SLACK=0 bash scripts/ci/backend-tests.sh plain > /out/plain.log 2>&1
echo "plain rc=$? secs=$(( $(date +%s)-s ))" >> $L
grep -E "backend-tests: plain|snapshots|OK \(plain\)|FAIL" /out/plain.log | tail -5 >> $L
echo PLAINDONE >> $L
