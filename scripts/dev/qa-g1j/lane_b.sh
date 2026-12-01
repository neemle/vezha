#!/bin/bash
# lane B (the container with no network): the plain tier of the whole workspace, then the gates. usage: lane_b.sh SLACK
export CARGO_TARGET_DIR=/target/r8g1jq-np CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true VEZHA_CI_PLAIN_TIMEOUT=3600
L=/out/laneb.txt
: > $L
echo "net: $(cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')  VEZHA_TEST vars: $(env | grep -c '^VEZHA_TEST')" >> $L
cd /fin
s=$(date +%s)
FLOOR_SLACK=$1 bash scripts/ci/backend-tests.sh plain > /out/plain.log 2>&1
echo "plain rc=$? secs=$(( $(date +%s)-s ))" >> $L
grep -E "^plain:|snapshots|OK \(plain\)|FAIL" /out/plain.log | tail -5 >> $L
echo "plain test binaries: $(grep -c 'Running' /out/plain.log)" >> $L
echo PLAINDONE >> $L
