#!/bin/bash
# lane B, first run (the container with no network): the plain tier of the whole workspace at slack 25 (the floor still reads the old 3573)
export CARGO_TARGET_DIR=/target/r8g1k CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true VEZHA_CI_PLAIN_TIMEOUT=3600
L=/out/laneb1.txt
: > $L
echo "net: $(cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')  VEZHA_TEST vars: $(env | grep -c '^VEZHA_TEST')" >> $L
cd /fin
s=$(date +%s)
FLOOR_SLACK=25 bash scripts/ci/backend-tests.sh plain > /out/plain1.log 2>&1
echo "plain rc=$? secs=$(( $(date +%s)-s ))" >> $L
grep -E "backend-tests: plain|snapshots|OK \(plain\)|FAIL" /out/plain1.log | tail -5 >> $L
echo "plain test binaries: $(grep -c 'Running' /out/plain1.log)" >> $L
echo LANEB1DONE >> $L
