#!/bin/bash
# the plain tier again at slack 0 on the quiet host, then the flaky adapter-nats test alone x20
export CARGO_TARGET_DIR=/target/r8g1kq-np CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true VEZHA_CI_PLAIN_TIMEOUT=3600
L=/out/laneb3.txt
: > $L
echo "net: $(cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')  VEZHA_TEST vars: $(env | grep -c '^VEZHA_TEST')" >> $L
cd /t/fin
s=$(date +%s)
FLOOR_SLACK=0 bash scripts/ci/backend-tests.sh plain > /out/plain3.log 2>&1
echo "plain slack0 rc=$? secs=$(( $(date +%s)-s ))" >> $L
grep -E "backend-tests: plain:|snapshots|OK \(plain\)|FAIL" /out/plain3.log | tail -4 >> $L
cd /t/fin/rust-backend
ok=0; bad=0
for i in $(seq 1 20); do
  if cargo test -p vezha-adapter-nats --test qa_o1b_trace_secrets --locked --offline -- trace_a_slow_consumer_logs_no_secret_and_no_payload > /out/nats-flake-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
done
echo "adapter-nats trace_a_slow_consumer alone x20: passed=$ok failed=$bad" >> $L
echo LANEB3DONE >> $L
