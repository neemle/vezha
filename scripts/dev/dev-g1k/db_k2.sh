#!/bin/bash
# the db tier once at FLOOR_SLACK=0 on the final tree /fin2 (the target of the plain lane, so nothing is rebuilt)
export CARGO_TARGET_DIR=/target/r8g1k-np CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
export VEZHA_TEST_DATABASE_URL="$1" VEZHA_TEST_DATABASE_ALLOW_REMOTE=1 VEZHA_CI_DB_TIMEOUT=7200
cd /fin2
s=$(date +%s)
FLOOR_SLACK=0 bash scripts/ci/backend-tests.sh db > /out/db2.log 2>&1
echo "db rc=$? secs=$(( $(date +%s)-s ))" > /out/db2.sum
grep -E "^backend-tests: db|snapshots|OK \(db\)|FAIL" /out/db2.log | tail -4 >> /out/db2.sum
echo "D2: $(grep -E 'qa_the_policy_read_costs' /out/db2.log | head -2 | tr '\n' ' ')" >> /out/db2.sum
echo done >> /out/db2.sum
