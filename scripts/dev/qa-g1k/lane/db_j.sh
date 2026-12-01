#!/bin/bash
# the db tier once, at FLOOR_SLACK=0, on /t/fin (a throw-away repository: fin_repo2.sh), usage: db_j.sh PGURL
export CARGO_TARGET_DIR=/target/r8g1kq-np CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
export VEZHA_TEST_DATABASE_URL="$1" VEZHA_TEST_DATABASE_ALLOW_REMOTE=1 VEZHA_CI_DB_TIMEOUT=7200
cd /t/fin
s=$(date +%s)
FLOOR_SLACK=0 bash scripts/ci/backend-tests.sh db > /out/db.log 2>&1
echo "db rc=$? secs=$(( $(date +%s)-s ))" > /out/db.sum
grep -E "^backend-tests: db|snapshots|OK \(db\)|FAIL" /out/db.log | tail -4 >> /out/db.sum
echo "D2: $(grep -E 'qa_the_policy_read_costs' /out/db.log | head -2 | tr '\n' ' ')" >> /out/db.sum
echo done >> /out/db.sum
