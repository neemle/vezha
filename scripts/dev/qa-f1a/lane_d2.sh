#!/bin/bash
# the D2 trace test: 20 isolated runs against the plain Postgres, and 20 at +40 days (libfaketime in the test process,
# against the faketime Postgres). usage: lane_d2.sh PGURL PGFURL
export CARGO_HOME=/cargo-home
TB=$(grep -m1 "Running unittests src/main.rs" /out/db.log | sed -E 's/.*\((.*)\)/\1/')
case "$TB" in /*) ;; *) TB=/target/r8f1aq/fin/rust-backend/$TB ;; esac
echo "testbin=$TB" > /out/d2.sum
D2=qa_the_policy_read_costs_the_same_statements_and_writes_the_same_log_lines
NAME=$($TB --list --ignored 2>/dev/null | grep "$D2" | head -1 | sed 's/: test$//')
echo "name=$NAME" >> /out/d2.sum
cd /target/r8f1aq/fin/rust-backend
export VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
ok=0; bad=0
for i in $(seq 1 20); do
  if VEZHA_TEST_DATABASE_URL="$1" $TB --ignored --exact "$NAME" > /out/d2-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
done
echo "D2 isolated today x20: passed=$ok failed=$bad" >> /out/d2.sum
FT=/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1
ok=0; bad=0
for i in $(seq 1 20); do
  if VEZHA_TEST_DATABASE_URL="$2" LD_PRELOAD=$FT FAKETIME=+40d FAKETIME_DONT_FAKE_MONOTONIC=1 FAKETIME_DISABLE_SHM=1 $TB --ignored --exact "$NAME" > /out/d2f-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
done
echo "D2 isolated at +40d x20: passed=$ok failed=$bad" >> /out/d2.sum
echo D2DONE >> /out/d2.sum
