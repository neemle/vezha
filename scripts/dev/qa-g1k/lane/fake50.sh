#!/bin/bash
# the D2 trace test, 50 isolated runs at +40 days (libfaketime in the test process, against the faketime Postgres)
export VEZHA_TEST_DATABASE_URL=postgres://postgres@r8g1kq-pgf:5432/postgres VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
TB=$(grep '^testbin=' /out/loaded.sum | head -1 | cut -d= -f2)
D2=$(head -1 /out/d2name.txt | sed 's/: test$//')
FT=/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1
cd /t/fin/rust-backend
ok=0; bad=0
for i in $(seq 1 50); do
  if LD_PRELOAD=$FT FAKETIME=+40d FAKETIME_DONT_FAKE_MONOTONIC=1 FAKETIME_DISABLE_SHM=1 $TB --ignored --exact "$D2" > /out/fake50-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
done
echo "D2 at +40d x50: passed=$ok failed=$bad" > /out/fake50.sum
