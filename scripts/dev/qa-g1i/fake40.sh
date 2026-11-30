#!/bin/bash
# the D2 trace test at +40 days: the test process under libfaketime against the faketime Postgres (r8g1iq-pgf)
export VEZHA_TEST_DATABASE_URL=postgres://postgres@r8g1iq-pgf:5432/postgres VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
TB=$(grep '^testbin=' /w/loaded.sum | head -1 | cut -d= -f2)
D2=$(head -1 /w/d2name.txt | sed 's/: test$//')
ok=0; bad=0
echo "date under the preload: $(LD_PRELOAD=/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1 FAKETIME=+40d FAKETIME_DONT_FAKE_MONOTONIC=1 FAKETIME_DISABLE_SHM=1 date +%F)" > /w/fake.sum
for i in 1 2 3; do
  if LD_PRELOAD=/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1 FAKETIME=+40d FAKETIME_DONT_FAKE_MONOTONIC=1 FAKETIME_DISABLE_SHM=1 $TB --ignored --exact "$D2" > /w/fake-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
  grep -E "^test result" /w/fake-$i.log >> /w/fake.sum
done
echo "D2 at +40d x3: passed=$ok failed=$bad" >> /w/fake.sum
cat /w/fake.sum
