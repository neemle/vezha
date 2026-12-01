#!/bin/bash
# the D2 trace test at +40 days: the test process under libfaketime against the faketime Postgres (r8g1jq-pgf)
export VEZHA_TEST_DATABASE_URL=postgres://postgres@r8g1jq-pgf:5432/postgres VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
TB=$(grep '^testbin=' /out/loaded.sum | head -1 | cut -d= -f2)
D2=$(head -1 /out/d2name.txt | sed 's/: test$//')
ok=0; bad=0
FT=/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1
echo "date under the preload: $(LD_PRELOAD=$FT FAKETIME=+40d FAKETIME_DONT_FAKE_MONOTONIC=1 FAKETIME_DISABLE_SHM=1 date +%F)" > /out/fake.sum
for i in 1 2 3; do
  if LD_PRELOAD=$FT FAKETIME=+40d FAKETIME_DONT_FAKE_MONOTONIC=1 FAKETIME_DISABLE_SHM=1 $TB --ignored --exact "$D2" > /out/fake-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
  grep -E "^test result" /out/fake-$i.log >> /out/fake.sum
done
echo "D2 at +40d x3: passed=$ok failed=$bad" >> /out/fake.sum
cat /out/fake.sum
