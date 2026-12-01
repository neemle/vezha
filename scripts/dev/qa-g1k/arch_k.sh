#!/bin/bash
# the arch gate on every commit of the dev branch (each tree from its own archive)
export CARGO_TARGET_DIR=/target/r8g1kq-gates CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
mkdir -p /t/ca
: > /out/arch-summary.txt
for c in 3962434d 373a034a 954dd55d 5f5059be 4de9898a 5a594131 9b969637 306d5e80 7d06afb3; do
  cd /t/ca && tar xf /s/cm/$c.tar
  cd /t/ca/c$c
  bash scripts/ci/arch-gate.sh > /out/arch-$c.log 2>&1
  rc=$?
  echo "$c rc=$rc: $(grep -E '^ratchet|^OK|new or worse|FAIL' /out/arch-$c.log | tr '\n' ' ' | cut -c1-260)" >> /out/arch-summary.txt
done
cd /t/ca && tar xf /s/dev.tar && cd /t/ca/dev && bash scripts/ci/arch-gate.sh > /out/arch-dev.log 2>&1; echo "dev(1cddf385) rc=$?: $(grep -E '^ratchet|^OK|new or worse' /out/arch-dev.log | tr '\n' ' ')" >> /out/arch-summary.txt
echo ALLDONE >> /out/arch-summary.txt
