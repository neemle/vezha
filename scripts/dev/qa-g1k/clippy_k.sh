#!/bin/bash
# clippy gate (no slack, the committed baseline of the commit itself) on each code-relevant commit of the dev branch
export CARGO_TARGET_DIR=/target/r8g1kq-clip CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
mkdir -p /t/cc
: > /out/clippy-summary.txt
for c in 3962434d 373a034a 5f5059be 4de9898a 5a594131 306d5e80 7d06afb3; do
  cd /t/cc && tar xf /s/cm/$c.tar
  d=/t/cc/c$c
  find $d -name '*.rs' -exec touch {} +
  cd $d
  s=$(date +%s)
  bash scripts/ci/clippy-gate.sh backend > /out/clip-$c.log 2>&1
  rc=$?
  echo "== $c rc=$rc secs=$(( $(date +%s)-s ))" >> /out/clippy-summary.txt
  grep -E "^\+|OK:|FAIL|new or worse|nothing new|ratchet|worse" /out/clip-$c.log | head -8 >> /out/clippy-summary.txt
done
echo ALLDONE >> /out/clippy-summary.txt
