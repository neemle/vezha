#!/bin/bash
# release.sh: the release binary of main and of the tip, built the same way, and the section / symbol comparison
export CARGO_HOME=/cargo-home
for v in main tip; do
  export CARGO_TARGET_DIR=/target/r8g1hq-rel-$v
  cd /t/$v/rust-backend
  find /t/$v/rust-backend -name '*.rs' -exec touch {} +
  s=$(date +%s)
  cargo build --release -p vezha-backend --locked --offline > /w/rel-$v.log 2>&1
  echo "$v build rc=$? secs=$(( $(date +%s) - s ))" >> /w/rel-summary.log
  cp /target/r8g1hq-rel-$v/release/vezha-backend /w/vezha-backend-$v
  ls -l /w/vezha-backend-$v >> /w/rel-summary.log
done
echo done >> /w/rel-summary.log
